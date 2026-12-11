"""Check the deployed tools with temporary links, then revoke them.

Usage (from repo root):  python scripts/check_live.py
Expects rivals and probe to be locked down. Exits with an error if any check fails.
"""
import http.cookiejar
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request


def share(*args):
    return subprocess.run([sys.executable, "scripts/share.py", *args],
                          capture_output=True, text=True, check=True).stdout.strip()


def get(url, opener=urllib.request.build_opener(), data=None):
    """Return (status code, page text). Passing data makes it a POST."""
    try:
        with opener.open(url, data=data, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


failed = []
first_hero = json.load(open("apps/comp/heroes.json", encoding="utf-8"))["rows"][0]["id"].encode()


def check(label, ok):
    print("pass" if ok else "FAIL", label)
    if not ok:
        failed.append(label)


name = f"livecheck-{int(time.time())}"
links = {}
try:
    for tool in ("rivals", "probe"):
        links[tool] = share("add", tool, name).split("link: ")[1]
    rivals, probe = links["rivals"], links["probe"]
    check("rivals opens with its own link", get(rivals)[0] == 200)
    check("probe link is refused by rivals", get(rivals.split("?")[0] + "?" + probe.split("?")[1])[0] == 403)
    status, page = get(probe)
    check("locked probe opens and cannot reach the internet",
          status == 200 and page.count("blocked") == 2 and "REACHED" not in page)
    locked = share("add", "rivals", name + "-locked", "--claim").split("link: ")[1]
    device = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    check("locked link asks before claiming", "Open on this device" in get(locked, device)[1])
    status, page = get(locked, device, data=b"")
    check("claiming device gets the tool", status == 200 and "Team comp checker</h1>" in page)
    check("claiming device can come back", get(locked, device)[0] == 200)
    check("another device is refused", get(locked)[0] == 403)
    comp = share("add", "comp", name).split("link: ")[1]
    nosy = share("add", "nosy", name).split("link: ")[1]
    short = share("add", "comp", name + "-short", "--days", "0").split("link: ")[1]
    status, page = get(comp)
    check("gateway runs the comp app", status == 200 and "Team comp checker</h1>" in page)
    check("app form posts through the gateway", "Your comp" in get(comp, data=b"h=" + first_hero)[1])
    status, page = get(nosy)
    check("hostile app can't reach the internet or read grants",
          status == 200 and page.count("blocked (") == 2 and "GOT THROUGH" not in page)
    check("comp link is refused by nosy", get(nosy.split("?")[0] + "?" + comp.split("?")[1])[0] == 403)
    check("expired link is refused", get(short)[0] == 403)
    check("app with no permissions says it reads nothing", "reads nothing from outside" in get(comp)[1])
    stats = share("add", "repo-stats", name).split("link: ")[1]
    status, page = get(stats)
    check("viewer is told what the app reads", status == 200 and "reads from <b>api.github.com</b>" in page)
    check("sealed app shows data the gateway read for it", "<h1>nfemmanuel/small-cloud</h1>" in page)
    split = share("add", "split", name).split("link: ")[1]
    check("JavaScript app runs behind the gateway", "$3.34" in get(split, data=b"total=10&names=a,b,c")[1])
    busy = share("add", "comp", name + "-rate").split("link: ")[1]
    if time.time() % 60 > 15:
        time.sleep(61 - time.time() % 60)  # start near the top of a minute so all 61 land in it
    replies = [get(busy) for _ in range(61)]
    check("a link gets 60 requests a minute", [s for s, _ in replies[:60]] == [200] * 60)
    check("the 61st is refused with a plain page", replies[60][0] == 429 and "Too many requests" in replies[60][1])
    check("another link still works meanwhile", get(comp)[0] == 200)
    keyed = share("add", "comp", name + "-passkey", "--passkey").split("link: ")[1]
    # A Node script plays the browser and the passkey. The link goes in by environment, never printed.
    walk = subprocess.run(["node", "scripts/check_passkey.mjs"], env={**os.environ, "LINK": keyed},
                          capture_output=True, text=True, timeout=180)
    if walk.returncode:
        print(walk.stderr.replace(keyed.split("t=")[1], "<token>"))
    check("passkey walk-through ran to the end", walk.returncode == 0)
    for label, ok in json.loads(walk.stdout or "[]"):
        check(label, ok)
finally:
    for tool in links:
        share("revoke", tool, name)
    share("revoke", "rivals", name + "-locked")
    share("revoke", "comp", name)
    share("revoke", "nosy", name)
    share("revoke", "split", name)
    share("revoke", "repo-stats", name)
    share("revoke", "comp", name + "-short")
    share("revoke", "comp", name + "-passkey")
    share("revoke", "comp", name + "-rate")
check("revoked repo-stats link is refused", get(stats)[0] == 403)
for tool, url in links.items():
    check(f"revoked {tool} link is refused", get(url)[0] == 403)
sys.exit(f"{len(failed)} check(s) failed" if failed else 0)
