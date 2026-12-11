"""Check the deployed tools with temporary links, then revoke them.

Usage (from repo root):  python scripts/check_live.py
Expects rivals and probe to be locked down. Exits with an error if any check fails.
"""
import http.cookiejar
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
        return e.code, ""


failed = []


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
finally:
    for tool in links:
        share("revoke", tool, name)
    share("revoke", "rivals", name + "-locked")
for tool, url in links.items():
    check(f"revoked {tool} link is refused", get(url)[0] == 403)
sys.exit(f"{len(failed)} check(s) failed" if failed else 0)
