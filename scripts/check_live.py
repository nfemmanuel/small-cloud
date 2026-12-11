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
from concurrent.futures import ThreadPoolExecutor


def share(*args):
    return subprocess.run([sys.executable, "scripts/share.py", *args],
                          capture_output=True, text=True, check=True).stdout.strip()


def coded(*args):
    """share.py add for a link with a setup code: (link, code). Never printed."""
    out = share("add", *args)
    return out.split("link: ")[1].split()[0], out.split("setup code: ")[1].split()[0]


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


def sc(*args):
    return subprocess.run([sys.executable, "scripts/sc.py", *args],
                          capture_output=True, text=True, check=True).stdout.strip()


def listed(page):
    """The test names showing on the signup page."""
    return {who for who in signups if f"<li>{who}</li>" in page}


name = f"livecheck-{int(time.time())}"
links = {}
signups = {}  # viewer name -> their link to the signup app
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
    guarded, code = coded("comp", name + "-code", "--claim")
    wrong = f"code={(int(code) + 1) % 10 ** 6:06d}".encode()
    device = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    check("a link with a setup code asks for it", "name=code" in get(guarded, device)[1])
    status, page = get(guarded, device, data=b"")
    check("pressing the button without the code gets nowhere", status == 403 and "enter the 6-digit code" in page)
    status, page = get(guarded, device, data=wrong)
    check("a wrong code is refused", status == 403 and "wrong code" in page)
    status, page = get(guarded, device, data=b"code=" + code.encode())
    check("the right code claims the link", status == 200 and "Team comp checker</h1>" in page)
    check("no code is needed after that", get(guarded, device)[0] == 200)
    guessed, code = coded("comp", name + "-guess", "--claim")
    wrong = f"code={(int(code) + 1) % 10 ** 6:06d}".encode()
    with ThreadPoolExecutor(8) as pool:
        pages = [p for _, p in pool.map(lambda _: get(guessed, data=wrong), range(16))]
    looked = sum("<p>wrong code</p>" in p for p in pages)
    # Fewer than 16 replies could be throttled by Lambda (account limit 10), never more than 5 looked at.
    check("guesses sent at the same moment: no more than 5 are looked at", 1 <= looked <= 5)
    for _ in range(5):
        get(guessed, data=wrong)
    status, page = get(guessed, data=b"code=" + code.encode())
    check("after 5 wrong codes even the right one is refused", status == 403 and "This link is locked" in page)
    open_one = share("add", "comp", name + "-nocode", "--claim", "--no-code").split("link: ")[1]
    device = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    status, page = get(open_one, device, data=b"")
    check("--no-code link needs no code", status == 200 and "Team comp checker</h1>" in page)
    comp = share("add", "comp", name).split("link: ")[1]
    nosy = share("add", "nosy", name).split("link: ")[1]
    short = share("add", "comp", name + "-short", "--days", "0").split("link: ")[1]
    status, page = get(comp)
    check("gateway runs the comp app", status == 200 and "Team comp checker</h1>" in page)
    check("app form posts through the gateway", "Your comp" in get(comp, data=b"h=" + first_hero)[1])
    status, page = get(nosy)
    check("hostile app can't reach the internet, look up a name, or read grants",
          status == 200 and page.count("blocked (") == 3 and "GOT THROUGH" not in page)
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
    for i in range(4):
        who = f"{name}-s{i}"
        signups[who] = share("add", "signup", who).split("link: ")[1]
    (ana, a), (ben, b) = list(signups.items())[:2]
    status, page = get(a)
    check("viewer is told the app saves things others can see",
          status == 200 and "saves things that other people with access to it can see" in page)
    check("app that saves nothing does not say it does", "saves things" not in get(comp)[1])
    check("a viewer can add their name", listed(get(a, data=b"do=add")[1]) == {ana})
    check("another viewer sees it", listed(get(b)[1]) == {ana})
    check("both names are kept", listed(get(b, data=b"do=add")[1]) == {ana, ben})
    check("opening a link with do=remove in the address changes nothing",
          listed(get(a + "&do=remove")[1]) == {ana, ben})
    check("removing takes away only your own name", listed(get(a, data=b"do=remove")[1]) == {ben})
    copy = sc("backup", "signup").split("wrote ")[1]
    get(b, data=b"do=remove")
    emptied = listed(get(a)[1]) == set()
    sc("restore", "signup", copy)
    check("backup then restore brings the saved data back", emptied and listed(get(a)[1]) == {ben})
    os.remove(copy)
    get(b, data=b"do=remove")
    clashed, lost = False, False
    for _ in range(5):  # everyone saves at the same moment, until two of them collide
        with ThreadPoolExecutor(4) as pool:
            replies = dict(zip(signups, pool.map(lambda url: get(url, data=b"do=add"), signups.values())))
        kept = {who for who, (status, _) in replies.items() if status == 200}
        lost = lost or listed(get(a)[1]) != kept
        clashed = any(s == 409 and "Someone else just saved" in p for s, p in replies.values())
        for url in signups.values():
            get(url, data=b"do=remove")
        if clashed or lost:
            break
    check("saving at the same moment never silently loses a name", not lost)
    check("the one who clashes is told to try again", clashed)
    check("signup list is left empty", "Nobody yet" in get(a)[1])
    keyed, code = coded("comp", name + "-passkey", "--passkey")
    # A Node script plays the browser and the passkey. The link goes in by environment, never printed.
    walk = subprocess.run(["node", "scripts/check_passkey.mjs"], env={**os.environ, "LINK": keyed, "CODE": code},
                          capture_output=True, text=True, timeout=180)
    if walk.returncode:
        print(walk.stderr.replace(keyed.split("t=")[1], "<token>").replace(code, "<code>"))
    check("passkey walk-through ran to the end", walk.returncode == 0)
    for label, ok in json.loads(walk.stdout or "[]"):
        check(label, ok)
finally:
    for who, url in signups.items():
        get(url, data=b"do=remove")  # does nothing unless a check stopped halfway
        share("revoke", "signup", who)
    for tool in links:
        share("revoke", tool, name)
    share("revoke", "rivals", name + "-locked")
    share("revoke", "comp", name)
    share("revoke", "nosy", name)
    share("revoke", "split", name)
    share("revoke", "repo-stats", name)
    share("revoke", "comp", name + "-short")
    share("revoke", "comp", name + "-passkey")
    for extra in ("-code", "-guess", "-nocode"):
        share("revoke", "comp", name + extra)
    share("revoke", "comp", name + "-rate")
check("revoked repo-stats link is refused", get(stats)[0] == 403)
check("revoked signup links are refused", all(get(url)[0] == 403 for url in signups.values()))
for tool, url in links.items():
    check(f"revoked {tool} link is refused", get(url)[0] == 403)


def allowed(role, action, resource, *context):
    """Ask AWS's policy simulator whether the role may do this. context: (key, type, value) triples."""
    out = sc_aws("iam", "simulate-principal-policy", "--policy-source-arn", f"{iam}:role/{role}",
                 "--action-names", action, "--resource-arns", resource, *(
                     ["--context-entries", *[f"ContextKeyName={k},ContextKeyValues={v},ContextKeyType={t}"
                                             for k, t, v in context]] if context else []))
    return out["EvaluationResults"][0]["EvalDecision"] == "allowed"


sys.path.insert(0, "scripts")
from sc import account_region, aws as sc_aws  # noqa: E402  ours

here = account_region()  # arn:aws:lambda:<region>:<account>
account = here.rsplit(":", 1)[1]
iam = f"arn:aws:iam::{account}"
grants = here.replace(":lambda:", ":dynamodb:") + ":table/small-cloud-grants"
from_app = ("lambda:SourceFunctionArn", "string", f"{here}:function:small-cloud-app-nosy")
gateway_log = here.replace(":lambda:", ":logs:") + ":log-group:/aws/lambda/small-cloud-gateway:log-stream:x"
check("an app's keys can't write into the gateway's log", not allowed("small-cloud-app", "logs:PutLogEvents", gateway_log))
check("an app's keys can't touch network interfaces",
      not allowed("small-cloud-app", "ec2:DeleteNetworkInterface", "*", from_app)
      and not allowed("small-cloud-app", "ec2:CreateNetworkInterface", "*", from_app))
check("Lambda itself can still attach apps to their network",
      allowed("small-cloud-app", "ec2:CreateNetworkInterface", "*"))
check("an app's keys can't read grants, secrets or saved data, or run other apps", not any(
    allowed("small-cloud-app", action, "*") for action in
    ("dynamodb:GetItem", "dynamodb:Scan", "ssm:GetParameter", "lambda:InvokeFunction")))
check("the gateway can't un-revoke or move a link",
      not allowed("small-cloud-gateway", "dynamodb:UpdateItem", grants,
                  ("dynamodb:Attributes", "stringList", "token_hash,revoked"))
      and not allowed("small-cloud-gateway", "dynamodb:UpdateItem", grants, ("dynamodb:Attributes", "stringList", "tool")))
check("the gateway can't write a change that names no fields",
      not allowed("small-cloud-gateway", "dynamodb:UpdateItem", grants))
check("the gateway can still claim a link", allowed("small-cloud-gateway", "dynamodb:UpdateItem", grants,
                                                    ("dynamodb:Attributes", "stringList", "token_hash,claimed")))
check("the gateway can count code tries but not change a link's code",
      allowed("small-cloud-gateway", "dynamodb:UpdateItem", grants,
              ("dynamodb:Attributes", "stringList", "token_hash,code_tries"))
      and not allowed("small-cloud-gateway", "dynamodb:UpdateItem", grants,
                      ("dynamodb:Attributes", "stringList", "token_hash,code_hash")))
check("the gateway can't add, delete or list links", not any(
    allowed("small-cloud-gateway", action, grants) for action in ("dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Scan")))
sys.exit(f"{len(failed)} check(s) failed" if failed else 0)
