# small-cloud

CP193 capstone: a cloud for small software. Share a tool you built with one named person through their own link, and revoke it.

## Architecture (as built, 2026-12-16)

Apps behind the gateway. Everything runs on AWS in us-west-1.

```mermaid
flowchart LR
    builder["Builder's computer<br/>sc.py, share page"]
    person["Person with a link"]

    subgraph aws["AWS"]
        gateway["Gateway Lambda<br/>public URL, checks every visit"]
        passkey["Passkey check Lambda"]
        subgraph sealed["Private network: no internet, no DNS"]
            app["One Lambda per app<br/>Python or JavaScript"]
        end
        grants[("small-cloud-grants<br/>link hashes, app manifests")]
        data[("small-cloud-data<br/>saved data")]
        secrets["SSM: encrypted secrets"]
        snapshot["Snapshot Lambda<br/>daily, 09:00 UTC"]
        copies[("small-cloud-snapshots<br/>kept 30 days")]
    end

    outside["Declared https sites"]

    person -->|"link, setup code, passkey"| gateway
    builder -->|"AWS credentials"| grants
    builder -->|"deploy"| app
    gateway --> grants
    gateway --> passkey
    gateway --> data
    gateway --> secrets
    gateway -->|"GET only"| outside
    gateway -->|"viewer name, form, data, saved"| app
    data --> snapshot --> copies
```

What happens on a visit (`gateway/handler.py`). Any failed check stops the request before the app runs.

```mermaid
flowchart TD
    a["Request with link token"] --> b{"Link known, not revoked,<br/>not expired, for this app?"}
    b -->|no| x["403 No access"]
    b -->|yes| c{"Under 60 requests<br/>this minute?"}
    c -->|no| y["429"]
    c -->|yes| d{"Claim and passkey<br/>checks pass?"}
    d -->|no| z["Setup code, claim or passkey page"]
    d -->|yes| e["Fetch declared reads, load saved data"]
    e --> f["Run the sealed app"]
    f --> g["On a POST, save with a version check"]
    g --> h["Return the page and log the visit"]
```

Data stored (DynamoDB):

| Table | One item per | Holds |
|---|---|---|
| `small-cloud-grants` | link, plus one manifest per app | token hash, person's name, app, expiry, claim and passkey state, rate count; declared reads |
| `small-cloud-data` | app | saved JSON (50 KB at most) and a version number |
| `small-cloud-snapshots` | app per day | a copy of the saved data, deleted after 30 days |

The `rivals` and `video` tools under `tools/` are the earlier standalone kind: one function that both checks the link and runs the tool.

## Sprint 1 MVP (2026-11-08)

A tool shared through per-person links with revoke, on AWS Lambda (school account, us-west-1).

```
python scripts/deploy.py rivals              # create or update the tool, print its URL
python scripts/share.py add rivals "Ana"     # Ana's own link
python scripts/share.py revoke rivals "Ana"  # Ana's link stops working
python scripts/share.py list rivals          # who has access
```

`tools/rivals/` is a read-only Marvel Rivals team-comp checker (pick heroes, see role balance and active team-ups). The function hashes the link's token and checks it against the `small-cloud-grants` DynamoDB table on every request, so a missing, unknown or revoked link gets a 403 "no access" page. Only token hashes are stored.

Sprint 1 shortcuts, to revisit: a link alone proves identity (no passkey yet), and one function both checks access and runs the tool. Hosted tools can reach the internet unless locked down (below).

## Sprint 2

`shared/gate.py` is the one access check every tool uses. A link now works only for the tool it was made for.

```
python -m unittest discover tests -v         # hostile cases, offline
python scripts/deploy.py probe               # a tool that tries to reach the internet
python scripts/share.py add probe "me"       # open this link: both lines say REACHED
python scripts/lockdown.py probe             # reload the link: both lines should say blocked
python scripts/lockdown.py probe --undo
python scripts/check_live.py                 # live check of rivals and probe
```

As of 2026-12-11, `rivals` and `probe` are locked down on AWS; `video` is not.

`python scripts/share.py add rivals "Ana" --claim` makes a link that locks to the first device that opens it (a button press, so link previews don't use it up). It's a step toward passkeys: it stops a link leaked afterwards. For apps behind the gateway, the setup code (below) also stops someone who opens it first.

Known gaps (standalone tools): DNS lookups still resolve from a locked tool; a video URL already issued keeps working for up to 2 hours after revoke; the tool's code runs with the same AWS role as the access check.

## Apps behind the gateway

A builder writes one function and the platform does the rest. No AWS code, no access checks.

```python
def handle(request):          # {"viewer": "Ana", "form": {...}, "data": {...}, "saved": {...}}
    return f"<h1>Hi {request['viewer']}</h1>"      # escape anything a person typed
```

```
python scripts/sc.py up                                   # the gateway (once)
python scripts/sc.py deploy comp                          # apps/comp (Python)
python scripts/sc.py deploy split                         # apps/split (JavaScript, app.mjs)
python scripts/share.py add comp "Ana" --claim --days 7   # Ana's link: her device only, one week
python scripts/sc.py log                                  # who opened what
python scripts/sc.py publish examples/hello "Ana"         # any folder to a link, in one command
```

How a visit works: the gateway checks the link, then runs the app and returns its HTML. The app has no public address, no internet, no name lookups (its private network has DNS turned off, since a looked-up name can carry data out), no permission to read the grants table, never sees the token, and its page can't run scripts, load anything, refresh itself to another site or prefetch one. Its AWS keys are worth nothing outside it: they can write only apps' own logs, and the network calls Lambda makes for it are refused when the app's code makes them. `apps/nosy` tries to break this and reports "blocked"; `scripts/check_live.py` also asks AWS's policy simulator what the app and gateway roles may do.

`publish` only makes new apps: a folder named like an app that already exists is refused, so it can't take over that app's links, saved data and secrets. Use `deploy` to update your own app.

General limits: an app's page can still show links to other sites and anything the viewer types or clicks on can leave with them; an app sees everything its viewers save. Treat an app you didn't write like any program you run for other people.

## Data gate: outside data without internet or secrets

An app that needs outside data declares it in `permissions.json` next to its code:

```json
{"reads": [{"name": "repo", "url": "https://api.github.com/repos/nfemmanuel/small-cloud",
            "why": "public facts about this project's code"}]}
```

```
python scripts/sc.py deploy repo-stats           # apps/repo-stats
python scripts/sc.py secret <app> <name>         # only for a read with "secret": "<name>"; typed or piped in
```

After the access checks pass, the gateway fetches each declared URL and gives the app `request["data"]["repo"]`, the reply as text, or `None` if it failed. The app stays sealed.

- The app can't pick or change a URL, so a visitor can't talk it into fetching something else (the confused-deputy problem).
- Up to 3 reads: https only, GET only, 3 seconds, 100 KB, redirects not followed.
- A secret is stored encrypted (SSM), sent by the gateway as `Authorization: Bearer`, and only to the site it was saved for. The app never sees it; a reply that repeats it is thrown away.
- Every app page starts with the gateway's own line saying which sites the app reads and why, or that it reads nothing. So that an app can't hide or cover that line, apps can't bring their own CSS (or SVG, MathML, popovers).

Limits: the "why" is the builder's own words; only the site name is enforced. Secrets are tested offline only, not yet with a real one.

Each link gets 60 requests a minute at the gateway; past that it shows a "Too many requests" page and nothing runs. The gateway's log is kept 14 days.

`deploy` and `publish` refuse a folder that seems to hold a secret (AWS or GitHub keys, private keys, `sk-` style keys, `.env` files) and name the file and line. It matches known shapes only, so it can miss one.

## Saved data: apps that remember

An app that needs to remember things says so in `permissions.json`:

```json
{"saves": true}
```

It gets `request["saved"]` (a JSON object, `{}` at first) and can return a new one with its page. `apps/signup` is a "who's coming Friday?" list:

```python
def handle(request):
    names = request["saved"].get("names", [])
    ...
    return {"html": page, "saved": {"names": names}}    # a plain HTML string still works too
```

```
python scripts/sc.py up                      # also creates the small-cloud-data table
python scripts/sc.py deploy signup
python scripts/sc.py backup signup           # writes backups/signup-<time>.json
python scripts/sc.py restore signup backups/<file>.json
```

The app stays sealed: it has no database access. The gateway reads and writes for it, one item per app in the `small-cloud-data` table (on-demand), 50 KB at most.

- Only a POST (a button press) can save. Opening a link never changes anything.
- Each save has a version number. If two people save at once, one gets "Someone else just saved" and nothing is overwritten silently.
- The gateway's line on the page says the app saves things that other people with access can see.
- Everything saved is shared by all of the app's viewers. There is no per-person private storage.

## Daily snapshots

Once a day (09:00 UTC) a separate function, `small-cloud-snapshot`, copies what every app has saved into the `small-cloud-snapshots` table. Each copy is deleted after 30 days. Its role can only read the saved data, add snapshots and write its own log.

```
python scripts/sc.py snapshots-up            # once: the table, the function and the daily schedule
python scripts/sc.py snapshots signup        # which days can be restored
```

**RPO: 24 hours.** A restore from a snapshot can lose up to one day of changes. For a point you choose (before a risky change), run `backup` by hand.

To restore:

1. `python scripts/sc.py backup signup`, so the restore itself can be undone.
2. `python scripts/sc.py snapshots signup`, and pick the last day the data was right. Dates are UTC.
3. `python scripts/sc.py restore signup <YYYY-MM-DD>`
4. Reload the app and check it.

It takes effect on the next page load; nothing is redeployed. No recovery time (RTO) is promised: someone has to notice and run these commands.

Limits: a missed or failed run raises no alert; the copies live in the same AWS account and region as the data. At this size the cost is within AWS's free allowances or a fraction of a cent a month.

## The share box

```
python scripts/sc.py share
```

Opens a page on your own computer. Pick an app, see who has access (how each link is protected and whether its first visit has happened, when it expires, which ones were revoked), add a person by name, remove them with one button, and see recent visits. A new person gets a passkey link that lasts 7 days unless you change it. Their link and setup code are shown once; only hashes are stored.

The page uses your AWS credentials, so it adds nothing to the cloud: it listens only on 127.0.0.1, every page and button needs a random key made at start, and requests addressed to any other host name are refused.

Limits: only apps behind the gateway are listed, only the person with the AWS credentials can share, and sending the link is still up to you.

## Setup codes

A passkey or `--claim` link belongs to whoever sets it up first, so a link that leaks before Ana opens it could be taken. For apps behind the gateway, making such a link also makes a 6-digit code. Send it a different way than the link: say it aloud, or use another app.

- Asked only on the first visit (the claim button, or creating the passkey).
- 5 wrong codes lock the link for good, even for the right code; the share box says so. Revoke it and make a new one. Guesses sent at the same moment are counted one by one.
- Shown once. Only a hash is stored, and the gateway can count tries but not change the hash.
- `--no-code` (or the checkbox in the share box) leaves it out. Links made before codes existed work as before. Standalone tools don't use codes.

Limits: someone who gets both the link and the code can still take it, and anyone holding the link can lock it on purpose by guessing wrong 5 times.

## Passkey links

```
python scripts/share.py add comp "Ana" --passkey --days 7
node --test tests/passkey.test.mjs
```

The first visit asks Ana for her setup code, then to create a passkey (fingerprint, face or device PIN). After that the link only opens with that passkey, so a copied link is useless. A sign-in lasts 12 hours. Only one passkey can ever take a link; if Ana loses it, revoke and send a new link.

Only apps behind the gateway support this. The signature check is its own function (`passkey/verify.mjs`) with no public address and no permission beyond writing logs; the gateway keeps the state (`shared/passkey.py`).

Tested with a software authenticator (offline tests and `scripts/check_live.py` against AWS), and in headless Edge with the browser's virtual authenticator (`node scripts/check_browser.mjs`: setup with the code, reload, a second browser refused, removal). Not yet tried with a real fingerprint, face or phone prompt.

