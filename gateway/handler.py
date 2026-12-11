"""The front door for every app: check the link, then run the app and show what it returns.

Address: <gateway URL>/<app>?t=<token>. The app is a separate function with no public address.
It is told who is looking and what they typed. It never sees the token, so it can't leak it.

Saved data: an app has nowhere to write. If its permissions.json says it saves, the gateway passes
it what was saved before and, after a POST, stores what it hands back.

The data gate: an app has no internet. If its permissions.json declares URLs, the gateway reads them
itself and hands the app only the text that came back. Secrets stay in the gateway.
"""
import base64
import hashlib
import html
import json
import os
import re
import time
import urllib.request
from urllib.parse import parse_qs, urlsplit

import boto3  # package-provided: AWS SDK, already installed in the Lambda runtime
from gate import HEADERS, claim_step, find_grant  # ours: shared/gate.py
from passkey import passkey_step  # ours: shared/passkey.py

TABLE = boto3.resource("dynamodb").Table(os.environ["GRANTS_TABLE"])
DATA = boto3.resource("dynamodb").Table("small-cloud-data")  # one item per app that saves things
LAMBDA = boto3.client("lambda")
SSM = boto3.client("ssm")  # where secrets are kept, encrypted
READ_SECONDS, READ_BYTES = 3, 100_000
SAVE_BYTES = 50_000  # the most one app can keep, as JSON text
PER_MINUTE = 60  # requests one link may make in a clock minute

# The only styling on any page. Apps can't add their own, so they can't hide or cover the line
# that says what they read.
STYLE = ("html,body{display:block!important;visibility:visible!important}"
         "body{font-family:sans-serif;max-width:640px;margin:2em auto;padding:0 1em;color:#000;background:#fff}"
         "#sc-reads{display:block;color:#333;background:#eee;padding:.5em;font-size:small}"
         "label{display:inline-block;min-width:48%}")
STYLE_HASH = base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
# Browser rules for app pages: no scripts, only the style above, nothing loaded from other sites,
# forms only post back here.
APP_HEADERS = {**HEADERS, "Content-Security-Policy":
               f"default-src 'none'; style-src 'sha256-{STYLE_HASH}'; form-action 'self'; base-uri 'none'; "
               "frame-ancestors 'none'; sandbox allow-forms allow-same-origin",
               # The browser may otherwise look up site names it sees in the page on its own, and a
               # looked-up name can carry data out. nosniff: the page is only ever read as HTML.
               "X-DNS-Prefetch-Control": "off", "X-Content-Type-Options": "nosniff"}
PAGE = "<!doctype html><meta name=viewport content='width=device-width'><title>{title}</title><style>{style}</style><body>"


def say(status, title, text):
    return {"statusCode": status, "headers": HEADERS,
            "body": PAGE.format(title=title, style=STYLE) + f"<h1>{title}</h1><p>{text}</p>"}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would send the request (and its secret) somewhere nobody declared."""
    def redirect_request(self, *args):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(app, read):
    """GET one declared URL. Returns the text, or None if anything at all goes wrong."""
    try:
        headers, secret = {"User-Agent": "small-cloud"}, None
        if read.get("secret"):
            found = SSM.get_parameter(Name=f"/small-cloud/{app}/{read['secret']}", WithDecryption=True)
            stored = json.loads(found["Parameter"]["Value"])
            # A secret only goes to the site it was saved for, even if a later deploy changes the URL.
            if stored["host"] != urlsplit(read["url"]).hostname:
                raise PermissionError("secret was saved for another site")
            secret = stored["value"]
            headers["Authorization"] = f"Bearer {secret}"
        deadline, body = time.monotonic() + READ_SECONDS, b""
        with OPENER.open(urllib.request.Request(read["url"], headers=headers), timeout=READ_SECONDS) as reply:
            while len(body) <= READ_BYTES:
                piece = reply.read1(65536)
                if not piece:
                    break
                body += piece
                if time.monotonic() > deadline:  # the timeout above doesn't stop a slow trickle
                    raise TimeoutError
        if len(body) > READ_BYTES:
            raise ValueError("too big")
        text = body.decode(errors="replace")
        if secret and secret in text:  # some sites repeat your request back to you
            raise PermissionError("reply contains the secret")
        return text
    except Exception as e:  # only the kind of error is logged: its message could contain the secret
        print(f"app {app} read {read.get('name')} failed: {type(e).__name__}")
        return None


def load_saved(app):
    """(what the app saved, as JSON text, and its version number). ("{}", 0) before the first save."""
    item = DATA.get_item(Key={"app": app}, ConsistentRead=True).get("Item")
    return (item["saved"], item["ver"]) if item else ("{}", 0)


def store(app, text, version):
    """Save, but only if nobody else has saved since this version was read. False if somebody has."""
    unchanged = ({"ConditionExpression": "ver = :old", "ExpressionAttributeValues": {":old": version}}
                 if version else {"ConditionExpression": "attribute_not_exists(ver)"})
    try:
        DATA.put_item(Item={"app": app, "saved": text, "ver": version + 1}, **unchanged)
        return True
    except DATA.meta.client.exceptions.ConditionalCheckFailedException:
        return False


def viewer_line(reads, saves):
    """What the viewer is told, on every app page, in the gateway's words."""
    if not reads:
        line = "this app reads nothing from outside."
    else:
        items = "; ".join(f"<b>{html.escape(urlsplit(r['url']).hostname)}</b> ({html.escape(r['why'])})" for r in reads)
        line = f"this app reads from {items}. It has no other way out."
    if saves:
        line += " <b>It saves things that other people with access to it can see.</b>"
    return f"<p id=sc-reads>small-cloud: {line}</p>"


def contain(page):
    """Turn off the few bits of plain HTML that can draw on top of earlier content without any CSS (svg,
    math, popover), act by themselves without a click (<meta> refresh, <link> prefetch), or copy the
    gateway's own line (its id)."""
    page = re.sub(r"<(?=/?(?:svg|math|meta|link)\b)", "&lt;", page, flags=re.I)
    return re.sub(r"popover|commandfor|sc-reads", "blocked", page, flags=re.I)


def record(app, viewer, result):
    """One line per visit in the gateway's log: who, which app, what happened. Never the token."""
    print(json.dumps({"sc_access": result, "app": app, "viewer": viewer, "at": int(time.time())}))


def under_limit(grant):
    """Count this request on the link's grant. False once the link has used up this minute."""
    minute = int(time.time()) // 60
    if grant.get("rl_minute") == minute and grant.get("rl_count", 0) >= PER_MINUTE:
        return False  # already full: refuse without writing anything
    # The conditions make each write atomic, so requests arriving together can't slip past the limit.
    add = {"UpdateExpression": "SET rl_count = rl_count + :one",
           "ConditionExpression": "rl_minute = :m AND rl_count < :max",
           "ExpressionAttributeValues": {":m": minute, ":one": 1, ":max": PER_MINUTE}}
    start = {"UpdateExpression": "SET rl_minute = :m, rl_count = :one",
             "ConditionExpression": "attribute_not_exists(rl_minute) OR rl_minute < :m",
             "ExpressionAttributeValues": {":m": minute, ":one": 1}}
    # Add to this minute's count, or start a new minute. If another request started it first, add again.
    for change in (add, start, add):
        try:
            TABLE.update_item(Key={"token_hash": grant["token_hash"]}, **change)
            return True
        except TABLE.meta.client.exceptions.ConditionalCheckFailedException:
            pass
    return False


def verify_passkey(data):
    """Ask the passkey function (passkey/verify.mjs) whether the browser's reply is genuine."""
    reply = LAMBDA.invoke(FunctionName="small-cloud-passkey", Payload=json.dumps(data))
    return json.loads(reply["Payload"].read())


def lambda_handler(event, context):
    app = event.get("rawPath", "/").strip("/")
    token = (event.get("queryStringParameters") or {}).get("t", "")
    grant = find_grant(TABLE, token, app) if re.fullmatch(r"[a-z0-9-]{1,30}", app) else None
    if not grant:
        record(app[:30], None, "refused")
        return say(403, "No access", "This link doesn't work, or access was taken away.")
    if not under_limit(grant):
        record(app, grant["name"], "rate-limited")
        return say(429, "Too many requests", "This link was used too often. Wait a minute, then reload.")
    waiting = claim_step(TABLE, grant, event)
    if waiting:
        usual = "claim" if waiting["statusCode"] != 403 else "other-device"
        record(app, grant["name"], waiting.pop("sc_log", usual))
        return waiting

    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode(errors="replace")
    waiting = passkey_step(TABLE, grant, event, body, verify_passkey)
    if waiting:
        usual = "passkey" if waiting["statusCode"] == 200 else "passkey-refused"
        record(app, grant["name"], waiting.pop("sc_log", usual))
        return waiting

    posted = event.get("requestContext", {}).get("http", {}).get("method") == "POST"
    form = parse_qs(body) if posted else {}
    # Only reached after every access check, so a refused visit causes no outside request.
    manifest = TABLE.get_item(Key={"token_hash": f"manifest#{app}"}, ConsistentRead=True).get("Item", {})
    reads, saves = manifest.get("reads", []), manifest.get("saves", False)
    data = {r["name"]: fetch(app, r) for r in reads}
    saved, version = load_saved(app) if saves else ("{}", 0)
    try:
        reply = LAMBDA.invoke(FunctionName=f"small-cloud-app-{app}", Payload=json.dumps(
            {"viewer": grant["name"], "form": form, "data": data, "saved": json.loads(saved)}))
        out = json.loads(reply["Payload"].read())
    except Exception as e:  # the app is missing, too busy, or sent back something unreadable
        print(f"app {app} could not be run: {type(e).__name__}")
        reply, out = {}, None
    if (reply.get("FunctionError") or not isinstance(out, dict) or not isinstance(out.get("html"), str)
            or not isinstance(out.get("saved"), (dict, type(None)))):
        record(app, grant["name"], "app-error")
        return say(502, "This tool hit an error", "Tell the person who shared it with you.")
    # Only a POST can change what is saved, so just opening a link never does.
    if saves and posted and out.get("saved") is not None:
        new = json.dumps(out["saved"])
        if len(new) > SAVE_BYTES:
            record(app, grant["name"], "save-too-big")
            return say(413, "This tool is full", "Nothing was saved. Tell the person who shared it with you.")
        if new != saved and not store(app, new, version):
            record(app, grant["name"], "save-clash")
            return say(409, "Someone else just saved",
                       "Yours was not saved. <a href=''>Reload the page</a> and try again.")
    record(app, grant["name"], "opened")
    # Only the app's HTML and saved data are used. It can't set headers or cookies.
    return {"statusCode": 200, "headers": APP_HEADERS,
            "body": PAGE.format(title=app, style=STYLE) + viewer_line(reads, saves) + contain(out["html"])}
