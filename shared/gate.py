"""The one access check every tool uses. deploy.py copies this file into each tool's zip."""
import base64
import hashlib
import os
import re
import secrets
import time
from urllib.parse import parse_qs

# Headers for every page: don't keep a copy, and don't send the link (token included) to other sites.
HEADERS = {"Content-Type": "text/html; charset=utf-8",
           "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
CODE_TRIES = 5  # wrong setup codes a link takes before it locks for good
LOCKED = "too many wrong codes: ask the person who sent the link for a new one"


def find_grant(table, token, tool=None):
    """Return the grant for this link, or None if it's unknown, revoked, expired, or for another tool."""
    # The gateway says which app it wants. A standalone tool is named by its function: small-cloud-<tool>.
    tool = tool or os.environ["AWS_LAMBDA_FUNCTION_NAME"].removeprefix("small-cloud-")
    # ConsistentRead: always see the latest write, so a revoke or a just-made passkey counts at once.
    grant = table.get_item(Key={"token_hash": hashlib.sha256(token.encode()).hexdigest()},
                           ConsistentRead=True).get("Item")
    if not grant or grant.get("revoked") or grant.get("tool") != tool:
        return None
    if "expires" in grant and time.time() > int(grant["expires"]):
        return None
    return grant


def _hash(text):
    return hashlib.sha256(text.encode()).hexdigest()


def check_code(table, grant, code):
    """For links made with a setup code, asked only when the link is first set up.

    Returns None if the code is right (or the link has none), otherwise what is wrong.
    """
    if "code_hash" not in grant:
        return None
    if int(grant.get("code_tries", 0)) >= CODE_TRIES:
        return LOCKED
    code = "".join(str(code or "").split())
    if not re.fullmatch(r"[0-9]{6}", code):
        return "enter the 6-digit code"  # can't be right, so it doesn't use up a try
    key = {"token_hash": grant["token_hash"]}
    try:
        # Each guess is counted before it is looked at, in one conditional write, so guesses
        # arriving together can't get more than CODE_TRIES of them looked at.
        table.update_item(Key=key, UpdateExpression="ADD code_tries :n",
                          ConditionExpression="attribute_not_exists(code_tries) OR code_tries < :max",
                          ExpressionAttributeValues={":n": 1, ":max": CODE_TRIES})
    except table.meta.client.exceptions.ConditionalCheckFailedException:
        return LOCKED
    if not secrets.compare_digest(_hash(grant["token_hash"] + code), grant["code_hash"]):
        return "wrong code"
    # It was right, so give the try back.
    table.update_item(Key=key, UpdateExpression="ADD code_tries :n", ExpressionAttributeValues={":n": -1})
    return None


def claim_step(table, grant, event):
    """For links made with --claim: the first device to press the button keeps the link.

    Returns None when the request may go on to the tool, otherwise the response to send back.
    A button (POST) does the claiming, so chat apps that preview a link can't use it up.
    """
    if not grant.get("claim"):
        return None
    name = "sc_" + grant["token_hash"][:16]  # cookie name, one per link
    cookies = dict(c.split("=", 1) for c in event.get("cookies", []) if "=" in c)
    taken = {"statusCode": 403, "headers": HEADERS,
             "body": "<h1>Already opened on another device</h1><p>Ask the person who sent it for a new link.</p>"}
    if grant.get("claimed"):
        return None if _hash(cookies.get(name, "")) == grant["claimed"] else taken
    box = ("<p>Type the 6-digit code you were given. It is not part of the link.</p>"
           "<p><input name=code required inputmode=numeric autocomplete=one-time-code maxlength=7></p>"
           if "code_hash" in grant else "")
    ask = ("<h1>This link is just for you</h1><p>It will only work on the device you open it on.</p>"
           f"<form method=post>{box}<button>Open on this device</button></form>")
    locked = {"statusCode": 403, "headers": HEADERS, "body": f"<h1>This link is locked</h1><p>{LOCKED}.</p>"}
    if int(grant.get("code_tries", 0)) >= CODE_TRIES:
        return {**locked, "sc_log": "code-locked"}
    if event.get("requestContext", {}).get("http", {}).get("method") != "POST":
        return {"statusCode": 200, "headers": HEADERS, "body": ask}
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode(errors="replace")
    problem = check_code(table, grant, parse_qs(body).get("code", [""])[0])
    if problem == LOCKED:
        return {**locked, "sc_log": "code-locked"}
    if problem:
        return {"statusCode": 403, "headers": HEADERS, "body": f"{ask}<p>{problem}</p>", "sc_log": "wrong-code"}
    secret = secrets.token_urlsafe(24)
    try:
        # The condition makes two devices racing for the same link impossible: only one write succeeds.
        table.update_item(Key={"token_hash": grant["token_hash"]}, UpdateExpression="SET claimed = :c",
                          ConditionExpression="attribute_not_exists(claimed)",
                          ExpressionAttributeValues={":c": _hash(secret)})
    except table.meta.client.exceptions.ConditionalCheckFailedException:
        return taken
    # Send the browser back to the same address, now carrying its cookie.
    return {"statusCode": 303, "headers": {**HEADERS, "Location": "?" + event.get("rawQueryString", "")},
            "cookies": [f"{name}={secret}; Max-Age=31536000; Path=/; Secure; HttpOnly; SameSite=Lax"]}
