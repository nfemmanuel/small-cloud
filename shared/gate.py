"""The one access check every tool uses. deploy.py copies this file into each tool's zip."""
import hashlib
import os
import secrets
import time

# Headers for every page: don't keep a copy, and don't send the link (token included) to other sites.
HEADERS = {"Content-Type": "text/html; charset=utf-8",
           "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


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
    if event.get("requestContext", {}).get("http", {}).get("method") != "POST":
        return {"statusCode": 200, "headers": HEADERS,
                "body": "<h1>This link is just for you</h1><p>It will only work on the device you open it on.</p>"
                        "<form method=post><button>Open on this device</button></form>"}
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
