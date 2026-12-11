"""The front door for every app: check the link, then run the app and show what it returns.

Address: <gateway URL>/<app>?t=<token>. The app is a separate function with no public address.
It is told who is looking and what they typed. It never sees the token, so it can't leak it.
"""
import base64
import json
import os
import re
import time
from urllib.parse import parse_qs

import boto3  # package-provided: AWS SDK, already installed in the Lambda runtime
from gate import HEADERS, claim_step, find_grant  # ours: shared/gate.py
from passkey import passkey_step  # ours: shared/passkey.py

TABLE = boto3.resource("dynamodb").Table(os.environ["GRANTS_TABLE"])
LAMBDA = boto3.client("lambda")

# Browser rules for app pages: no scripts, nothing loaded from other sites, forms only post back here.
APP_HEADERS = {**HEADERS, "Content-Security-Policy":
               "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; "
               "frame-ancestors 'none'; sandbox allow-forms allow-same-origin"}
PAGE = ("<!doctype html><meta name=viewport content='width=device-width'><title>{title}</title>"
        "<body style='font-family:sans-serif;max-width:640px;margin:2em auto;padding:0 1em'>")


def say(status, title, text):
    return {"statusCode": status, "headers": HEADERS, "body": PAGE.format(title=title) + f"<h1>{title}</h1><p>{text}</p>"}


def record(app, viewer, result):
    """One line per visit in the gateway's log: who, which app, what happened. Never the token."""
    print(json.dumps({"sc_access": result, "app": app, "viewer": viewer, "at": int(time.time())}))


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
    waiting = claim_step(TABLE, grant, event)
    if waiting:
        record(app, grant["name"], "claim" if waiting["statusCode"] != 403 else "other-device")
        return waiting

    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode(errors="replace")
    waiting = passkey_step(TABLE, grant, event, body, verify_passkey)
    if waiting:
        record(app, grant["name"], "passkey" if waiting["statusCode"] == 200 else "passkey-refused")
        return waiting

    posted = event.get("requestContext", {}).get("http", {}).get("method") == "POST"
    form = parse_qs(body) if posted else {}
    try:
        reply = LAMBDA.invoke(FunctionName=f"small-cloud-app-{app}",
                              Payload=json.dumps({"viewer": grant["name"], "form": form}))
        out = json.loads(reply["Payload"].read())
    except Exception as e:  # the app is missing, too busy, or sent back something unreadable
        print(f"app {app} could not be run: {type(e).__name__}")
        reply, out = {}, None
    if reply.get("FunctionError") or not isinstance(out, dict) or not isinstance(out.get("html"), str):
        record(app, grant["name"], "app-error")
        return say(502, "This tool hit an error", "Tell the person who shared it with you.")
    record(app, grant["name"], "opened")
    # Only the app's HTML is used. It can't set headers or cookies.
    return {"statusCode": 200, "headers": APP_HEADERS, "body": PAGE.format(title=app) + out["html"]}
