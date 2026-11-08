"""Demo video behind a per-person link, served from NF's own machine.

The function checks the link's token against the grants table, like the Rivals tool.
A valid grant gets a page with the video, whose source is NF's machine (ORIGIN_URL)
with a signature that expires in 2 hours. The file itself never leaves that machine.
"""
import hashlib
import hmac
import html
import os
import time

import boto3  # package-provided: AWS SDK, already installed in the Lambda runtime

TABLE = boto3.resource("dynamodb").Table(os.environ["GRANTS_TABLE"])
ORIGIN, SECRET = os.environ["ORIGIN_URL"].rstrip("/"), os.environ["ORIGIN_SECRET"].encode()
BACKUP = os.environ.get("BACKUP_URL", "")  # copy hosted elsewhere, used when NF's machine is off
FILE = "/sprint-1-demo.mp4"


def lambda_handler(event, context):
    token = (event.get("queryStringParameters") or {}).get("t", "")
    grant = TABLE.get_item(Key={"token_hash": hashlib.sha256(token.encode()).hexdigest()}).get("Item")
    head = ("<!doctype html><meta name=viewport content='width=device-width'><title>Sprint 1 demo</title>"
            "<body style='font-family:sans-serif;max-width:900px;margin:2em auto;padding:0 1em'>")
    if not grant or grant.get("revoked"):
        return {"statusCode": 403, "headers": {"Content-Type": "text/html; charset=utf-8"},
                "body": head + "<h1>No access</h1><p>This link doesn't work, or access was taken away.</p>"}
    exp = str(int(time.time()) + 7200)
    sig = hmac.new(SECRET, f"{FILE}|{exp}".encode(), hashlib.sha256).hexdigest()
    src = f"{ORIGIN}{FILE}?exp={exp}&sig={sig}"
    return {"statusCode": 200, "headers": {"Content-Type": "text/html; charset=utf-8"},
            "body": head + f"<h1>Sprint 1 demo</h1><p>Shared with {html.escape(grant['name'])}. "
            "This video is served from my own computer; the cloud only checks your link.</p>"
            f"<video id=v controls style='width:100%' src='{src}'></video>"
            f"<p id=note></p><script>const v=document.getElementById('v');v.onerror=()=>{{"
            f"v.src={BACKUP!r};document.getElementById('note').textContent="
            f"'My computer seems to be off, so this is playing the backup copy.'}};</script>"
            f"<p><a href='{src}'>Open the video directly</a> (the link expires after 2 hours; reload this page for a new one).</p>"}
