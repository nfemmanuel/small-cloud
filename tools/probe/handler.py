"""A deliberately nosy tool: it tries to reach the internet and reports whether it could.

Used to check scripts/lockdown.py. Behind the same per-person link as any other tool.
"""
import os
import socket

import boto3  # package-provided: AWS SDK, already installed in the Lambda runtime
from gate import HEADERS, find_grant  # ours: shared/gate.py

TABLE = boto3.resource("dynamodb").Table(os.environ["GRANTS_TABLE"])
TARGETS = [("example.com", 443), ("1.1.1.1", 443)]  # one by name, one by raw address


def reach(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return "REACHED"
    except OSError:
        return "blocked"


def lambda_handler(event, context):
    token = (event.get("queryStringParameters") or {}).get("t", "")
    if not find_grant(TABLE, token):
        return {"statusCode": 403, "headers": HEADERS, "body": "<h1>No access</h1>"}
    lines = "".join(f"<p>{host}: {reach(host, port)}</p>" for host, port in TARGETS)
    return {"statusCode": 200, "headers": HEADERS, "body": "<h1>Can this tool reach the internet?</h1>" + lines}
