"""Give one person their own link to a tool, take it away, or list who has access.

Usage (from repo root):
  python scripts/share.py add rivals "Ana"      prints Ana's personal link
  python scripts/share.py add rivals "Ana" --claim   link locks to the first device that opens it
  python scripts/share.py revoke rivals "Ana"   Ana's link stops working at once
  python scripts/share.py list rivals
Only a hash of each link's token is stored, so the table never holds a working link.
"""
import hashlib
import json
import secrets
import subprocess
import sys
from datetime import datetime, timezone

TABLE, PROFILE = "small-cloud-grants", "school"


def aws(*args):
    r = subprocess.run(["aws", *args, "--profile", PROFILE, "--output", "json"], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr)
    return json.loads(r.stdout) if r.stdout.strip() else None


def grants(tool):
    items = aws("dynamodb", "scan", "--table-name", TABLE)["Items"]
    return [i for i in items if i["tool"]["S"] == tool]


cmd, tool = sys.argv[1], sys.argv[2]
now = datetime.now(timezone.utc).isoformat(timespec="seconds")
if cmd == "add":
    name, token = sys.argv[3], secrets.token_urlsafe(24)
    aws("dynamodb", "put-item", "--table-name", TABLE, "--item", json.dumps({
        "token_hash": {"S": hashlib.sha256(token.encode()).hexdigest()},
        "tool": {"S": tool}, "name": {"S": name}, "created": {"S": now},
        **({"claim": {"BOOL": True}} if "--claim" in sys.argv else {})}))
    url = aws("lambda", "get-function-url-config", "--function-name", f"small-cloud-{tool}")["FunctionUrl"]
    print(f"{name}'s link: {url}?t={token}")
elif cmd == "revoke":
    name = sys.argv[3]
    hit = [g for g in grants(tool) if g["name"]["S"] == name and "revoked" not in g]
    for g in hit:
        aws("dynamodb", "update-item", "--table-name", TABLE, "--key", json.dumps({"token_hash": g["token_hash"]}),
            "--update-expression", "SET revoked = :r", "--expression-attribute-values", json.dumps({":r": {"S": now}}))
    print(f"revoked {len(hit)} link(s) for {name}")
elif cmd == "list":
    for g in grants(tool):
        print(g["name"]["S"], "created", g["created"]["S"], "REVOKED " + g["revoked"]["S"] if "revoked" in g else "active")
