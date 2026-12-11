"""Give one person their own link to a tool, take it away, or list who has access.

Usage (from repo root):
  python scripts/share.py add rivals "Ana"      prints Ana's personal link
  python scripts/share.py add rivals "Ana" --claim   link locks to the first device that opens it
  python scripts/share.py add comp "Ana" --days 7     link stops working after 7 days
  python scripts/share.py add comp "Ana" --passkey    first visit creates a passkey; later visits need it
  python scripts/share.py revoke rivals "Ana"   Ana's link stops working at once
  python scripts/share.py list rivals
Only a hash of each link's token is stored, so the table never holds a working link.
"""
import hashlib
import json
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone

TABLE, PROFILE = "small-cloud-grants", "school"


def aws(*args):
    r = subprocess.run(["aws", *args, "--profile", PROFILE, "--output", "json"], capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr)
    return json.loads(r.stdout) if r.stdout.strip() else None


def grants(tool):
    items = aws("dynamodb", "scan", "--table-name", TABLE)["Items"]
    return [i for i in items if i.get("tool", {}).get("S") == tool]  # app manifests have no tool


def expiry():
    if "--days" not in sys.argv:
        return {}
    days = float(sys.argv[sys.argv.index("--days") + 1])
    return {"expires": {"N": str(int(time.time() + days * 86400))}}


cmd, tool = sys.argv[1], sys.argv[2]
now = datetime.now(timezone.utc).isoformat(timespec="seconds")
if cmd == "add":
    name, token = sys.argv[3], secrets.token_urlsafe(24)
    is_app = subprocess.run(["aws", "lambda", "get-function", "--function-name", f"small-cloud-app-{tool}",
                             "--profile", PROFILE], capture_output=True).returncode == 0
    if "--passkey" in sys.argv and not is_app:  # standalone tools would silently ignore it
        raise SystemExit(f"--passkey only works for apps behind the gateway, and '{tool}' isn't one.")
    aws("dynamodb", "put-item", "--table-name", TABLE, "--item", json.dumps({
        "token_hash": {"S": hashlib.sha256(token.encode()).hexdigest()},
        "tool": {"S": tool}, "name": {"S": name}, "created": {"S": now},
        **({"claim": {"BOOL": True}} if "--claim" in sys.argv else {}),
        **({"need_passkey": {"BOOL": True}} if "--passkey" in sys.argv else {}),
        **expiry()}))
    if is_app:  # apps live behind the gateway, at <gateway>/<app>
        url = aws("lambda", "get-function-url-config", "--function-name", "small-cloud-gateway")["FunctionUrl"] + tool
    else:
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
