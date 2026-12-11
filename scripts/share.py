"""Give one person their own link to a tool, take it away, or list who has access.

Usage (from repo root):
  python scripts/share.py add rivals "Ana"      prints Ana's personal link
  python scripts/share.py add rivals "Ana" --claim   link locks to the first device that opens it
  python scripts/share.py add comp "Ana" --days 7     link stops working after 7 days
  python scripts/share.py add comp "Ana" --passkey    first visit creates a passkey; later visits need it
  python scripts/share.py revoke rivals "Ana"   Ana's link stops working at once
  python scripts/share.py list rivals
The same things in a web page:  python scripts/sc.py share
Only a hash of each link's token is stored, so the table never holds a working link.
"""
import hashlib
import json
import secrets
import sys
import time
from datetime import datetime, timezone

import sc  # ours: scripts/sc.py, for the AWS command and the table name


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def grants(tool):
    items = sc.aws("dynamodb", "scan", "--table-name", sc.TABLE)["Items"]
    return [i for i in items if i.get("tool", {}).get("S") == tool]  # app manifests have no tool


def add(tool, name, claim=False, passkey=False, days=None):
    """Make one person's link and return it. The token is in the returned link and nowhere else."""
    is_app = bool(sc.aws("lambda", "get-function", "--function-name", f"small-cloud-app-{tool}", ok_fail=True))
    if passkey and not is_app:  # standalone tools would silently ignore it
        raise SystemExit(f"--passkey only works for apps behind the gateway, and '{tool}' isn't one.")
    # Apps live behind the gateway, at <gateway>/<app>. A standalone tool has its own address.
    function = sc.GATEWAY if is_app else f"small-cloud-{tool}"
    url = sc.aws("lambda", "get-function-url-config", "--function-name", function)["FunctionUrl"]
    token = secrets.token_urlsafe(24)
    sc.aws("dynamodb", "put-item", "--table-name", sc.TABLE, "--item", json.dumps({
        "token_hash": {"S": hashlib.sha256(token.encode()).hexdigest()},
        "tool": {"S": tool}, "name": {"S": name}, "created": {"S": now()},
        **({"claim": {"BOOL": True}} if claim else {}),
        **({"need_passkey": {"BOOL": True}} if passkey else {}),
        **({} if days is None else {"expires": {"N": str(int(time.time() + days * 86400))}})}))
    return f"{url}{tool if is_app else ''}?t={token}"


def revoke(tool, name):
    """Stop every link this person has for the tool. Returns how many."""
    hit = [g for g in grants(tool) if g["name"]["S"] == name and "revoked" not in g]
    for g in hit:
        sc.aws("dynamodb", "update-item", "--table-name", sc.TABLE, "--key",
               json.dumps({"token_hash": g["token_hash"]}), "--update-expression", "SET revoked = :r",
               "--expression-attribute-values", json.dumps({":r": {"S": now()}}))
    return len(hit)


if __name__ == "__main__":
    cmd, tool = sys.argv[1], sys.argv[2]
    if cmd == "add":
        name = sys.argv[3]
        days = float(sys.argv[sys.argv.index("--days") + 1]) if "--days" in sys.argv else None
        link = add(tool, name, claim="--claim" in sys.argv, passkey="--passkey" in sys.argv, days=days)
        print(f"{name}'s link: {link}")
    elif cmd == "revoke":
        print(f"revoked {revoke(tool, sys.argv[3])} link(s) for {sys.argv[3]}")
    elif cmd == "list":
        for g in grants(tool):
            print(g["name"]["S"], "created", g["created"]["S"],
                  "REVOKED " + g["revoked"]["S"] if "revoked" in g else "active")
