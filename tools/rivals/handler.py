"""Rivals team-comp checker behind a per-person link (Sprint 1 MVP).

Every request must carry ?t=<token>. The function hashes the token and looks it up
in the grants table. No grant, or a revoked one, gets a "no access" page. A valid
grant gets the tool: pick up to six heroes, see the role balance and the team-ups
that are active between them. Nothing is saved.
"""
import html
import json
import os

import boto3  # package-provided: AWS SDK, already installed in the Lambda runtime
from gate import HEADERS, claim_step, find_grant  # ours: shared/gate.py

TABLE = boto3.resource("dynamodb").Table(os.environ["GRANTS_TABLE"])
HEROES = json.load(open("heroes.json"))["rows"]
TEAM_UPS = json.load(open("team_ups.json"))["rows"]
NAMES = {h["id"]: h["name"] for h in HEROES}


def page(body, status=200):
    return {
        "statusCode": status,
        "headers": HEADERS,
        "body": "<!doctype html><meta name=viewport content='width=device-width'>"
        "<title>Team comp checker</title>"
        "<body style='font-family:sans-serif;max-width:640px;margin:2em auto;padding:0 1em'>"
        + body,
    }


def lambda_handler(event, context):
    # Function URLs give repeated query keys as one comma-joined string: h=a,b,c
    params = event.get("queryStringParameters") or {}
    token = params.get("t", "")
    grant = find_grant(TABLE, token)
    if not grant:
        return page("<h1>No access</h1><p>This link doesn't work, or access was taken away. "
                    "Ask the person who sent it for a new one.</p>", 403)

    waiting = claim_step(TABLE, grant, event)
    if waiting:
        return waiting

    picked = [h for h in params.get("h", "").split(",") if h in NAMES][:6]
    roles = {}
    for h in HEROES:
        if h["id"] in picked:
            for r in h["roles"]:
                roles[r] = roles.get(r, 0) + 1
    active = [u for u in TEAM_UPS if u["anchor_id"] in picked and u["partner_id"] in picked]

    out = [f"<h1>Team comp checker</h1><p>Shared with {html.escape(grant['name'])}. "
           "Pick up to six heroes and press Check.</p>"
           "<p><small>This tool sees your name on this link and the heroes you tick, and saves neither. "
           "Only people who were given their own link can open it.</small></p><form>",
           f"<input type=hidden name=t value='{html.escape(token)}'>"]
    for role in ("Vanguard", "Duelist", "Strategist"):
        out.append(f"<h3>{role}</h3>")
        for h in HEROES:
            if role in h["roles"]:
                checked = " checked" if h["id"] in picked else ""
                out.append(f"<label style='display:inline-block;width:48%'><input type=checkbox "
                           f"name=h value={h['id']}{checked}> {html.escape(h['name'])}</label>")
    out.append("<p><button>Check</button></p></form>")
    if picked:
        out.append("<h2>Your comp</h2><p>" + ", ".join(f"{r}: {n}" for r, n in roles.items()) + "</p>")
        out.append("<h3>Active team-ups</h3>" + ("".join(
            f"<p><b>{html.escape(u['name'])}</b> ({NAMES[u['anchor_id']]} + {NAMES[u['partner_id']]}): "
            f"{html.escape(u['effect'])}</p>" for u in active) or "<p>None.</p>"))
    return page("".join(out))
