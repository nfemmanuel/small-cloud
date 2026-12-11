"""Rivals team-comp checker, written as a plain app: no AWS, no access checks, no tokens.

handle(request) gets {"viewer": name, "form": {field: [values]}} and returns HTML.
"""
import html
import json

HEROES = json.load(open("heroes.json", encoding="utf-8"))["rows"]
TEAM_UPS = json.load(open("team_ups.json", encoding="utf-8"))["rows"]
NAMES = {h["id"]: h["name"] for h in HEROES}


def handle(request):
    picked = [h for h in request["form"].get("h", []) if h in NAMES][:6]
    out = [f"<h1>Team comp checker</h1><p>Shared with {html.escape(request['viewer'])}. "
           "Pick up to six heroes and press Check.</p>"
           "<p><small>This tool sees your name and the heroes you tick, saves neither, "
           "and has no connection to the internet.</small></p><form method=post>"]
    for role in ("Vanguard", "Duelist", "Strategist"):
        out.append(f"<h3>{role}</h3>")
        for h in HEROES:
            if role in h["roles"]:
                checked = " checked" if h["id"] in picked else ""
                out.append(f"<label style='display:inline-block;width:48%'><input type=checkbox "
                           f"name=h value={h['id']}{checked}> {html.escape(h['name'])}</label>")
    out.append("<p><button>Check</button></p></form>")
    if picked:
        roles = {}
        for h in HEROES:
            if h["id"] in picked:
                for r in h["roles"]:
                    roles[r] = roles.get(r, 0) + 1
        active = [u for u in TEAM_UPS if u["anchor_id"] in picked and u["partner_id"] in picked]
        out.append("<h2>Your comp</h2><p>" + ", ".join(f"{r}: {n}" for r, n in roles.items()) + "</p>")
        out.append("<h3>Active team-ups</h3>" + ("".join(
            f"<p><b>{html.escape(u['name'])}</b> ({NAMES[u['anchor_id']]} + {NAMES[u['partner_id']]}): "
            f"{html.escape(u['effect'])}</p>" for u in active) or "<p>None.</p>"))
    return "".join(out)
