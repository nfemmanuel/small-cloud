"""The share box: a web page on your own computer to see, add and remove who can open an app.

Usage (from repo root):  python scripts/sc.py share       Ctrl+C stops it.
It uses your AWS credentials, so only you can reach it:
  - it listens on 127.0.0.1, which other computers can't connect to;
  - every page and button needs the random key in the address printed at start, so another website
    open in your browser can't press the buttons;
  - it answers only to the names 127.0.0.1 and localhost, so a website can't point its own name here.
A new link and its setup code are shown once, on the page that made them. They are never saved or logged.
"""
import html
import secrets
import sys
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import sc  # ours: scripts/sc.py
import share  # ours: scripts/share.py

CODE_TRIES = 5  # same number as shared/gate.py, which does the locking

PORT = 8898
PREFIX = "small-cloud-app-"  # every app behind the gateway is a function with this name in front
PROTECTION = {"passkey": "Passkey (only their device, after fingerprint, face or PIN)",
              "device": "Locked to the first device that opens it",
              "plain": "Plain link (anyone who has it can open it)"}
DAYS = {"1": "1 day", "7": "7 days", "30": "30 days", "never": "Never expires"}
STYLE = ("body{font-family:sans-serif;max-width:760px;margin:2em auto;padding:0 1em;color:#111}"
         "table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.35em .5em;border-bottom:1px solid #ddd}"
         "nav a{display:inline-block;padding:.3em .7em;margin:0 .3em .3em 0;border:1px solid #bbb;border-radius:1em;"
         "text-decoration:none;color:#111}nav a.on{background:#111;color:#fff}"
         "input,select,button{font:inherit;padding:.3em .5em}form{margin:0}"
         "#new{background:#eef7ee;border:1px solid #9c9;padding:0 1em 1em;margin:1em 0}#link{width:75%}"
         "summary{margin-top:.8em;cursor:pointer}.quiet{color:#666;font-size:small}")
# Swaps the address for a plain GET, so reloading after adding someone doesn't send the form again.
# Then makes the Copy button work.
SCRIPT = ("const home=document.body.dataset.home;if(home)history.replaceState(null,'',home);"
          "const b=document.getElementById('copy');if(b)b.onclick=async()=>{"
          "await navigator.clipboard.writeText(document.getElementById('link').value);b.textContent='Copied'}")


def apps():
    found = sc.aws("lambda", "list-functions")["Functions"]
    return sorted(f["FunctionName"].removeprefix(PREFIX) for f in found if f["FunctionName"].startswith(PREFIX))


def person(grant):
    """One row of the access list, in plain words."""
    expires = int(grant["expires"]["N"]) if "expires" in grant else None
    state = "revoked" if "revoked" in grant else "expired" if expires and time.time() > expires else "active"
    # Whether the first visit has happened: a passkey link set up when its person says they never opened
    # it was opened by someone else first.
    how = ("passkey, " + ("set up" if "pk_public" in grant else "not set up yet") if "need_passkey" in grant
           else "locked to device, " + ("opened" if "claimed" in grant else "not opened yet") if "claim" in grant
           else "plain")
    if ("code_hash" in grant and "pk_public" not in grant and "claimed" not in grant
            and int(grant.get("code_tries", {}).get("N", 0)) >= CODE_TRIES):
        how += ", LOCKED by wrong codes: make a new link"
    return {"name": grant["name"]["S"], "state": state, "how": how,
            "expires": time.strftime("%b %d %H:%M", time.localtime(expires)) if expires else "never"}


def table(headings, rows):
    head = "".join(f"<th>{h}</th>" for h in headings)
    return f"<table><tr>{head}</tr>" + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</table>"


def options(choices, chosen):
    return "".join(f"<option value={k}{' selected' if k == chosen else ''}>{v}</option>" for k, v in choices.items())


def app_part(key, app, new):
    """Everything about the chosen app. new is (name, link, setup code or None) right after adding someone."""
    hidden = f"<input type=hidden name=k value='{key}'><input type=hidden name=app value='{app}'>"
    out = ""
    if new:
        name, link, code = (html.escape(x or "") for x in new)
        out += (f"<div id=new><h2>Link for {name}</h2><p>Send it to them now. It is shown only this once.</p>"
                f"<input id=link readonly value='{link}'> <button id=copy type=button>Copy</button>"
                + (f"<p>Setup code: <b id=code>{code}</b></p><p>Tell them the code a different way than the link "
                   "(say it, or use another app). They type it once, on their first visit.</p>" if code else "")
                + "</div>")
    people = [person(g) for g in sorted(share.grants(app), key=lambda g: g["created"]["S"], reverse=True)]
    active = [p for p in people if p["state"] == "active"]
    ended = [p for p in people if p["state"] != "active"]
    out += "<h2>Who has access</h2>"
    out += table(["Name", "Link is", "Expires", ""], [
        [html.escape(p["name"]), p["how"], p["expires"],
         f"<form method=post action=/remove>{hidden}<input type=hidden name=name value='{html.escape(p['name'])}'>"
         "<button>Remove</button></form>"] for p in active]) if active else "<p>Nobody yet.</p>"
    if ended:
        out += f"<details><summary>{len(ended)} link(s) that no longer work</summary>" + table(
            ["Name", "Link was", "Expires", "Status"],
            [[html.escape(p["name"]), p["how"], p["expires"], p["state"]] for p in ended]) + "</details>"
    out += (f"<h2>Add a person</h2><form method=post action=/add>{hidden}"
            "<p><input name=name required maxlength=40 placeholder='Their name' autocomplete=off></p>"
            f"<p><select name=how>{options(PROTECTION, 'passkey')}</select> "
            f"<select name=days>{options(DAYS, '7')}</select> <button>Make their link</button></p>"
            "<p class=quiet><input type=checkbox name=nocode value=yes id=nocode> <label for=nocode>No setup code "
            "(otherwise passkey and device links ask for a 6-digit code on the first visit)</label></p></form>")
    seen = [v for v in sc.visits(hours=7 * 24) if v["app"] == app][-15:]
    out += "<h2>Recent visits</h2>"
    out += table(["When", "Who", "What happened"], [
        [time.strftime("%b %d %H:%M", time.localtime(v["at"])), html.escape(v["viewer"] or "someone without access"),
         html.escape(v["sc_access"])] for v in reversed(seen)]) if seen else "<p>None in the last 7 days.</p>"
    return out


class Page(BaseHTTPRequestHandler):
    def reply(self, status, body, headers=()):
        nonce = secrets.token_urlsafe(12)  # lets the script below run and no other
        data = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
                f"<title>small-cloud: share</title><style>{STYLE}</style>{body}"
                f"<script nonce='{nonce}'>{SCRIPT}</script>").encode()
        self.send_response(status)
        for name, value in [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))),
                            ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"),
                            ("Content-Security-Policy", f"default-src 'none'; style-src 'unsafe-inline'; "
                             f"script-src 'nonce-{nonce}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
                            *headers]:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def allowed(self, given):
        """Both checks every request must pass. Answers 403 and returns False otherwise."""
        port = self.server.server_port
        if (self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")
                and secrets.compare_digest(given.encode(), self.server.key.encode())):
            return True
        self.reply(403, "<h1>No access</h1><p>Open the address that was printed when the share page started.</p>")
        return False

    def show(self, app, new=None):
        key, names = self.server.key, apps()
        app = app if app in names else names[0] if names else None
        home = "/?" + urlencode({"k": key, "app": app or ""})
        nav = "".join(f"<a href='/?{html.escape(urlencode({'k': key, 'app': n}))}'{' class=on' if n == app else ''}>{n}</a>"
                      for n in names)
        body = (f"<body data-home='{html.escape(home)}'><h1>Share an app</h1><nav>{nav}</nav>"
                + (app_part(key, app, new) if app else "<p>No apps yet. Run: python scripts/sc.py deploy comp</p>")
                + "<p class=quiet>This page runs only on your computer.</p>")
        self.reply(200, body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if not self.allowed(query.get("k", [""])[0]):
            return
        if url.path != "/":
            return self.reply(404, "<h1>No such page</h1>")
        self.safely(lambda: self.show(query.get("app", [""])[0]))

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        body = self.rfile.read(int(length)) if length.isdigit() and int(length) < 10_000 else b""
        form = {k: v[0] for k, v in parse_qs(body.decode(errors="replace")).items()}
        if self.allowed(form.get("k", "")):
            self.safely(lambda: self.change(form))

    def change(self, form):
        """Add or remove one person."""
        app, name = form.get("app", ""), form.get("name", "").strip()
        if app not in apps() or not (0 < len(name) <= 40 and name.isprintable()):
            return self.reply(400, "<h1>That didn't work</h1><p>Pick an app and give a name of up to 40 characters.</p>")
        if self.path == "/add":
            how, days = form.get("how"), form.get("days")
            if how not in PROTECTION or days not in DAYS:
                return self.reply(400, "<h1>That didn't work</h1><p>Unknown choice.</p>")
            link, code = share.add(app, name, claim=how == "device", passkey=how == "passkey",
                                   days=None if days == "never" else int(days), code="nocode" not in form)
            return self.show(app, new=(name, link, code))
        if self.path == "/remove":
            share.revoke(app, name)
            home = "/?" + urlencode({"k": self.server.key, "app": app})
            return self.reply(303, "", [("Location", home)])
        self.reply(404, "<h1>No such page</h1>")

    def safely(self, work):
        """Show an AWS problem on the page instead of dropping the connection."""
        try:
            work()
        except (Exception, SystemExit) as e:  # sc.aws raises SystemExit with what AWS said
            self.reply(500, f"<h1>That didn't work</h1><pre>{html.escape(str(e)[:600])}</pre>")

    def log_message(self, *args):  # the default log would print the key
        pass


class Server(ThreadingHTTPServer):
    # Off, because on Windows it would let a second program listen on the same port.
    allow_reuse_address = False


def make_server(port=PORT):
    server = Server(("127.0.0.1", port), Page)
    server.key = secrets.token_urlsafe(24)
    return server


def main():
    server = make_server()
    url = f"http://127.0.0.1:{server.server_port}/?k={server.key}"
    print(f"share page: {url}\nCtrl+C stops it.", flush=True)
    if "--no-open" not in sys.argv:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
