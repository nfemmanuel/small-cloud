"""Serve files from this machine, but only to requests the cloud has signed.

The Lambda gate checks a person's link, then redirects them here with
?exp=<unix time>&sig=<HMAC of path and exp>. This server recomputes the HMAC with the
shared secret and serves the file only if it matches and hasn't expired. Anything else
gets a 403. Expose it with Tailscale Funnel.

Usage:  python scripts/origin.py [--port 8787]
Files:  ~/.small-cloud/served/   secret: ~/.small-cloud/origin-secret (never in the repo)
"""
import argparse
import hashlib
import hmac
import time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HOME = Path.home() / ".small-cloud"
SECRET = (HOME / "origin-secret").read_text().strip().encode()


class Signed(SimpleHTTPRequestHandler):
    def _ok(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        exp, sig = q.get("exp", [""])[0], q.get("sig", [""])[0]
        want = hmac.new(SECRET, f"{u.path}|{exp}".encode(), hashlib.sha256).hexdigest()
        return exp.isdigit() and int(exp) > time.time() and hmac.compare_digest(sig, want)

    def do_GET(self):
        if not self._ok():
            self.send_error(403, "Link expired or not signed. Open your personal link again.")
            return
        self.path = urlsplit(self.path).path  # drop the query before serving the file
        super().do_GET()

    def do_HEAD(self):
        self.do_GET()


p = argparse.ArgumentParser()
p.add_argument("--port", type=int, default=8787)
a = p.parse_args()
print(f"serving {HOME / 'served'} on 127.0.0.1:{a.port}")
ThreadingHTTPServer(("127.0.0.1", a.port), partial(Signed, directory=str(HOME / "served"))).serve_forever()
