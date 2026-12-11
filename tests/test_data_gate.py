"""The data gate, offline: a fake grants table, a fake internet, a fake secret store."""
import email.message
import io
import json
import sys
import tempfile
import unittest
import urllib.request
import urllib.response
from contextlib import redirect_stdout
from pathlib import Path

import test_hostile as base  # ours: the fake table
import test_gateway as front  # ours: the gateway with a fake Lambda client

gateway = front.gateway
sys.path.insert(0, str(base.ROOT / "scripts"))
import sc  # ours: scripts/sc.py

KEY = "made-up-value-123"
URL = "https://api.example.com/thing"
ASKED = []      # every request that "left" the gateway
INTERNET = {}   # url -> (status, body, headers)


class FakeHTTPS(urllib.request.HTTPSHandler):
    """Stands in for the network only, so urllib's own redirect and error handling still runs."""
    def https_open(self, request):
        ASKED.append((request.full_url, dict(request.header_items())))
        status, body, headers = INTERNET.get(request.full_url, (404, b"", {}))
        message = email.message.Message()
        for name, value in headers.items():
            message[name] = value
        reply = urllib.response.addinfourl(io.BytesIO(body), message, request.full_url, status)
        reply.msg = "x"
        return reply


class FakeSecrets:
    def __init__(self, host):
        self.host = host

    def get_parameter(self, Name, WithDecryption):
        assert Name == "/small-cloud/comp/api" and WithDecryption
        return {"Parameter": {"Value": json.dumps({"host": self.host, "value": KEY})}}


def declare(**extra):
    base.GRANTS["manifest#comp"] = {"reads": [{"name": "thing", "url": URL, "why": "to show <the> thing", **extra}]}


class DataGate(unittest.TestCase):
    def setUp(self):
        base.GRANTS.clear()
        front.SENT.clear()
        front.REPLY.clear()
        ASKED.clear()
        INTERNET.clear()
        front.REPLY["body"] = {"html": "<h1>hi</h1>"}
        base.grant("tok", "comp")
        INTERNET[URL] = (200, b"hello", {})
        self.real = gateway.OPENER, gateway.SSM
        gateway.OPENER = urllib.request.build_opener(gateway.NoRedirect, FakeHTTPS)
        gateway.SSM = FakeSecrets("api.example.com")

    def tearDown(self):
        gateway.OPENER, gateway.SSM = self.real

    def data(self):
        return front.SENT[-1][1]["data"]

    def test_app_gets_the_reply_and_viewer_is_told(self):
        declare()
        page = front.visit()["body"]
        self.assertEqual(self.data(), {"thing": "hello"})
        self.assertIn("reads from <b>api.example.com</b> (to show &lt;the&gt; thing)", page)

    def test_app_with_no_manifest_reads_nothing_and_says_so(self):
        page = front.visit()["body"]
        self.assertEqual((self.data(), ASKED), ({}, []))
        self.assertIn("reads nothing from outside", page)

    def test_visitor_cannot_choose_the_url(self):
        declare()
        front.visit(method="POST", body="url=https://evil.example&thing=x")
        self.assertEqual([url for url, _ in ASKED], [URL])

    def test_app_never_sees_the_secret(self):
        declare(secret="api")
        out = front.visit()
        self.assertEqual(ASKED[0][1]["Authorization"], f"Bearer {KEY}")
        self.assertEqual(self.data(), {"thing": "hello"})
        self.assertNotIn(KEY, json.dumps(front.SENT) + out["body"] + out["log"])

    def test_reply_that_repeats_the_secret_is_dropped(self):
        declare(secret="api")
        INTERNET[URL] = (200, f"you sent {KEY}".encode(), {})
        out = front.visit()
        self.assertEqual(self.data(), {"thing": None})
        self.assertNotIn(KEY, json.dumps(front.SENT) + out["log"])

    def test_secret_is_not_sent_to_a_site_it_was_not_saved_for(self):
        declare(secret="api")
        gateway.SSM = FakeSecrets("other.example.com")
        front.visit()
        self.assertEqual((ASKED, self.data()), ([], {"thing": None}))

    def test_nothing_is_fetched_for_a_refused_link(self):
        declare()
        for token, extra in (("wrong", {}), ("revoked", {"revoked": "x"}), ("old", {"expires": 1}),
                             ("unclaimed", {"claim": True}), ("nopasskey", {"need_passkey": True})):
            if token != "wrong":
                base.grant(token, "comp", **extra)
            front.visit(token=token)
        self.assertEqual((ASKED, front.SENT), ([], []))

    def test_redirect_is_not_followed(self):
        declare()
        INTERNET[URL] = (302, b"", {"Location": "https://evil.example/"})
        INTERNET["https://evil.example/"] = (200, b"gotcha", {})
        front.visit()
        self.assertEqual([url for url, _ in ASKED], [URL])
        self.assertEqual(self.data(), {"thing": None})

    def test_failed_or_oversized_reply_is_none_and_the_app_still_runs(self):
        declare()
        for reply in ((500, b"no", {}), (200, b"x" * (gateway.READ_BYTES + 1), {})):
            INTERNET[URL] = reply
            self.assertEqual(front.visit()["statusCode"], 200)
            self.assertEqual(self.data(), {"thing": None})

    def test_app_cannot_hide_or_cover_the_line(self):
        front.REPLY["body"] = {"html": "<SVG overflow=visible></svg><math></math>"
                                       "<div popover id=a>x</div><button popovertarget=a commandfor=a>"}
        out = front.visit()
        body = out["body"].lower()
        for bad in ("<svg", "<math", "popover", "commandfor"):
            self.assertNotIn(bad, body)
        self.assertLess(body.index("id=sc-reads"), body.index("&lt;svg"))
        policy = out["headers"]["Content-Security-Policy"]
        self.assertIn("style-src 'sha256-", policy)
        self.assertNotIn("unsafe-inline", policy)


class Permissions(unittest.TestCase):
    def check(self, reads):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "permissions.json").write_text(json.dumps({"reads": reads}))
            return sc.read_permissions(folder)

    def test_good_file_and_no_file(self):
        good = [{"name": "a", "url": "https://api.github.com/repos/x/y?z=1", "why": "stars"}]
        self.assertEqual(self.check(good), good)
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(sc.read_permissions(folder), [])
        self.assertEqual(len(sc.read_permissions(str(base.ROOT / "apps" / "repo-stats"))), 1)

    def test_bad_files_are_rejected(self):
        read = {"name": "a", "url": "https://example.com/", "why": "w"}
        bad = [{**read, "url": url} for url in (
            "http://example.com/", "file:///etc/passwd", "https://user@example.com/", "https://localhost/",
            "https://example.com:8443/", "https://example.com/{id}", "https://a.com\\@evil.com/")]
        bad += [{**read, "why": ""}, {**read, "why": "a\u202eb"}, {**read, "secret": "../x"},
                {**read, "headers": "x"}, {"name": "a", "url": read["url"]}]
        for one in bad:
            with self.assertRaises(SystemExit, msg=one):
                self.check([one])
        with self.assertRaises(SystemExit):
            self.check([read, read])


class Commands(unittest.TestCase):
    """scripts/sc.py with AWS faked: what it would send."""
    def fake(self, **replace):
        for name, new in replace.items():
            self.addCleanup(setattr, sc, name, getattr(sc, name))
            setattr(sc, name, new)

    def test_redeploy_without_the_file_clears_the_reads(self):
        calls = []
        self.fake(aws=lambda *a, **_: calls.append(a), role=lambda *a, **k: "arn", push=lambda *a: True,
                  package=lambda *a: "zip", sealed_network=lambda: "net", account_region=lambda: "arn:aws:lambda:r:1")
        with redirect_stdout(io.StringIO()):
            sc.deploy(str(base.ROOT / "examples" / "hello"))
        put = [c for c in calls if "put-item" in c][-1]
        item = json.loads(put[put.index("--item") + 1])
        self.assertEqual(item, {"token_hash": {"S": "manifest#hello"}, "reads": {"L": []}})

    def test_secret_comes_from_stdin_and_never_goes_on_a_command_line(self):
        calls, sent = [], []

        def aws(*args, **_):
            calls.append(args)
            if "get-item" in args:
                return {"Item": {"reads": {"L": [{"M": {"url": {"S": URL}, "secret": {"S": "api"}}}]}}}
            sent.append(Path(args[-1].removeprefix("file://")))
            sent.append(json.loads(sent[0].read_text()))

        self.fake(aws=aws)
        self.addCleanup(setattr, sys, "stdin", sys.stdin)
        sys.stdin = io.StringIO(KEY + "\n")
        with redirect_stdout(io.StringIO()) as said:
            sc.secret("comp", "api")
        self.assertEqual(sent[1]["Type"], "SecureString")
        self.assertEqual(sent[1]["Name"], "/small-cloud/comp/api")
        self.assertEqual(json.loads(sent[1]["Value"]), {"host": "api.example.com", "value": KEY})
        self.assertNotIn(KEY, json.dumps(calls) + said.getvalue())
        self.assertFalse(sent[0].exists())  # the temporary file is gone


if __name__ == "__main__":
    unittest.main()
