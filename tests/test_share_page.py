"""The share page, offline: a real server on this computer, with AWS faked."""
import hashlib
import http.client
import json
import re
import sys
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import sc  # noqa: E402  ours
import share  # noqa: E402  ours
import share_page  # noqa: E402  ours

GRANTS, CALLS, VISITS = {}, [], []


def fake_aws(*args, ok_fail=False):
    """The few AWS commands the share page uses, against two Python lists."""
    CALLS.append(args)
    option = lambda name: args[args.index(name) + 1]
    command = args[:2]
    if command == ("lambda", "list-functions"):
        return {"Functions": [{"FunctionName": n} for n in
                              ("small-cloud-app-comp", "small-cloud-app-split", "small-cloud-gateway")]}
    if command == ("lambda", "get-function"):
        return {"ok": True} if option("--function-name").startswith("small-cloud-app-") else None
    if command == ("lambda", "get-function-url-config"):
        return {"FunctionUrl": "https://gateway.example/"}
    if command == ("dynamodb", "scan"):
        return {"Items": list(GRANTS.values())}
    if command == ("dynamodb", "put-item"):
        item = json.loads(option("--item"))
        GRANTS[item["token_hash"]["S"]] = item
    elif command == ("dynamodb", "update-item"):
        GRANTS[json.loads(option("--key"))["token_hash"]["S"]]["revoked"] = {"S": "now"}
    elif command == ("logs", "filter-log-events"):
        return {"events": [{"message": json.dumps(v)} for v in VISITS]}


class SharePage(unittest.TestCase):
    def setUp(self):
        GRANTS.clear(), CALLS.clear(), VISITS.clear()
        self.real, sc.aws = sc.aws, fake_aws
        self.server = share_page.make_server(0)  # 0: any free port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port, self.key = self.server.server_port, self.server.key

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        sc.aws = self.real

    def request(self, method, path, form=None, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        c.request(method, path, body=urlencode(form) if form else None,
                  headers={"Host": host or f"127.0.0.1:{self.port}"})
        r = c.getresponse()
        out = r.status, r.read().decode(), r.headers
        c.close()
        return out

    def get(self, app="comp", **kw):
        return self.request("GET", f"/?k={self.key}&app={app}", **kw)

    def add(self, name="Ana", app="comp", how="passkey", days="7", **extra):
        return self.request("POST", "/add", {"k": self.key, "app": app, "name": name, "how": how, "days": days,
                                             **extra})

    def test_only_listens_on_this_computer(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_page_needs_the_key(self):
        for path in ("/", "/?app=comp", "/?k=wrong&app=comp", "/?k=%C3%A9"):
            status, page, _ = self.request("GET", path)
            self.assertEqual(status, 403, path)
            self.assertNotIn("Who has access", page)
        self.assertEqual(CALLS, [])  # refused before AWS is touched

    def test_buttons_need_the_key_even_when_it_is_in_the_address(self):
        share.add("comp", "Ana")
        CALLS.clear()
        for path in ("/add", f"/add?k={self.key}", "/remove"):
            for key in ({}, {"k": "wrong"}):
                status = self.request("POST", path, {"app": "comp", "name": "Ana", "how": "plain",
                                                     "days": "7", **key})[0]
                self.assertEqual(status, 403)
        self.assertEqual(CALLS, [])
        self.assertEqual(len(GRANTS), 1)

    def test_other_host_names_are_refused_even_with_the_key(self):
        for host in ("evil.example", f"evil.example:{self.port}", "127.0.0.1.evil.example", "127.0.0.1"):
            self.assertEqual(self.get(host=host)[0], 403, host)
            status = self.request("POST", "/add", {"k": self.key, "app": "comp", "name": "x", "how": "plain",
                                                   "days": "7"}, host=host)[0]
            self.assertEqual(status, 403, host)
        self.assertEqual(CALLS, [])
        self.assertEqual(self.get(host=f"localhost:{self.port}")[0], 200)

    def test_defaults_are_passkey_and_seven_days(self):
        page = self.get()[1]
        self.assertIn("<option value=passkey selected>", page)
        self.assertIn("<option value=7 selected>", page)

    def test_add_shows_the_link_once_and_stores_only_its_hash(self):
        status, page, headers = self.add()
        self.assertEqual(status, 200)
        token = re.search(r"https://gateway\.example/comp\?t=([\w-]+)", page).group(1)
        (grant,) = GRANTS.values()
        self.assertEqual(grant["token_hash"]["S"], hashlib.sha256(token.encode()).hexdigest())
        self.assertIn("need_passkey", grant)
        self.assertAlmostEqual(int(grant["expires"]["N"]), time.time() + 7 * 86400, delta=60)
        self.assertNotIn(token, json.dumps(CALLS))  # never sent to AWS
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn(token, self.get()[1])  # gone on the next page

    def test_setup_code_is_shown_once_and_only_its_hash_stored(self):
        page = self.add()[1]
        code = re.search(r"Setup code: <b id=code>(\d{6})</b>", page).group(1)
        (grant,) = GRANTS.values()
        # The same hash shared/gate.py will compare against.
        self.assertEqual(grant["code_hash"]["S"],
                         hashlib.sha256((grant["token_hash"]["S"] + code).encode()).hexdigest())
        self.assertNotIn(f'"{code}"', json.dumps(CALLS))
        self.assertNotIn("Setup code: <b", self.get()[1])

    def test_no_setup_code_for_plain_links_opt_outs_and_standalone_tools(self):
        self.assertNotIn("Setup code: <b", self.add("Ana", how="plain")[1])
        self.assertNotIn("Setup code: <b", self.add("Ben", nocode="yes")[1])
        real = sc.aws
        sc.aws = lambda *a, **kw: None if a[:2] == ("lambda", "get-function") else real(*a, **kw)
        self.assertIsNone(share.add("rivals", "Cy", claim=True)[1])
        self.assertFalse(any("code_hash" in g for g in GRANTS.values()))

    def test_a_link_locked_by_wrong_codes_says_so(self):
        self.add("Ana")
        next(iter(GRANTS.values()))["code_tries"] = {"N": "5"}
        self.assertIn("passkey, not set up yet, LOCKED by wrong codes", self.get()[1])

    def test_other_choices(self):
        self.add("Ben", how="device", days="never")
        self.add("Cy", how="plain", days="30")
        ben, cy = GRANTS.values()
        self.assertEqual(("claim" in ben, "need_passkey" in ben, "expires" in ben), (True, False, False))
        self.assertEqual(("claim" in cy, "need_passkey" in cy, "expires" in cy), (False, False, True))
        page = self.get()[1]
        self.assertIn("<td>locked to device, not opened yet</td><td>never</td>", page)
        self.assertIn("<td>plain</td>", page)

    def test_remove(self):
        self.add("Ana")
        self.add("Ben")
        status, _, headers = self.request("POST", "/remove", {"k": self.key, "app": "comp", "name": "Ana"})
        self.assertEqual(status, 303)
        self.assertIn("app=comp", headers["Location"])
        self.assertEqual({g["name"]["S"]: "revoked" in g for g in GRANTS.values()}, {"Ana": True, "Ben": False})
        page = self.get()[1]
        self.assertIn("1 link(s) that no longer work", page)
        self.assertIn("<td>revoked</td>", page)
        self.assertEqual(page.count("action=/remove"), 1)

    def test_expired_links_are_marked(self):
        share.add("comp", "Old", days=-1)
        page = self.get()[1]
        self.assertIn("<td>expired</td>", page)
        self.assertIn("Nobody yet", page)

    def test_each_app_shows_only_its_own_people_and_visits(self):
        share.add("comp", "Ana")
        share.add("split", "Ben")
        VISITS.extend([{"sc_access": "opened", "app": "comp", "viewer": "Ana", "at": 1},
                       {"sc_access": "refused", "app": "split", "viewer": None, "at": 2}])
        comp, split = self.get("comp")[1], self.get("split")[1]
        self.assertIn("<td>Ana</td><td>opened</td>", comp)
        self.assertNotIn("Ben", comp)
        self.assertIn("<td>someone without access</td><td>refused</td>", split)
        self.assertNotIn("Ana", split)

    def test_shows_whether_each_link_has_been_set_up(self):
        # A passkey set up that its person says they never opened was opened by someone else first.
        self.add("Ana"), self.add("Ben", how="device")
        for grant in GRANTS.values():
            grant["pk_public" if "need_passkey" in grant else "claimed"] = {"S": "x"}
        self.add("Cy"), self.add("Di", how="device")
        page = self.get()[1]
        for name, how in (("Ana", "passkey, set up"), ("Ben", "locked to device, opened"),
                          ("Cy", "passkey, not set up yet"), ("Di", "locked to device, not opened yet")):
            self.assertIn(f"<td>{name}</td><td>{how}</td>", page)

    def test_visit_list_skips_log_lines_it_cannot_read(self):
        VISITS.append({"sc_access": "opened", "app": "comp", "viewer": "Ana", "at": 1})
        real = fake_aws
        def aws(*args, **kw):
            out = real(*args, **kw)
            if args[:2] == ("logs", "filter-log-events"):
                out["events"] += [{"message": "[ERROR] KeyError: 'sc_access'"}, {"message": '"sc_access"'}]
            return out
        sc.aws = aws
        status, page, _ = self.get()
        self.assertEqual(status, 200)
        self.assertIn("<td>Ana</td><td>opened</td>", page)

    def test_names_are_escaped(self):
        nasty = "<img src=x onerror=a()>'\""
        VISITS.append({"sc_access": "opened", "app": "comp", "viewer": nasty, "at": 1})
        added = self.add(nasty)[1]
        for page in (added, self.get()[1]):
            self.assertNotIn("<img", page)
            self.assertIn("&lt;img src=x onerror=a()&gt;&#x27;&quot;", page)

    def test_bad_input_changes_nothing(self):
        for bad in ({"name": ""}, {"name": "x" * 41}, {"name": "a\nb"}, {"app": "gateway"},
                    {"app": "'><script>"}, {"how": "magic"}, {"days": "9999"}):
            self.assertEqual(self.add(**bad)[0], 400, bad)
        self.assertEqual(GRANTS, {})

    def test_an_aws_error_is_shown_not_crashed_on(self):
        def broken(*args, **_):
            raise SystemExit("<ExpiredToken>")
        sc.aws = broken
        status, page, _ = self.get()
        self.assertEqual(status, 500)
        self.assertIn("&lt;ExpiredToken&gt;", page)


if __name__ == "__main__":
    unittest.main()
