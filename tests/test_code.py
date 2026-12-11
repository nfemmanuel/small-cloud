"""Setup codes: needed once, when a link is first set up, and 5 wrong ones lock it. Offline."""
import hashlib
import json
import re
import threading
import time
import unittest
from urllib.parse import urlencode

import test_hostile as base  # ours: sets up the fake table and shared/ on the path
import gate  # ours: shared/gate.py
from passkey import passkey_step  # ours: shared/passkey.py

CODE, WRONG = "042137", "111111"
LOCK = threading.Lock()


class Table(base.FakeTable):
    """The writes made while setting up a link. Like DynamoDB, one write with its condition is atomic."""

    def update_item(self, Key, UpdateExpression, ExpressionAttributeValues, ConditionExpression=""):
        v = ExpressionAttributeValues
        with LOCK:
            item = base.GRANTS[Key["token_hash"]]
            if UpdateExpression == "ADD code_tries :n":
                if "code_tries < :max" in ConditionExpression and item.get("code_tries", 0) >= v[":max"]:
                    raise base.AlreadyClaimed
                item["code_tries"] = item.get("code_tries", 0) + v[":n"]
                return
            if "attribute_not_exists(claimed)" in ConditionExpression and "claimed" in item:
                raise base.AlreadyClaimed
            sets, _, removes = UpdateExpression.partition(" REMOVE ")
            for field, name in re.findall(r"(\w+) = (:\w+)", sets):
                item[field] = v[name]
            item.pop(removes, None)


def new_link(**kind):
    base.GRANTS.clear()
    token_hash = hashlib.sha256(b"tok").hexdigest()
    base.grant("tok", "comp", code_hash=hashlib.sha256((token_hash + CODE).encode()).hexdigest(), **kind)


def item():
    return next(iter(base.GRANTS.values()))


class ClaimCode(unittest.TestCase):
    def setUp(self):
        new_link(claim=True)

    def visit(self, code=None, cookies=(), grant=None):
        """No code: opening the link. A code: pressing the button with it typed in."""
        event = {"cookies": list(cookies), "requestContext": {"http": {"method": "GET" if code is None else "POST"}},
                 "body": "" if code is None else urlencode({"code": code})}
        return gate.claim_step(Table(), grant or dict(item()), event)

    def test_page_asks_for_the_code(self):
        self.assertIn("name=code", self.visit()["body"])

    def test_right_code_claims_and_is_not_needed_again(self):
        out = self.visit(CODE)
        self.assertEqual(out["statusCode"], 303)
        self.assertIsNone(self.visit(cookies=[base.device_cookie(out)]))
        self.assertEqual(item()["code_tries"], 0)

    def test_without_the_right_code_nothing_is_claimed(self):
        for code in (WRONG, "", "abcdef", CODE + "0"):
            out = self.visit(code)
            self.assertEqual(out["statusCode"], 403, code)
            self.assertNotIn("cookies", out)
        self.assertNotIn("claimed", item())
        self.assertEqual(item()["code_tries"], 1)  # only a 6-digit guess uses up a try

    def test_spaces_in_the_code_are_fine(self):
        self.assertEqual(self.visit("042 137")["statusCode"], 303)

    def test_body_sent_as_base64(self):
        event = {"requestContext": {"http": {"method": "POST"}}, "isBase64Encoded": True,
                 "body": "Y29kZT0wNDIxMzc="}  # code=042137
        self.assertEqual(gate.claim_step(Table(), dict(item()), event)["statusCode"], 303)

    def test_five_wrong_codes_lock_the_link_even_for_the_right_one(self):
        for _ in range(5):
            self.assertIn("wrong code", self.visit(WRONG)["body"])
        for out in (self.visit(CODE), self.visit()):
            self.assertEqual(out["statusCode"], 403)
            self.assertIn("This link is locked", out["body"])
        self.assertNotIn("claimed", item())

    def test_four_wrong_then_right_still_works(self):
        for _ in range(4):
            self.visit(WRONG)
        self.assertEqual(self.visit(CODE)["statusCode"], 303)

    def test_parallel_guesses_get_no_more_than_five(self):
        stale = dict(item())  # all 40 read the grant before any of them wrote
        start, replies = threading.Barrier(40), []

        def guess():
            start.wait()
            replies.append(self.visit(WRONG, grant=dict(stale))["sc_log"])

        threads = [threading.Thread(target=guess) for _ in range(40)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual((replies.count("wrong-code"), replies.count("code-locked")), (5, 35))
        self.assertEqual(item()["code_tries"], 5)

    def test_old_link_without_a_code_works_as_before(self):
        base.GRANTS.clear()
        base.grant("tok", "comp", claim=True)
        self.assertNotIn("name=code", self.visit()["body"])
        self.assertEqual(self.visit("")["statusCode"], 303)
        self.assertNotIn("code_tries", item())


class PasskeyCode(unittest.TestCase):
    def setUp(self):
        new_link(need_passkey=True)

    def step(self, message=None):
        event = {"requestContext": {"domainName": "app.example"}}
        return passkey_step(Table(), dict(item()), event, json.dumps(message) if message else "",
                            lambda data: {"ok": True})

    def start(self, code=None):
        return self.step({"sc_action": "start", **({} if code is None else {"code": code})})

    def finish(self):
        return self.step({"sc_action": "finish", "id": "key-1", "response": {"publicKey": "pub"}})

    def test_page_asks_for_the_code(self):
        self.assertIn("<input id=code", self.step()["body"])

    def test_no_code_means_no_challenge_no_name_and_no_passkey(self):
        for code in (None, "", WRONG):
            out = self.start(code)
            self.assertEqual(out["statusCode"], 403, code)
            self.assertNotIn("Ana", out["body"])
        self.assertNotIn("pk_challenge", item())
        self.assertEqual(self.finish()["statusCode"], 403)
        self.assertNotIn("pk_public", item())

    def test_right_code_registers_and_later_sign_ins_need_none(self):
        self.assertEqual(self.start(CODE)["statusCode"], 200)
        self.assertEqual(self.finish()["statusCode"], 200)
        self.assertNotIn("<input id=code", self.step()["body"])
        self.assertEqual(self.start()["statusCode"], 200)
        self.assertEqual(self.finish()["statusCode"], 200)

    def test_five_wrong_codes_lock_the_link(self):
        for _ in range(5):
            self.assertEqual(json.loads(self.start(WRONG)["body"])["error"], "wrong code")
        self.assertEqual(self.start(CODE)["sc_log"], "code-locked")
        self.assertIn("This link is locked", self.step()["body"])
        self.assertNotIn("pk_challenge", item())

    def test_old_link_without_a_code_works_as_before(self):
        base.GRANTS.clear()
        base.grant("tok", "comp", need_passkey=True)
        self.assertNotIn("<input id=code", self.step()["body"])
        self.assertEqual(self.start()["statusCode"], 200)
        self.assertEqual(self.finish()["statusCode"], 200)


if __name__ == "__main__":
    unittest.main()
