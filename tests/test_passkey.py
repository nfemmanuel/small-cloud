"""Bookkeeping for --passkey links, offline. The signature check is faked (passkey.test.mjs covers it)."""
import json
import re
import time
import unittest

import test_hostile as base  # ours: sets up the fake table and shared/ on the path
from passkey import passkey_step  # ours: shared/passkey.py


class Table(base.FakeTable):
    """Understands just the SET / REMOVE / condition forms passkey.py writes."""

    def update_item(self, Key, UpdateExpression, ExpressionAttributeValues, ConditionExpression=""):
        item, values = base.GRANTS[Key["token_hash"]], ExpressionAttributeValues
        if "pk_challenge = :c" in ConditionExpression and item.get("pk_challenge") != values[":c"]:
            raise base.AlreadyClaimed
        if "attribute_not_exists(pk_public)" in ConditionExpression and "pk_public" in item:
            raise base.AlreadyClaimed
        sets, _, removes = UpdateExpression.partition(" REMOVE ")
        for field, name in re.findall(r"(\w+) = (:\w+)", sets):
            item[field] = values[name]
        item.pop(removes, None)


class Passkey(unittest.TestCase):
    def setUp(self):
        base.GRANTS.clear()
        base.grant("tok", "comp", need_passkey=True)
        self.good = True  # what the fake signature check answers
        self.asked = []

    def item(self):
        return next(iter(base.GRANTS.values()))

    def step(self, message=None, cookies=(), grant=None):
        def verify(data):
            self.asked.append(data)
            return {"ok": self.good}
        event = {"cookies": list(cookies), "requestContext": {"domainName": "app.example"}}
        body = json.dumps(message) if message else ""
        return passkey_step(Table(), grant or dict(self.item()), event, body, verify)

    def finish(self, passkey="key-1"):
        return self.step({"sc_action": "finish", "id": passkey, "response": {"publicKey": "pub-" + passkey}})

    def sign_in(self, passkey="key-1"):
        self.step({"sc_action": "start"})
        return self.finish(passkey)

    def test_register_then_cookie_gets_in(self):
        cookie = self.sign_in()["cookies"][0].split(";")[0]
        self.assertEqual(self.asked[0]["kind"], "register")
        self.assertIsNone(self.step(cookies=[cookie]))
        self.assertIn("Use the passkey", self.step()["body"])

    def test_wrong_cookie_stays_out(self):
        cookie = self.sign_in()["cookies"][0].split("=")[0]
        self.assertIn("Use the passkey", self.step(cookies=[cookie + "=guess"])["body"])

    def test_expired_session(self):
        cookie = self.sign_in()["cookies"][0].split(";")[0]
        self.item()["pk_session_until"] = int(time.time()) - 1
        self.assertIsNotNone(self.step(cookies=[cookie]))

    def test_rejected_signature_stores_nothing(self):
        self.good = False
        out = self.sign_in()
        self.assertEqual(out["statusCode"], 403)
        self.assertNotIn("cookies", out)
        self.assertNotIn("pk_public", self.item())
        self.assertNotIn("pk_session", self.item())

    def test_second_passkey_cannot_take_the_link(self):
        self.sign_in()
        self.assertEqual(self.sign_in("key-2")["statusCode"], 403)
        self.assertEqual(self.item()["pk_public"], "pub-key-1")

    def test_two_devices_racing_to_register(self):
        self.step({"sc_action": "start"})
        stale = dict(self.item())  # read before the other device wrote
        self.finish()
        late = self.step({"sc_action": "finish", "id": "key-2", "response": {"publicKey": "pub-key-2"}}, grant=stale)
        self.assertEqual(late["statusCode"], 403)
        self.assertEqual(self.item()["pk_public"], "pub-key-1")

    def test_challenge_works_once(self):
        self.sign_in()
        self.assertEqual(self.finish()["statusCode"], 403)

    def test_old_challenge(self):
        self.step({"sc_action": "start"})
        self.item()["pk_challenge_until"] = int(time.time()) - 1
        self.assertEqual(self.finish()["statusCode"], 403)
        self.assertEqual(self.asked, [])

    def test_copied_link_does_not_say_whose_it_is_once_set_up(self):
        self.assertEqual(json.loads(self.step({"sc_action": "start"})["body"])["name"], "Ana")
        self.sign_in()
        self.assertNotIn("name", json.loads(self.step({"sc_action": "start"})["body"]))

    def test_owner_is_told_when_someone_else_set_it_up(self):
        self.sign_in()
        self.assertIn("someone else opened this link before you", self.step()["body"])

    def test_missing_id_is_refused(self):
        self.step({"sc_action": "start"})
        self.assertEqual(self.step({"sc_action": "finish"})["statusCode"], 403)

    def test_other_links_are_untouched(self):
        self.assertIsNone(self.step(grant={"token_hash": "x", "name": "Ana"}))


if __name__ == "__main__":
    unittest.main()
