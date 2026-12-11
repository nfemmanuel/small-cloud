"""Saved data, offline: a fake data table that enforces the version condition like DynamoDB does."""
import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import test_hostile as base  # ours: the fake grants table
import test_gateway as front  # ours: the gateway with a fake Lambda client

gateway = front.gateway
sys.path.insert(0, str(base.ROOT / "scripts"))
import sc  # ours: scripts/sc.py


class FakeData:
    meta = base.FakeTable.meta

    def __init__(self):
        self.items = {}

    def get_item(self, Key, ConsistentRead):
        item = self.items.get(Key["app"])
        return {"Item": dict(item)} if item else {}

    def put_item(self, Item, ConditionExpression, ExpressionAttributeValues=None):
        old = self.items.get(Item["app"])
        ok = (old is None if ConditionExpression == "attribute_not_exists(ver)"
              else old is not None and old["ver"] == ExpressionAttributeValues[":old"])
        if not ok:
            raise base.AlreadyClaimed
        self.items[Item["app"]] = Item


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, base.ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Saved(unittest.TestCase):
    def setUp(self):
        base.GRANTS.clear()
        front.SENT.clear()
        front.REPLY.clear()
        base.grant("tok", "comp")
        base.GRANTS["manifest#comp"] = {"reads": [], "saves": True}
        self.addCleanup(setattr, gateway, "DATA", gateway.DATA)
        self.data = gateway.DATA = FakeData()
        self.returns({"n": 1})

    def returns(self, saved):
        front.REPLY["body"] = {"html": "<h1>hi</h1>", "saved": saved}

    def stored(self):
        return json.loads(self.data.items["comp"]["saved"])

    def test_app_gets_nothing_at_first_then_what_it_saved(self):
        front.visit(method="POST", body="x=1")
        self.assertEqual(front.SENT[-1][1]["saved"], {})
        front.visit()
        self.assertEqual(front.SENT[-1][1]["saved"], {"n": 1})
        self.returns({"n": 2})
        front.visit(method="POST", body="x=1")
        self.assertEqual((self.stored(), self.data.items["comp"]["ver"]), ({"n": 2}, 2))

    def test_only_a_post_saves(self):
        self.assertEqual(front.visit()["statusCode"], 200)
        self.assertEqual(self.data.items, {})

    def test_app_that_did_not_declare_saving_cannot_save(self):
        del base.GRANTS["manifest#comp"]
        out = front.visit(method="POST", body="x=1")
        self.assertEqual((out["statusCode"], self.data.items), (200, {}))
        self.assertNotIn("saves things", out["body"])

    def test_viewer_is_told(self):
        self.assertIn("saves things that other people with access to it can see", front.visit()["body"])

    def test_reply_without_saved_keeps_the_old_data(self):
        front.visit(method="POST", body="x=1")
        front.REPLY["body"] = {"html": "x"}
        front.visit(method="POST", body="x=1")
        self.assertEqual(self.stored(), {"n": 1})

    def test_someone_else_saving_first_is_not_overwritten(self):
        for before in (None, 1):  # clash on the very first save, and on a later one
            self.data.items = {} if before is None else {"comp": {"app": "comp", "saved": "{}", "ver": before}}
            real = self.data.get_item

            def then_another_save(**kw):  # lands between this visit's read and its write
                found = real(**kw)
                self.data.items["comp"] = {"app": "comp", "saved": '{"theirs": 1}', "ver": 7}
                return found

            self.data.get_item = then_another_save
            out = front.visit(method="POST", body="x=1")
            self.data.get_item = real
            self.assertEqual(out["statusCode"], 409)
            self.assertIn("Someone else just saved", out["body"])
            self.assertEqual(self.stored(), {"theirs": 1})

    def test_over_the_cap_saves_nothing(self):
        self.returns({"x": "a" * gateway.SAVE_BYTES})
        self.assertEqual(front.visit(method="POST", body="x=1")["statusCode"], 413)
        self.assertEqual(self.data.items, {})

    def test_saved_must_be_an_object(self):
        self.returns([1, 2])
        self.assertEqual(front.visit(method="POST", body="x=1")["statusCode"], 502)

    def test_refused_link_saves_nothing(self):
        self.assertEqual(front.visit(token="wrong", method="POST", body="x=1")["statusCode"], 403)
        self.assertEqual(self.data.items, {})


class Wrapper(unittest.TestCase):
    def test_handle_may_return_a_string_or_a_dict(self):
        self.addCleanup(sys.modules.pop, "app", None)
        for returned, expected in (("<p>", {"html": "<p>"}),
                                   ({"html": "<p>", "saved": {"a": 1}}, {"html": "<p>", "saved": {"a": 1}})):
            sys.modules["app"] = types.SimpleNamespace(handle=lambda _: returned)
            self.assertEqual(load("runtime/runtime.py", "wrapper").lambda_handler({}, None), expected)


class Signup(unittest.TestCase):
    def run_as(self, viewer, action, saved):
        return load("apps/signup/app.py", "signup").handle(
            {"viewer": viewer, "form": {"do": [action]} if action else {}, "saved": saved})

    def test_add_and_remove_only_your_own_name(self):
        saved = self.run_as("Ana", "add", {})["saved"]
        saved = self.run_as("Ben", "add", saved)["saved"]
        saved = self.run_as("Ben", "add", saved)["saved"]  # pressing twice adds once
        self.assertEqual(saved, {"names": ["Ana", "Ben"]})
        self.assertEqual(self.run_as("Ana", "remove", saved)["saved"], {"names": ["Ben"]})

    def test_names_cannot_inject_html(self):
        self.assertNotIn("<img", self.run_as("<img src=x>", "add", {})["html"])


class Backup(unittest.TestCase):
    """scripts/sc.py backup and restore, with AWS faked."""
    def setUp(self):
        self.version, self.put = 3, []

        def aws(*args, **_):
            if "put-item" in args:
                self.put.append(json.loads(Path(args[-1].removeprefix("file://")).read_text()))
            elif sc.TABLE in args:
                return {"Item": {"saves": {"BOOL": True}}}
            else:
                return {"Item": {"saved": {"S": '{"names": ["Ana"]}'}, "ver": {"N": str(self.version)}}}

        self.addCleanup(setattr, sc, "aws", sc.aws)
        sc.aws = aws

    def test_restore_writes_the_file_as_the_next_version(self):
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()):
            path = Path(folder, "b.json")
            path.write_text('{"names": ["Ben"]}')
            sc.restore("signup", str(path))
        self.assertEqual(self.put[0]["Item"]["saved"], {"S": '{"names": ["Ben"]}'})
        self.assertEqual(self.put[0]["Item"]["ver"], {"N": "4"})
        self.assertEqual(self.put[0]["ExpressionAttributeValues"], {":old": {"N": "3"}})

    def test_restore_refuses_something_that_is_not_an_object(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "b.json")
            path.write_text("[1]")
            with self.assertRaises(SystemExit):
                sc.restore("signup", str(path))
        self.assertEqual(self.put, [])

    def test_signup_declares_that_it_saves(self):
        self.assertTrue(sc.read_saves(str(base.ROOT / "apps" / "signup")))
        self.assertFalse(sc.read_saves(str(base.ROOT / "apps" / "comp")))


if __name__ == "__main__":
    unittest.main()
