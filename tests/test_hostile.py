"""Hostile cases against the access check. Runs offline with a fake grants table.

Usage (from repo root):  python -m unittest discover tests -v
"""
import hashlib
import importlib.util
import os
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GRANTS = {}  # token_hash -> item, standing in for the DynamoDB table


class AlreadyClaimed(Exception):
    pass


class FakeTable:
    meta = types.SimpleNamespace(client=types.SimpleNamespace(
        exceptions=types.SimpleNamespace(ConditionalCheckFailedException=AlreadyClaimed)))

    def update_item(self, Key, ExpressionAttributeValues, **_):
        item = GRANTS[Key["token_hash"]]
        if "claimed" in item:
            raise AlreadyClaimed
        item["claimed"] = ExpressionAttributeValues[":c"]

    def get_item(self, Key, **_):
        item = GRANTS.get(Key["token_hash"])
        return {"Item": item} if item else {}


# boto3 only exists inside Lambda here, so hand the handlers a fake one.
sys.modules["boto3"] = types.SimpleNamespace(
    resource=lambda _: types.SimpleNamespace(Table=lambda _: FakeTable()))
os.environ.update(GRANTS_TABLE="t", ORIGIN_URL="https://origin.example", ORIGIN_SECRET="s")
sys.path.insert(0, str(ROOT / "shared"))


def load(tool):
    here = os.getcwd()
    os.chdir(ROOT / "tools" / tool)  # handlers open their data files relative to their own folder
    os.environ["AWS_LAMBDA_FUNCTION_NAME"] = f"small-cloud-{tool}"  # Lambda sets this itself
    try:
        spec = importlib.util.spec_from_file_location(f"{tool}_handler", "handler.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        os.chdir(here)


RIVALS, VIDEO = load("rivals"), load("video")


def grant(token, tool, name="Ana", **extra):
    key = hashlib.sha256(token.encode()).hexdigest()
    GRANTS[key] = {"token_hash": key, "tool": tool, "name": name, **extra}


def get(handler, token=None, **params):
    if token is not None:
        params["t"] = token
    os.environ["AWS_LAMBDA_FUNCTION_NAME"] = "small-cloud-" + handler.__name__.removesuffix("_handler")
    return handler.lambda_handler({"queryStringParameters": params or None}, None)


class Hostile(unittest.TestCase):
    def setUp(self):
        GRANTS.clear()
        grant("good", "rivals")

    def test_valid_link_opens(self):
        self.assertEqual(get(RIVALS, "good")["statusCode"], 200)

    def test_no_token(self):
        self.assertEqual(get(RIVALS)["statusCode"], 403)

    def test_guessed_token(self):
        self.assertEqual(get(RIVALS, "guess")["statusCode"], 403)

    def test_stolen_hash_is_not_a_link(self):
        self.assertEqual(get(RIVALS, next(iter(GRANTS)))["statusCode"], 403)

    def test_revoked_link_stops_on_the_next_request(self):
        self.assertEqual(get(RIVALS, "good")["statusCode"], 200)
        grant("good", "rivals", revoked="2026-12-11T00:00:00+00:00")
        self.assertEqual(get(RIVALS, "good", h="x")["statusCode"], 403)

    def test_link_for_one_tool_does_not_open_another(self):
        grant("video-only", "video")
        self.assertEqual(get(RIVALS, "video-only")["statusCode"], 403)
        self.assertEqual(get(VIDEO, "good")["statusCode"], 403)
        self.assertEqual(get(VIDEO, "video-only")["statusCode"], 200)

    def test_name_cannot_inject_html(self):
        grant("evil", "rivals", name="<script>alert(1)</script>")
        self.assertNotIn("<script>", get(RIVALS, "evil")["body"])

    def test_token_is_not_cached_or_leaked_by_referrer(self):
        headers = get(RIVALS, "good")["headers"]
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")


def visit(token, method="GET", cookies=()):
    os.environ["AWS_LAMBDA_FUNCTION_NAME"] = "small-cloud-rivals"
    return RIVALS.lambda_handler({"queryStringParameters": {"t": token}, "rawQueryString": f"t={token}",
                                  "requestContext": {"http": {"method": method}}, "cookies": list(cookies)}, None)


def device_cookie(response):
    return response["cookies"][0].split(";")[0]


class ClaimLink(unittest.TestCase):
    def setUp(self):
        GRANTS.clear()
        grant("once", "rivals", claim=True)

    def test_link_preview_does_not_use_up_the_link(self):
        for _ in range(3):
            self.assertIn("Open on this device", visit("once")["body"])
        self.assertEqual(visit("once", "POST")["statusCode"], 303)

    def test_claiming_device_gets_the_tool(self):
        cookie = device_cookie(visit("once", "POST"))
        self.assertIn("Team comp checker</h1>", visit("once", cookies=[cookie])["body"])

    def test_leaked_link_fails_on_another_device(self):
        cookie = device_cookie(visit("once", "POST"))
        self.assertEqual(visit("once")["statusCode"], 403)
        self.assertEqual(visit("once", "POST")["statusCode"], 403)
        forged = cookie.split("=")[0] + "=guess"
        self.assertEqual(visit("once", cookies=[forged])["statusCode"], 403)

    def test_second_claim_loses_the_race(self):
        stale = dict(next(iter(GRANTS.values())))  # read before the other device wrote
        visit("once", "POST")
        gate = sys.modules["gate"]
        late = gate.claim_step(FakeTable(), stale, {"requestContext": {"http": {"method": "POST"}}})
        self.assertEqual(late["statusCode"], 403)

    def test_revoke_beats_the_cookie(self):
        cookie = device_cookie(visit("once", "POST"))
        next(iter(GRANTS.values()))["revoked"] = "now"
        self.assertEqual(visit("once", cookies=[cookie])["statusCode"], 403)


if __name__ == "__main__":
    unittest.main()
