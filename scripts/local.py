"""Run the Rivals tool on your own machine with a pretend grants table. No AWS needed.

Usage (from repo root):  python scripts/local.py
Prints two links: a normal one and one that locks to the first device. Ctrl+C stops it.
"""
import hashlib
import importlib.util
import os
import sys
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PORT = 8899  # 8787 is taken by scripts/origin.py
ROOT = Path(__file__).resolve().parent.parent
GRANTS = {}


class Table:
    """Just enough of a DynamoDB table for the access check."""
    class AlreadyClaimed(Exception):
        pass

    meta = types.SimpleNamespace(client=types.SimpleNamespace(
        exceptions=types.SimpleNamespace(ConditionalCheckFailedException=AlreadyClaimed)))

    def get_item(self, Key):
        item = GRANTS.get(Key["token_hash"])
        return {"Item": item} if item else {}

    def update_item(self, Key, ExpressionAttributeValues, **_):
        if "claimed" in GRANTS[Key["token_hash"]]:
            raise self.AlreadyClaimed
        GRANTS[Key["token_hash"]]["claimed"] = ExpressionAttributeValues[":c"]


sys.modules["boto3"] = types.SimpleNamespace(resource=lambda _: types.SimpleNamespace(Table=lambda _: Table()))
os.environ.update(GRANTS_TABLE="local", AWS_LAMBDA_FUNCTION_NAME="small-cloud-rivals")
sys.path.insert(0, str(ROOT / "shared"))
os.chdir(ROOT / "tools" / "rivals")
spec = importlib.util.spec_from_file_location("handler", "handler.py")
handler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handler)

for token, extra in (("normal", {}), ("locked", {"claim": True})):
    key = hashlib.sha256(token.encode()).hexdigest()
    GRANTS[key] = {"token_hash": key, "tool": "rivals", "name": "Ana", **extra}


class Server(BaseHTTPRequestHandler):
    def serve(self):
        """Turn the browser's request into the event Lambda would send, and the reply back."""
        query = urlsplit(self.path).query
        out = handler.lambda_handler({
            "queryStringParameters": {k: ",".join(v) for k, v in parse_qs(query).items()},
            "rawQueryString": query,
            "requestContext": {"http": {"method": self.command}},
            "cookies": [c for c in self.headers.get("Cookie", "").split("; ") if c],
        }, None)
        self.send_response(out["statusCode"])
        for name, value in out["headers"].items():
            self.send_header(name, value)
        for cookie in out.get("cookies", []):
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(out.get("body", "").encode())

    do_GET = do_POST = serve

    def log_message(self, *args):  # the default log would print tokens
        pass


print(f"normal link: http://localhost:{PORT}/?t=normal")
print(f"locked link: http://localhost:{PORT}/?t=locked   (then open it in a private window)", flush=True)
HTTPServer(("127.0.0.1", PORT), Server).serve_forever()
