"""The one access check every tool uses. deploy.py copies this file into each tool's zip."""
import hashlib
import os

# Headers for every page: don't keep a copy, and don't send the link (token included) to other sites.
HEADERS = {"Content-Type": "text/html; charset=utf-8",
           "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}


def find_grant(table, token):
    """Return the grant for this link, or None if it's unknown, revoked, or for another tool."""
    # AWS_LAMBDA_FUNCTION_NAME is set by Lambda; our functions are named small-cloud-<tool>.
    tool = os.environ["AWS_LAMBDA_FUNCTION_NAME"].removeprefix("small-cloud-")
    grant = table.get_item(Key={"token_hash": hashlib.sha256(token.encode()).hexdigest()}).get("Item")
    if not grant or grant.get("revoked") or grant.get("tool") != tool:
        return None
    return grant
