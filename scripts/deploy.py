"""Deploy one tool folder to AWS Lambda behind per-person links, and print its URL.

Usage (from repo root):  python scripts/deploy.py rivals [--profile school]
First run creates: the grants table, an IAM role that can read it, the function, and a
public Function URL. The function itself checks every link against the grants table.
Later runs only upload new code.
"""
import argparse
import json
import shutil
import subprocess
import tempfile
import time

TABLE = "small-cloud-grants"
ROLE = "small-cloud-lambda-grants"


def aws(*args, ok_fail=False):
    r = subprocess.run(["aws", *args, "--profile", PROFILE, "--output", "json"], capture_output=True, text=True)
    if r.returncode and not ok_fail:
        raise SystemExit(r.stderr)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None


p = argparse.ArgumentParser()
p.add_argument("tool")
p.add_argument("--profile", default="school")
p.add_argument("--env", nargs="*", default=[], help="extra KEY=VALUE environment variables")
a = p.parse_args()
PROFILE, fn = a.profile, f"small-cloud-{a.tool}"
ENV = {"GRANTS_TABLE": TABLE, **dict(e.split("=", 1) for e in a.env)}

# 1. Grants table: one row per person per tool, keyed by a hash of their link's token.
if not aws("dynamodb", "describe-table", "--table-name", TABLE, ok_fail=True):
    aws("dynamodb", "create-table", "--table-name", TABLE, "--billing-mode", "PAY_PER_REQUEST",
        "--attribute-definitions", "AttributeName=token_hash,AttributeType=S",
        "--key-schema", "AttributeName=token_hash,KeyType=HASH")
    aws("dynamodb", "wait", "table-exists", "--table-name", TABLE)
table_arn = aws("dynamodb", "describe-table", "--table-name", TABLE)["Table"]["TableArn"]

# 2. Role the function runs as: write its own logs, read the grants table, nothing else.
role = aws("iam", "get-role", "--role-name", ROLE, ok_fail=True)
if not role:
    role = aws("iam", "create-role", "--role-name", ROLE,
               "--assume-role-policy-document", "file://scripts/lambda-trust.json")
    aws("iam", "attach-role-policy", "--role-name", ROLE,
        "--policy-arn", "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    time.sleep(10)  # new roles take a few seconds before Lambda accepts them
role_arn = role["Role"]["Arn"]
# Read any grant; the only thing it may write is the "claimed" field.
aws("iam", "put-role-policy", "--role-name", ROLE, "--policy-name", "read-grants",
    "--policy-document", json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn},
        {"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn, "Condition": {
            "ForAllValues:StringEquals": {"dynamodb:Attributes": ["token_hash", "claimed"]},
            "StringEqualsIfExists": {"dynamodb:ReturnValues": ["NONE", "UPDATED_OLD", "UPDATED_NEW"]}}}]}))

# 3. Zip the tool folder and create or update the function.
build = tempfile.mkdtemp()
shutil.copytree(f"tools/{a.tool}", build, dirs_exist_ok=True)
shutil.copytree("shared", build, dirs_exist_ok=True)  # the access check every tool imports
zip_path = shutil.make_archive(f"{tempfile.gettempdir()}/{fn}", "zip", build)
if aws("lambda", "get-function", "--function-name", fn, ok_fail=True):
    aws("lambda", "update-function-code", "--function-name", fn, "--zip-file", f"fileb://{zip_path}")
    if a.env:
        aws("lambda", "wait", "function-updated-v2", "--function-name", fn)
        aws("lambda", "update-function-configuration", "--function-name", fn, "--environment", json.dumps({"Variables": ENV}))
else:
    aws("lambda", "create-function", "--function-name", fn, "--runtime", "python3.13",
        "--handler", "handler.lambda_handler", "--role", role_arn, "--zip-file", f"fileb://{zip_path}",
        "--timeout", "10", "--memory-size", "256",
        "--environment", json.dumps({"Variables": ENV}))
    aws("lambda", "wait", "function-active-v2", "--function-name", fn)
    # 4. Public HTTPS address. The URL itself is open; the function refuses requests without a valid grant.
    aws("lambda", "create-function-url-config", "--function-name", fn, "--auth-type", "NONE")
    aws("lambda", "add-permission", "--function-name", fn, "--statement-id", "public-url",
        "--action", "lambda:InvokeFunctionUrl", "--principal", "*", "--function-url-auth-type", "NONE")
    aws("lambda", "add-permission", "--function-name", fn, "--statement-id", "public-url-invoke",
        "--action", "lambda:InvokeFunction", "--principal", "*", "--invoked-via-function-url")
print(aws("lambda", "get-function-url-config", "--function-name", fn)["FunctionUrl"])
