"""small-cloud: put the gateway up, deploy apps behind it, and read who opened them.

Usage (from repo root):
  python scripts/sc.py up              create or update the gateway
  python scripts/sc.py deploy comp     deploy apps/comp as a sealed app
  python scripts/sc.py publish examples/hello "Ana"    deploy a folder and get Ana's link
  python scripts/sc.py log             who opened what in the last 24 hours
Then share it:  python scripts/share.py add comp "Ana" --claim --days 7
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

PROFILE, REGION, TABLE = "school", "us-west-1", "small-cloud-grants"
GATEWAY, GATEWAY_ROLE, APP_ROLE = "small-cloud-gateway", "small-cloud-gateway", "small-cloud-app"
PASSKEY = "small-cloud-passkey"  # function and role: checks passkey signatures, may only write logs
VPC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
LOG_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def aws(*args, ok_fail=False):
    r = subprocess.run(["aws", *args, "--profile", PROFILE, "--region", REGION, "--output", "json"],
                       capture_output=True, text=True)
    if r.returncode and not ok_fail:
        raise SystemExit(r.stderr)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None


def role(name, managed_policy):
    """Return the role's ARN, creating it if needed."""
    found = aws("iam", "get-role", "--role-name", name, ok_fail=True)
    if not found:
        found = aws("iam", "create-role", "--role-name", name,
                    "--assume-role-policy-document", "file://scripts/lambda-trust.json")
        aws("iam", "attach-role-policy", "--role-name", name, "--policy-arn", managed_policy)
        time.sleep(12)  # new roles take a few seconds before Lambda accepts them
    return found["Role"]["Arn"]


def package(name, *folders):
    build = tempfile.mkdtemp()
    for folder in folders:
        shutil.copytree(folder, build, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__"))
    return shutil.make_archive(f"{tempfile.gettempdir()}/{name}", "zip", build)


def push(name, zip_path, create_args):
    """Update the function's code, or create it."""
    if aws("lambda", "get-function", "--function-name", name, ok_fail=True):
        aws("lambda", "update-function-code", "--function-name", name, "--zip-file", f"fileb://{zip_path}")
        aws("lambda", "wait", "function-updated-v2", "--function-name", name)
        return False
    aws("lambda", "create-function", "--function-name", name, "--zip-file", f"fileb://{zip_path}", *create_args)
    aws("lambda", "wait", "function-active-v2", "--function-name", name)
    return True


def up():
    table_arn = aws("dynamodb", "describe-table", "--table-name", TABLE)["Table"]["TableArn"]
    account_region = table_arn.split(":table/")[0].replace(":dynamodb:", ":lambda:")
    # No public address: only the gateway can run it.
    push(PASSKEY, package(PASSKEY, "passkey"), [
        "--runtime", "nodejs22.x", "--handler", "verify.handler", "--role", role(PASSKEY, LOG_POLICY),
        "--timeout", "5", "--memory-size", "256"])
    arn = role(GATEWAY_ROLE, LOG_POLICY)
    # The gateway may read grants, write only the claim and passkey fields, and run apps and the
    # passkey check. Nothing else.
    writable = ["token_hash", "claimed", "pk_challenge", "pk_challenge_until", "pk_session",
                "pk_session_until", "pk_public", "pk_credential"]
    aws("iam", "put-role-policy", "--role-name", GATEWAY_ROLE, "--policy-name", "gateway",
        "--policy-document", json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn},
            {"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn, "Condition": {
                "ForAllValues:StringEquals": {"dynamodb:Attributes": writable},
                "StringEqualsIfExists": {"dynamodb:ReturnValues": ["NONE", "UPDATED_OLD", "UPDATED_NEW"]}}},
            {"Effect": "Allow", "Action": "lambda:InvokeFunction",
             "Resource": [f"{account_region}:function:small-cloud-app-*",
                          f"{account_region}:function:{PASSKEY}"]}]}))
    created = push(GATEWAY, package(GATEWAY, "gateway", "shared"), [
        "--runtime", "python3.13", "--handler", "handler.lambda_handler", "--role", arn, "--timeout", "15", "--memory-size", "256",
        "--environment", json.dumps({"Variables": {"GRANTS_TABLE": TABLE}})])
    if created:
        aws("lambda", "create-function-url-config", "--function-name", GATEWAY, "--auth-type", "NONE")
        aws("lambda", "add-permission", "--function-name", GATEWAY, "--statement-id", "public-url",
            "--action", "lambda:InvokeFunctionUrl", "--principal", "*", "--function-url-auth-type", "NONE")
        aws("lambda", "add-permission", "--function-name", GATEWAY, "--statement-id", "public-url-invoke",
            "--action", "lambda:InvokeFunction", "--principal", "*", "--invoked-via-function-url")
    print("gateway is up")


def sealed_network():
    """A subnet with no way out, and a security group that allows no outgoing traffic at all."""
    subnets = aws("ec2", "describe-subnets", "--filters", "Name=tag:Name,Values=small-cloud-locked")["Subnets"]
    if not subnets:
        raise SystemExit("No private network yet. Run: python scripts/lockdown.py probe")
    groups = aws("ec2", "describe-security-groups", "--filters", "Name=group-name,Values=small-cloud-sealed")
    if groups["SecurityGroups"]:
        group = groups["SecurityGroups"][0]["GroupId"]
    else:
        group = aws("ec2", "create-security-group", "--group-name", "small-cloud-sealed",
                    "--vpc-id", subnets[0]["VpcId"], "--description", "No outbound traffic")["GroupId"]
        aws("ec2", "revoke-security-group-egress", "--group-id", group,
            "--ip-permissions", json.dumps([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]))
    return f"SubnetIds={subnets[0]['SubnetId']},SecurityGroupIds={group}"


def deploy(target):
    """target is a folder holding app.py or app.mjs, or the name of one under apps/."""
    folder = target if os.path.isdir(target) else f"apps/{target}"
    app = os.path.basename(os.path.normpath(folder)).lower()
    if not re.fullmatch(r"[a-z0-9-]{1,30}", app):
        raise SystemExit(f"Folder name '{app}' must be lowercase letters, numbers and dashes.")
    if not any(os.path.exists(f"{folder}/{f}") for f in ("app.py", "app.mjs")):
        raise SystemExit(f"No app.py or app.mjs in {folder}")
    name = f"small-cloud-app-{app}"
    # The app's role has no permissions beyond writing logs and joining the private network.
    arn = role(APP_ROLE, VPC_POLICY)
    # app.mjs means JavaScript, app.py means Python. Each has a small wrapper that calls handle().
    if os.path.exists(f"{folder}/app.mjs"):
        wrapper, language = "runtime-node", ["--runtime", "nodejs22.x", "--handler", "index.handler"]
    else:
        wrapper, language = "runtime", ["--runtime", "python3.13", "--handler", "runtime.lambda_handler"]
    push(name, package(name, folder, wrapper), [
        *language, "--role", arn, "--timeout", "5", "--memory-size", "256",
        "--vpc-config", sealed_network()])
    print(f"{app} is deployed (no public address; reached only through the gateway)")
    return app


def publish(folder, person):
    """Deploy a folder and make one locked, one-week link for one person."""
    started = time.time()
    app = deploy(folder)
    subprocess.run([sys.executable, "scripts/share.py", "add", app, person, "--claim", "--days", "7"], check=True)
    print(f"took {time.time() - started:.0f} seconds")


def log():
    since = str(int((time.time() - 86400) * 1000))
    events = aws("logs", "filter-log-events", "--log-group-name", f"/aws/lambda/{GATEWAY}",
                 "--start-time", since, "--filter-pattern", "sc_access")["events"]
    for e in events:
        line = json.loads(e["message"])
        when = time.strftime("%b %d %H:%M", time.localtime(line["at"]))
        print(f"{when}  {line['app']:10} {line['viewer'] or '-':20} {line['sc_access']}")
    print(f"{len(events)} visit(s)")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "up":
        up()
    elif command == "deploy" and len(sys.argv) > 2:
        deploy(sys.argv[2])
    elif command == "publish" and len(sys.argv) > 3:
        publish(sys.argv[2], sys.argv[3])
    elif command == "log":
        log()
    else:
        raise SystemExit(__doc__)
