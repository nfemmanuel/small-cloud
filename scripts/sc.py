"""small-cloud: put the gateway up, deploy apps behind it, and read who opened them.

Usage (from repo root):
  python scripts/sc.py up              create or update the gateway
  python scripts/sc.py deploy comp     deploy apps/comp as a sealed app
  python scripts/sc.py publish examples/hello "Ana"    deploy a folder and get Ana's link
  python scripts/sc.py log             who opened what in the last 24 hours
  python scripts/sc.py share           a web page on this computer: who has access, add or remove people
  python scripts/sc.py secret <app> <name>             save a secret (typed or piped in) for a declared read
  python scripts/sc.py backup <app>                    copy what the app saved into backups/
  python scripts/sc.py restore <app> <file or date>    put a backup file or a daily snapshot back
  python scripts/sc.py snapshots <app>                 list the app's daily snapshots
  python scripts/sc.py snapshots-up                    create or update the daily snapshot job (once)
An app folder may hold permissions.json: the outside URLs the gateway reads for it, and whether it saves.
  {"reads": [{"name": "repo", "url": "https://...", "why": "plain words", "secret": "optional-name"}],
   "saves": true}
Then share it:  python scripts/share.py add comp "Ana" --claim --days 7
"""
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

PROFILE, REGION, TABLE = "school", "us-west-1", "small-cloud-grants"
DATA_TABLE, SAVE_BYTES = "small-cloud-data", 50_000  # what apps save, and the most one app can keep
GATEWAY, GATEWAY_ROLE, APP_ROLE = "small-cloud-gateway", "small-cloud-gateway", "small-cloud-app"
SNAPSHOT, SNAPSHOT_TABLE = "small-cloud-snapshot", "small-cloud-snapshots"  # function and role; table
SNAPSHOT_TIME = "cron(0 9 * * ? *)"  # daily at 09:00 UTC
PASSKEY = "small-cloud-passkey"  # function and role: checks passkey signatures, may only write logs
VPC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"  # apps had this before
SEALED = "small-cloud-sealed"  # the private network apps run in
# What Lambda needs to attach a function to a private network.
ENI = ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DescribeSubnets",
       "ec2:DeleteNetworkInterface", "ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses"]
LOG_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
LOG_DAYS = 14  # how long the gateway's log is kept, so it doesn't cost more every month
# What a key pasted into code looks like. [ ] stops this file from matching its own pattern.
SECRETS = {
    "AWS access key": r"(?:AKIA|ASIA)[0-9A-Z]{16}",
    "private key": r"-----BEGIN [A-Z ]*PRIVATE[ ]KEY",
    "GitHub token": r"gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22}",
    "API key": r"(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{20}|(?:sk|rk)_live_[A-Za-z0-9]{16}"
               r"|xox[abprs]-[0-9A-Za-z-]{20}|AIza[0-9A-Za-z_-]{35})",
}


def aws(*args, ok_fail=False):
    r = subprocess.run(["aws", *args, "--profile", PROFILE, "--region", REGION, "--output", "json"],
                       capture_output=True, text=True)
    if r.returncode and not ok_fail:
        raise SystemExit(r.stderr)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None


def role(name, managed_policy=None, inline=None):
    """Return the role's ARN, creating it if needed. inline (a policy) is written on every call."""
    found = aws("iam", "get-role", "--role-name", name, ok_fail=True)
    created = not found
    if created:
        found = aws("iam", "create-role", "--role-name", name,
                    "--assume-role-policy-document", "file://scripts/lambda-trust.json")
        if managed_policy:
            aws("iam", "attach-role-policy", "--role-name", name, "--policy-arn", managed_policy)
    if inline:
        aws("iam", "put-role-policy", "--role-name", name, "--policy-name", name, "--policy-document", json.dumps(inline))
    if created:
        time.sleep(12)  # new roles take a few seconds before Lambda accepts them
    return found["Role"]["Arn"]


def app_policy(account_region):
    """What every app's role may do. account_region is "arn:aws:lambda:<region>:<account>".

    An app can read its own AWS keys and print them on its page, and the keys work from anywhere.
    So they are made worth nothing: logs only into apps' own log groups, and the network calls Lambda
    makes to attach an app to its private network are refused when the app's own code makes them
    (Lambda marks the keys it hands to function code with lambda:SourceFunctionArn).
    """
    logs = account_region.replace(":lambda:", ":logs:") + ":log-group:/aws/lambda/small-cloud-app-*"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [logs, logs + ":*"]},
        {"Effect": "Allow", "Action": ENI, "Resource": "*"},
        {"Effect": "Deny", "Action": ENI, "Resource": "*", "Condition": {
            "ArnLike": {"lambda:SourceFunctionArn": f"{account_region}:function:small-cloud-app-*"}}}]}


def account_region():
    """ "arn:aws:lambda:<region>:<account>", read from the grants table so nothing is typed in."""
    table_arn = aws("dynamodb", "describe-table", "--table-name", TABLE)["Table"]["TableArn"]
    return table_arn.split(":table/")[0].replace(":dynamodb:", ":lambda:")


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


def data_table():
    """Return the ARN of the table for saved data, creating it if needed. It bills per request only."""
    found = aws("dynamodb", "describe-table", "--table-name", DATA_TABLE, ok_fail=True)
    if not found:
        aws("dynamodb", "create-table", "--table-name", DATA_TABLE, "--billing-mode", "PAY_PER_REQUEST",
            "--attribute-definitions", "AttributeName=app,AttributeType=S",
            "--key-schema", "AttributeName=app,KeyType=HASH")
        aws("dynamodb", "wait", "table-exists", "--table-name", DATA_TABLE)
        found = aws("dynamodb", "describe-table", "--table-name", DATA_TABLE)
    return found["Table"]["TableArn"]


def up():
    table_arn = aws("dynamodb", "describe-table", "--table-name", TABLE)["Table"]["TableArn"]
    account_region = table_arn.split(":table/")[0].replace(":dynamodb:", ":lambda:")
    # No public address: only the gateway can run it.
    push(PASSKEY, package(PASSKEY, "passkey"), [
        "--runtime", "nodejs22.x", "--handler", "verify.handler", "--role", role(PASSKEY, LOG_POLICY),
        "--timeout", "5", "--memory-size", "256"])
    arn = role(GATEWAY_ROLE, LOG_POLICY)
    # The gateway may read grants, write only the claim, passkey, setup code try count and rate limit
    # fields (never the code's hash), read and write saved data, and run apps and the passkey check. Nothing else.
    writable = ["token_hash", "claimed", "pk_challenge", "pk_challenge_until", "pk_session",
                "pk_session_until", "pk_public", "pk_credential", "rl_minute", "rl_count",
                "code_tries"]
    aws("iam", "put-role-policy", "--role-name", GATEWAY_ROLE, "--policy-name", "gateway",
        "--policy-document", json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": table_arn},
            {"Effect": "Allow", "Action": "dynamodb:UpdateItem", "Resource": table_arn, "Condition": {
                "ForAllValues:StringEquals": {"dynamodb:Attributes": writable},
                # ForAllValues alone also passes a request that names no fields at all.
                "Null": {"dynamodb:Attributes": "false"},
                "StringEqualsIfExists": {"dynamodb:ReturnValues": ["NONE", "UPDATED_OLD", "UPDATED_NEW"]}}},
            {"Effect": "Allow", "Action": ["dynamodb:GetItem", "dynamodb:PutItem"], "Resource": data_table()},
            {"Effect": "Allow", "Action": "ssm:GetParameter",
             "Resource": account_region.replace(":lambda:", ":ssm:") + ":parameter/small-cloud/*"},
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
    logs = f"/aws/lambda/{GATEWAY}"
    aws("logs", "create-log-group", "--log-group-name", logs, ok_fail=True)  # fails if it already exists
    aws("logs", "put-retention-policy", "--log-group-name", logs, "--retention-in-days", str(LOG_DAYS))
    print("gateway is up")


def sealed_network():
    """A private network of its own for apps, with no way out at all: no internet, no AWS endpoints,
    and its name lookups (DNS) turned off, because a looked-up name can itself carry data out.
    Created on first use. None of it is billed."""
    tagged = ["--filters", f"Name=tag:Name,Values={SEALED}"]
    tag = lambda kind: ["--tag-specifications", f"ResourceType={kind},Tags=[{{Key=Name,Value={SEALED}}}]"]
    vpcs = aws("ec2", "describe-vpcs", *tagged)["Vpcs"]
    vpc = vpcs[0]["VpcId"] if vpcs else aws("ec2", "create-vpc", "--cidr-block", "10.30.0.0/16", *tag("vpc"))["Vpc"]["VpcId"]
    aws("ec2", "modify-vpc-attribute", "--vpc-id", vpc, "--enable-dns-support", '{"Value":false}')  # every time
    subnets = aws("ec2", "describe-subnets", *tagged)["Subnets"]
    subnet = subnets[0]["SubnetId"] if subnets else aws(
        "ec2", "create-subnet", "--vpc-id", vpc, "--cidr-block", "10.30.1.0/24", *tag("subnet"))["Subnet"]["SubnetId"]
    groups = aws("ec2", "describe-security-groups", "--filters", f"Name=vpc-id,Values={vpc}",
                 f"Name=group-name,Values={SEALED}")["SecurityGroups"]
    if groups:
        group = groups[0]["GroupId"]
    else:
        group = aws("ec2", "create-security-group", "--group-name", SEALED, "--vpc-id", vpc,
                    "--description", "No outbound traffic", *tag("security-group"))["GroupId"]
        aws("ec2", "revoke-security-group-egress", "--group-id", group,
            "--ip-permissions", json.dumps([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]))
    return f"SubnetIds={subnet},SecurityGroupIds={group}"


def read_permissions(folder):
    """The reads declared in the folder's permissions.json, checked. No file means no reads."""
    path = f"{folder}/permissions.json"
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not (isinstance(data, dict) and set(data) <= {"reads", "saves"} and isinstance(data.get("saves", False), bool)):
        raise SystemExit(f'{path} may hold only "reads" (a list) and "saves" (true or false).')
    reads = data.get("reads", [])
    if not isinstance(reads, list) or len(reads) > 3:  # 3 reads of 3 seconds fit in the gateway's time limit
        raise SystemExit(f'{path}: "reads" must be a list with at most 3 entries.')
    for r in reads:
        if not (isinstance(r, dict) and {"name", "url", "why"} <= set(r) <= {"name", "url", "why", "secret"}
                and all(isinstance(v, str) and v.strip() for v in r.values())):
            raise SystemExit(f"{path}: each read needs name, url and why, and may have secret.")
        for key in ("name", "secret"):
            if key in r and not re.fullmatch(r"[a-z0-9_-]{1,30}", r[key]):
                raise SystemExit(f"{path}: {key} must be lowercase letters, numbers, dashes or underscores.")
        # One fixed https address: a plain site name (no login or port part) and nothing to fill in.
        if not re.fullmatch(r"https://[a-z0-9-]+(\.[a-z0-9-]+)+([/?][!-~]*)?", r["url"]) or set("{}\\#") & set(r["url"]):
            raise SystemExit(f"{path}: url must be a full https:// address, not '{r['url']}'.")
        if len(r["why"]) > 200 or not r["why"].isprintable():
            raise SystemExit(f"{path}: why must be one plain line, 200 characters at most.")
    if len({r["name"] for r in reads}) != len(reads):
        raise SystemExit(f"{path}: two reads have the same name.")
    return reads


def read_saves(folder):
    """True if the folder's permissions.json says the app saves things."""
    read_permissions(folder)  # checks the file
    path = f"{folder}/permissions.json"
    if not os.path.exists(path):
        return False
    with open(path, encoding="utf-8") as f:
        return json.load(f).get("saves", False)


def find_secrets(folder):
    """Likely secrets among the files that would be uploaded. Says where, never what."""
    found = []
    for here, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d != "__pycache__"]  # package() leaves these out too
        for file in files:
            path = os.path.join(here, file).replace("\\", "/")
            if file.lower() == ".env" or file.lower().startswith(".env.") or file.lower().endswith(".env"):
                found.append(f"{path}: .env file")
                continue
            with open(path, encoding="latin-1") as f:  # latin-1 can read any file
                for number, line in enumerate(f, 1):
                    found += [f"{path} line {number}: looks like a {kind}"
                              for kind, pattern in SECRETS.items() if re.search(pattern, line)]
    return found


def secret(app, name):
    """Save a secret for one of the app's declared reads. The value never goes on a command line."""
    key = {"token_hash": {"S": f"manifest#{app}"}}
    item = (aws("dynamodb", "get-item", "--table-name", TABLE, "--key", json.dumps(key),
                "--consistent-read") or {}).get("Item", {})
    hosts = {urlsplit(r["M"]["url"]["S"]).hostname for r in item.get("reads", {}).get("L", [])
             if r["M"].get("secret", {}).get("S") == name}
    if len(hosts) != 1:
        raise SystemExit(f"Deploy '{app}' first, with permissions.json using the secret '{name}' for one site.")
    host = hosts.pop()
    value = (getpass.getpass("Secret: ") if sys.stdin.isatty() else sys.stdin.read()).strip()
    if not value:
        raise SystemExit("No secret given.")
    # The AWS command reads the value from a private temporary file, removed right after.
    handle, path = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(handle, "w") as f:
            json.dump({"Name": f"/small-cloud/{app}/{name}", "Type": "SecureString", "Tier": "Standard",
                       "Overwrite": True, "Value": json.dumps({"host": host, "value": value})}, f)
        aws("ssm", "put-parameter", "--cli-input-json", f"file://{path}")
    finally:
        os.remove(path)
    print(f"saved. The gateway will send it only to {host}; the app never sees it.")


def deploy(target):
    """target is a folder holding app.py or app.mjs, or the name of one under apps/."""
    folder = target if os.path.isdir(target) else f"apps/{target}"
    app = os.path.basename(os.path.normpath(folder)).lower()
    if not re.fullmatch(r"[a-z0-9-]{1,30}", app):
        raise SystemExit(f"Folder name '{app}' must be lowercase letters, numbers and dashes.")
    if not any(os.path.exists(f"{folder}/{f}") for f in ("app.py", "app.mjs")):
        raise SystemExit(f"No app.py or app.mjs in {folder}")
    reads, saves = read_permissions(folder), read_saves(folder)  # checked before anything is uploaded
    found = find_secrets(folder)
    if found:
        raise SystemExit("Not deployed. This folder seems to hold secrets:\n  " + "\n  ".join(found) +
                         "\nTake them out. If the app needs a key for an outside site, declare the read in "
                         "permissions.json\nwith a \"secret\" name, deploy, then save the key with: "
                         "python scripts/sc.py secret <app> <name>")
    name = f"small-cloud-app-{app}"
    # The app's role has no permissions beyond writing its logs; Lambda alone may use it to join the network.
    here = account_region()
    arn = role(APP_ROLE, inline=app_policy(here))
    aws("iam", "detach-role-policy", "--role-name", APP_ROLE, "--policy-arn", VPC_POLICY, ok_fail=True)  # older apps
    # app.mjs means JavaScript, app.py means Python. Each has a small wrapper that calls handle().
    if os.path.exists(f"{folder}/app.mjs"):
        wrapper, language = "runtime-node", ["--runtime", "nodejs22.x", "--handler", "index.handler"]
    else:
        wrapper, language = "runtime", ["--runtime", "python3.13", "--handler", "runtime.lambda_handler"]
    network = sealed_network()
    if not push(name, package(name, folder, wrapper), [
            *language, "--role", arn, "--timeout", "5", "--memory-size", "256", "--vpc-config", network]):
        now = aws("lambda", "get-function-configuration", "--function-name", name)["VpcConfig"]
        if f"SubnetIds={','.join(now['SubnetIds'])},SecurityGroupIds={','.join(now['SecurityGroupIds'])}" != network:
            aws("lambda", "update-function-configuration", "--function-name", name, "--vpc-config", network)
            aws("lambda", "wait", "function-updated-v2", "--function-name", name)
    logs = f"/aws/lambda/{name}"  # kept 14 days, like the gateway's
    aws("logs", "create-log-group", "--log-group-name", logs, ok_fail=True)
    aws("logs", "put-retention-policy", "--log-group-name", logs, "--retention-in-days", str(LOG_DAYS))
    # Written on every deploy, so removing permissions.json takes the permissions away.
    aws("dynamodb", "put-item", "--table-name", TABLE, "--item", json.dumps({
        "token_hash": {"S": f"manifest#{app}"},
        "reads": {"L": [{"M": {k: {"S": v} for k, v in r.items()}} for r in reads]},
        **({"saves": {"BOOL": True}} if saves else {})}))
    print(f"{app} is deployed (no public address; reached only through the gateway)")
    for r in reads:
        print(f"  the gateway reads {r['url']} for it" + (f" with secret '{r['secret']}'" if "secret" in r else ""))
    if saves:
        print("  it can save data, and the viewer is told so")
    return app


def saved_item(app):
    """(what the app saved, as JSON text, and its version number). Stops if the app doesn't save."""
    def item(table, key):
        found = aws("dynamodb", "get-item", "--table-name", table, "--key", json.dumps(key), "--consistent-read")
        return (found or {}).get("Item", {})

    if not item(TABLE, {"token_hash": {"S": f"manifest#{app}"}}).get("saves", {}).get("BOOL"):
        raise SystemExit(f"'{app}' is not deployed as an app that saves things.")
    data = item(DATA_TABLE, {"app": {"S": app}})
    return (data["saved"]["S"], int(data["ver"]["N"])) if data else ("{}", 0)


def backup(app):
    text, _ = saved_item(app)
    os.makedirs("backups", exist_ok=True)  # ignored by git: it can hold people's names
    path = f"backups/{app}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    with open(path, "w", encoding="utf-8") as f:
        json.dump(json.loads(text), f, indent=2)
    print(f"wrote {path}")


def snapshot_policy(data_arn, snapshot_arn):
    """All the snapshot function may do: read the saved data, add snapshots, write its own log."""
    logs = data_arn.split(":table/")[0].replace(":dynamodb:", ":logs:") + f":log-group:/aws/lambda/{SNAPSHOT}"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "dynamodb:Scan", "Resource": data_arn},
        {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": snapshot_arn},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": logs + ":*"}]}


def snapshots_up():
    """The snapshot table, function and daily schedule. Leaves the gateway and apps alone."""
    found = aws("dynamodb", "describe-table", "--table-name", SNAPSHOT_TABLE, ok_fail=True)
    if not found:
        aws("dynamodb", "create-table", "--table-name", SNAPSHOT_TABLE, "--billing-mode", "PAY_PER_REQUEST",
            "--attribute-definitions", "AttributeName=app,AttributeType=S", "AttributeName=date,AttributeType=S",
            "--key-schema", "AttributeName=app,KeyType=HASH", "AttributeName=date,KeyType=RANGE")
        aws("dynamodb", "wait", "table-exists", "--table-name", SNAPSHOT_TABLE)
        found = aws("dynamodb", "describe-table", "--table-name", SNAPSHOT_TABLE)
    ttl = aws("dynamodb", "describe-time-to-live", "--table-name", SNAPSHOT_TABLE)["TimeToLiveDescription"]
    if ttl["TimeToLiveStatus"] not in ("ENABLED", "ENABLING"):
        aws("dynamodb", "update-time-to-live", "--table-name", SNAPSHOT_TABLE,
            "--time-to-live-specification", "Enabled=true,AttributeName=expires")
    logs = f"/aws/lambda/{SNAPSHOT}"
    aws("logs", "create-log-group", "--log-group-name", logs, ok_fail=True)
    aws("logs", "put-retention-policy", "--log-group-name", logs, "--retention-in-days", str(LOG_DAYS))
    arn = role(SNAPSHOT, inline=snapshot_policy(data_table(), found["Table"]["TableArn"]))
    push(SNAPSHOT, package(SNAPSHOT, "snapshot"), [
        "--runtime", "python3.13", "--handler", "handler.lambda_handler", "--role", arn,
        "--timeout", "60", "--memory-size", "128"])
    function = aws("lambda", "get-function-configuration", "--function-name", SNAPSHOT)["FunctionArn"]
    rule = aws("events", "put-rule", "--name", f"{SNAPSHOT}-daily", "--schedule-expression", SNAPSHOT_TIME)["RuleArn"]
    aws("lambda", "add-permission", "--function-name", SNAPSHOT, "--statement-id", "daily", "--action",
        "lambda:InvokeFunction", "--principal", "events.amazonaws.com", "--source-arn", rule,
        ok_fail=True)  # fails if it is already there
    if aws("events", "put-targets", "--rule", f"{SNAPSHOT}-daily",
           "--targets", f"Id=snapshot,Arn={function}")["FailedEntryCount"]:
        raise SystemExit("The schedule could not be pointed at the function.")
    print("daily snapshots are on")


def snapshots(app):
    """List the app's snapshots, oldest first. Shows sizes, not what was saved."""
    found = aws("dynamodb", "query", "--table-name", SNAPSHOT_TABLE, "--key-condition-expression", "#a = :a",
                "--expression-attribute-names", '{"#a": "app"}',
                "--expression-attribute-values", json.dumps({":a": {"S": app}}))["Items"]
    for item in found:
        print(f"{item['date']['S']}  version {item['ver']['N']}, {len(item['saved']['S'].encode())} bytes")
    print(f"{len(found)} snapshot(s) of {app}")


def restore(app, source):
    """Replace what the app has saved with a backup file, or with the snapshot of a date (YYYY-MM-DD)."""
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", source):
        key = {"app": {"S": app}, "date": {"S": source}}
        item = (aws("dynamodb", "get-item", "--table-name", SNAPSHOT_TABLE, "--key", json.dumps(key),
                    "--consistent-read") or {}).get("Item")
        if not item:
            raise SystemExit(f"No snapshot of '{app}' for {source}. See: python scripts/sc.py snapshots {app}")
        data = json.loads(item["saved"]["S"])
    else:
        with open(source, encoding="utf-8") as f:
            data = json.load(f)
    text = json.dumps(data)
    if not isinstance(data, dict) or len(text) > SAVE_BYTES:
        raise SystemExit(f"{source} must hold one JSON object of at most {SAVE_BYTES} bytes.")
    _, version = saved_item(app)
    request = {"TableName": DATA_TABLE,
               "Item": {"app": {"S": app}, "saved": {"S": text}, "ver": {"N": str(version + 1)}},
               "ConditionExpression": "attribute_not_exists(ver)"}
    if version:  # fails, rather than overwrite, if someone saves while this runs
        request.update(ConditionExpression="ver = :old", ExpressionAttributeValues={":old": {"N": str(version)}})
    # Through a file: saved data can be longer than Windows allows on a command line.
    handle, temp = tempfile.mkstemp(suffix=".json")
    try:
        with os.fdopen(handle, "w") as f:
            json.dump(request, f)
        aws("dynamodb", "put-item", "--cli-input-json", f"file://{temp}")
    finally:
        os.remove(temp)
    print(f"restored {app} from {source}")


def publish(folder, person):
    """Deploy a folder and make one locked, one-week link for one person."""
    started = time.time()
    app = os.path.basename(os.path.normpath(folder)).lower()
    # A folder someone sent you, named like one of your apps, would otherwise take over that app's links,
    # saved data and secrets.
    if aws("lambda", "get-function", "--function-name", f"small-cloud-app-{app}", ok_fail=True):
        raise SystemExit(f"Not published: an app called '{app}' already exists, and publish only makes new ones.\n"
                         f"To update it: python scripts/sc.py deploy {folder}\n"
                         f"To give someone else a link: python scripts/share.py add {app} \"<name>\" --claim --days 7")
    app = deploy(folder)
    subprocess.run([sys.executable, "scripts/share.py", "add", app, person, "--claim", "--days", "7"], check=True)
    print(f"took {time.time() - started:.0f} seconds")


def visits(hours=24):
    """Visits from the gateway's log, oldest first."""
    since = str(int((time.time() - hours * 3600) * 1000))
    events = aws("logs", "filter-log-events", "--log-group-name", f"/aws/lambda/{GATEWAY}",
                 "--start-time", since, "--filter-pattern", "sc_access")["events"]
    found = []
    for e in events:  # other lines can mention sc_access too (an error message, say): skip those
        try:
            line = json.loads(e["message"])
        except ValueError:
            continue
        if isinstance(line, dict) and {"sc_access", "app", "viewer", "at"} <= set(line):
            found.append(line)
    return found


def log():
    found = visits()
    for line in found:
        when = time.strftime("%b %d %H:%M", time.localtime(line["at"]))
        print(f"{when}  {line['app']:10} {line['viewer'] or '-':20} {line['sc_access']}")
    print(f"{len(found)} visit(s)")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "up":
        up()
    elif command == "deploy" and len(sys.argv) > 2:
        deploy(sys.argv[2])
    elif command == "publish" and len(sys.argv) > 3:
        publish(sys.argv[2], sys.argv[3])
    elif command == "secret" and len(sys.argv) == 4:
        secret(sys.argv[2], sys.argv[3])
    elif command == "backup" and len(sys.argv) == 3:
        backup(sys.argv[2])
    elif command == "restore" and len(sys.argv) == 4:
        restore(sys.argv[2], sys.argv[3])
    elif command == "snapshots" and len(sys.argv) == 3:
        snapshots(sys.argv[2])
    elif command == "snapshots-up":
        snapshots_up()
    elif command == "log":
        log()
    elif command == "share":
        import share_page  # ours: scripts/share_page.py
        share_page.main()
    else:
        raise SystemExit(__doc__)
