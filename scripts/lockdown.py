"""Cut a tool off from the internet, leaving only the grants table reachable.

Usage (from repo root):
  python scripts/lockdown.py probe          lock one tool down
  python scripts/lockdown.py probe --undo   give it normal internet again

How: the function moves into a private network (VPC) that has no internet gateway.
A "gateway endpoint" gives that network a private road to DynamoDB and nowhere else.
None of these pieces has an hourly charge. Safe to run twice.
Not covered: DNS lookups still resolve inside the VPC.
"""
import argparse
import json
import subprocess

NAME = "small-cloud-locked"
ROLE = "small-cloud-lambda-grants"
VPC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"


def aws(*args, ok_fail=False):
    r = subprocess.run(["aws", *args, "--profile", PROFILE, "--region", REGION, "--output", "json"],
                       capture_output=True, text=True)
    if r.returncode and not ok_fail:
        raise SystemExit(r.stderr)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout.strip() else None


def find(kind, key, extra=()):
    """First EC2 thing of this kind that we tagged earlier, or None."""
    found = aws("ec2", f"describe-{kind}", "--filters", f"Name=tag:Name,Values={NAME}", *extra)[key]
    return found[0] if found else None


def tag(resource_type):
    return ["--tag-specifications", f"ResourceType={resource_type},Tags=[{{Key=Name,Value={NAME}}}]"]


def network():
    """Create whatever is missing and return (subnet id, security group id)."""
    vpc = find("vpcs", "Vpcs") or aws("ec2", "create-vpc", "--cidr-block", "10.20.0.0/16", *tag("vpc"))["Vpc"]
    vpc_id = vpc["VpcId"]
    subnet = find("subnets", "Subnets") or aws(
        "ec2", "create-subnet", "--vpc-id", vpc_id, "--cidr-block", "10.20.1.0/24", *tag("subnet"))["Subnet"]
    table = find("route-tables", "RouteTables") or aws(
        "ec2", "create-route-table", "--vpc-id", vpc_id, *tag("route-table"))["RouteTable"]
    if not any(a.get("SubnetId") == subnet["SubnetId"] for a in table.get("Associations", [])):
        aws("ec2", "associate-route-table", "--route-table-id", table["RouteTableId"],
            "--subnet-id", subnet["SubnetId"])
    service = f"com.amazonaws.{REGION}.dynamodb"
    endpoints = aws("ec2", "describe-vpc-endpoints", "--filters", f"Name=vpc-id,Values={vpc_id}",
                    f"Name=service-name,Values={service}")["VpcEndpoints"]
    if not endpoints:
        aws("ec2", "create-vpc-endpoint", "--vpc-id", vpc_id, "--service-name", service,
            "--route-table-ids", table["RouteTableId"])
    group = find("security-groups", "SecurityGroups")
    if not group:
        group_id = aws("ec2", "create-security-group", "--group-name", NAME, "--vpc-id", vpc_id,
                       "--description", "Outbound to DynamoDB only", *tag("security-group"))["GroupId"]
        # New groups allow all outbound traffic. Remove that rule.
        aws("ec2", "revoke-security-group-egress", "--group-id", group_id,
            "--ip-permissions", json.dumps([{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]))
    else:
        group_id = group["GroupId"]
    prefix = aws("ec2", "describe-prefix-lists", "--filters", f"Name=prefix-list-name,Values={service}")
    # Fails harmlessly if the rule is already there.
    aws("ec2", "authorize-security-group-egress", "--group-id", group_id, "--ip-permissions", json.dumps(
        [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
          "PrefixListIds": [{"PrefixListId": prefix["PrefixLists"][0]["PrefixListId"]}]}]), ok_fail=True)
    return subnet["SubnetId"], group_id


p = argparse.ArgumentParser()
p.add_argument("tool")
p.add_argument("--undo", action="store_true")
p.add_argument("--profile", default="school")
p.add_argument("--region", default="us-west-1")
a = p.parse_args()
PROFILE, REGION, fn = a.profile, a.region, f"small-cloud-{a.tool}"

if a.undo:
    config = "SubnetIds=[],SecurityGroupIds=[]"
else:
    # Lets Lambda attach the function to a private network.
    aws("iam", "attach-role-policy", "--role-name", ROLE, "--policy-arn", VPC_POLICY)
    subnet_id, group_id = network()
    config = f"SubnetIds={subnet_id},SecurityGroupIds={group_id}"
aws("lambda", "update-function-configuration", "--function-name", fn, "--vpc-config", config)
aws("lambda", "wait", "function-updated-v2", "--function-name", fn)
print(f"{fn}: {'internet restored' if a.undo else 'locked down'}")
