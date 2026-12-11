"""How apps are sealed in, offline: sc.py with AWS faked, checking what it would ask AWS for."""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import sc  # noqa: E402  ours: scripts/sc.py

HERE = "arn:aws:lambda:us-west-1:acct"


class Sealed(unittest.TestCase):
    def fake(self, **replace):
        for name, new in replace.items():
            self.addCleanup(setattr, sc, name, getattr(sc, name))
            setattr(sc, name, new)

    def test_app_network_has_name_lookups_turned_off(self):
        # A looked-up name can carry data out (DNS tunnelling), so the apps' network can't look up any.
        calls = []

        def aws(*args, **_):
            calls.append(args)
            return {"describe-vpcs": {"Vpcs": [{"VpcId": "v"}]}, "describe-subnets": {"Subnets": [{"SubnetId": "s"}]},
                    "describe-security-groups": {"SecurityGroups": [{"GroupId": "g"}]}}.get(args[1])
        self.fake(aws=aws)
        self.assertEqual(sc.sealed_network(), "SubnetIds=s,SecurityGroupIds=g")
        self.assertIn(("ec2", "modify-vpc-attribute", "--vpc-id", "v", "--enable-dns-support", '{"Value":false}'), calls)
        self.assertNotIn("small-cloud-locked", json.dumps(calls))  # not the tools' network, which needs DNS

    def test_redeploy_moves_an_app_into_the_sealed_network(self):
        calls = []

        def aws(*args, **_):
            calls.append(args)
            if args[1] == "get-function-configuration":
                return {"VpcConfig": {"SubnetIds": ["old"], "SecurityGroupIds": ["old-g"]}}
        self.fake(aws=aws, role=lambda *a, **k: "arn", push=lambda *a: False, package=lambda *a: "zip",
                  sealed_network=lambda: "SubnetIds=s,SecurityGroupIds=g", account_region=lambda: HERE)
        with redirect_stdout(io.StringIO()):
            sc.deploy(str(ROOT / "examples" / "hello"))
        self.assertIn(("lambda", "update-function-configuration", "--function-name", "small-cloud-app-hello",
                       "--vpc-config", "SubnetIds=s,SecurityGroupIds=g"), calls)
        self.assertIn(("logs", "put-retention-policy", "--log-group-name", "/aws/lambda/small-cloud-app-hello",
                       "--retention-in-days", "14"), calls)
        self.assertIn(("iam", "detach-role-policy", "--role-name", "small-cloud-app", "--policy-arn", sc.VPC_POLICY),
                      calls)

    def test_app_keys_are_worth_nothing_outside_the_app(self):
        policy = sc.app_policy(HERE)
        allows = [s for s in policy["Statement"] if s["Effect"] == "Allow"]
        denies = [s for s in policy["Statement"] if s["Effect"] == "Deny"]
        logs = next(s for s in allows if "logs:PutLogEvents" in s["Action"])
        self.assertTrue(all("/aws/lambda/small-cloud-app-" in r for r in logs["Resource"]))  # not the gateway's log
        self.assertEqual(denies[0]["Action"], sc.ENI)
        self.assertEqual(denies[0]["Condition"], {"ArnLike": {"lambda:SourceFunctionArn":
                                                              f"{HERE}:function:small-cloud-app-*"}})
        everything = {a for s in allows for a in s["Action"]}
        self.assertEqual(everything - set(sc.ENI), {"logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"})

    def test_publish_never_replaces_an_app_that_exists(self):
        calls = []
        self.fake(aws=lambda *a, **_: calls.append(a) or {"Configuration": {}},
                  deploy=lambda *a: self.fail("deployed over an existing app"))
        with self.assertRaises(SystemExit) as stop:
            sc.publish(str(ROOT / "examples" / "hello"), "Ana")
        self.assertIn("already exists", str(stop.exception))
        self.assertEqual([c[:2] for c in calls], [("lambda", "get-function")])


if __name__ == "__main__":
    unittest.main()
