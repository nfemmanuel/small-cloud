"""Once a day, copy what each app saved into small-cloud-snapshots. Run by an EventBridge schedule.

One copy per app per day (UTC). DynamoDB deletes a copy by itself after 30 days.
"""
import time

import boto3  # package-provided: AWS SDK, already installed in the Lambda runtime

DATA = boto3.resource("dynamodb").Table("small-cloud-data")
SNAPSHOTS = boto3.resource("dynamodb").Table("small-cloud-snapshots")
KEEP_DAYS = 30


def lambda_handler(event, context):
    now = int(time.time())
    date = time.strftime("%Y-%m-%d", time.gmtime(now))
    copied, page = 0, {}
    while True:
        found = DATA.scan(ConsistentRead=True, **page)
        for item in found["Items"]:
            SNAPSHOTS.put_item(Item={**item, "date": date, "taken": now, "expires": now + KEEP_DAYS * 86400})
            copied += 1
        if "LastEvaluatedKey" not in found:  # a scan returns at most 1 MB at a time
            break
        page = {"ExclusiveStartKey": found["LastEvaluatedKey"]}
    print(f"snapshot {date}: copied {copied} app(s)")
    return {"date": date, "copied": copied}
