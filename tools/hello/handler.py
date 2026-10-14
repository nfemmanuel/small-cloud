"""Hello tool: the first thing the platform runs.

Lambda calls lambda_handler(event, context) once per request.
- event: the incoming HTTP request, as a dict (Lambda's Function URL format).
- context: run info from Lambda (time left, request id). Unused here.
Whatever dict we return becomes the HTTP response.
"""
import json


def lambda_handler(event, context):
    # Query string, e.g. ...?name=Ana  ->  {"name": "Ana"}. Absent when there is none.
    params = event.get("queryStringParameters") or {}
    name = params.get("name", "stranger")

    return {
        "statusCode": 200,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({"message": f"Hello, {name}. This ran on AWS Lambda."}),
    }
