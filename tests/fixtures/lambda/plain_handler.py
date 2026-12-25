"""Plain Lambda function: echoes the request body and never inspects auth-relevant keys."""

import json


def lambda_handler(event, context):
    """Return the caller's own request body."""
    body = json.loads(event["body"])
    return {"statusCode": 200, "body": json.dumps(body)}
