"""TOKEN-form Lambda authorizer: verifies the bearer token and returns an IAM policy."""

import json

TOKENS_FILE = "tokens.json"


def verify_token(token: str) -> str | None:
    """Resolve a bearer token to a principal id, or None when the token is unknown."""
    with open(TOKENS_FILE, encoding="utf-8") as fh:
        principals = json.load(fh)
    return principals.get(token)


def lambda_handler(event, context):
    """Allow the invocation only when the bearer token belongs to a known principal."""
    token = event["authorizationToken"]
    method_arn = event["methodArn"]
    principal_id = verify_token(token)
    if principal_id is None:
        return {
            "principalId": "anonymous",
            "policyDocument": {
                "Version": "2012-10-17",
                "Statement": [{"Action": "execute-api:Invoke", "Effect": "Deny", "Resource": "*"}],
            },
        }
    return {
        "principalId": principal_id,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {"Action": "execute-api:Invoke", "Effect": "Allow", "Resource": method_arn}
            ],
        },
    }
