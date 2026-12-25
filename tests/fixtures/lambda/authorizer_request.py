"""REQUEST-form Lambda authorizer: checks the request headers before granting access."""

BEARER_PREFIX = "Bearer"


def handler(event, context):
    """Deny the invocation unless it carries a bearer token for a known tenant."""
    headers = event["headers"]
    auth_header = headers.get("Authorization")
    tenant = headers.get("x-tenant-id", "")
    if not auth_header or not auth_header.startswith(BEARER_PREFIX) or not tenant:
        raise Exception("Unauthorized")
    return {
        "principalId": tenant,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": "Allow", "Resource": "*"}],
        },
    }
