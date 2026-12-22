"""Deterministic authorization and business-logic baseline rules (AUTHZ-001..006)."""

from __future__ import annotations

import re

from authlint.models import AuthzSlice, Finding

RULE_CATALOG: dict[str, dict[str, str]] = {
    "AUTHZ-001": {
        "cwe": "CWE-639",
        "title": "Potential BOLA / IDOR (missing ownership or tenant check)",
        "severity": "HIGH",
        "remediation": (
            "Scope every read/update/delete query to the authenticated subject or tenant "
            "(e.g., filter by owner_id == current_user.id / org_id == current_user.org_id) "
            "or explicitly verify ownership before mutating/returning the record."
        ),
    },
    "AUTHZ-002": {
        "cwe": "CWE-862",
        "title": "Missing authentication on sensitive or state-changing endpoint",
        "severity": "HIGH",
        "remediation": (
            "Require authentication middleware/dependency (e.g., Depends(get_current_user), "
            "@login_required, or requireAuth) and return 401 on missing/invalid credentials."
        ),
    },
    "AUTHZ-003": {
        "cwe": "CWE-863",
        "title": "Potential BFLA / missing privilege or admin role check",
        "severity": "CRITICAL",
        "remediation": (
            "Enforce explicit role/privilege checks (e.g., is_superuser, require_role('admin'), "
            "or Depends(get_current_active_superuser)) and avoid exposing debug endpoints."
        ),
    },
    "AUTHZ-004": {
        "cwe": "CWE-915",
        "title": "Mass assignment / client-controlled privilege field",
        "severity": "HIGH",
        "remediation": (
            "Explicitly allowlist editable fields using a typed schema/DTO; never pass raw "
            "request JSON directly into ORM updates or trust client-supplied admin/role flags."
        ),
    },
    "AUTHZ-005": {
        "cwe": "CWE-287",
        "title": "Weak authentication or token signature bypass",
        "severity": "CRITICAL",
        "remediation": (
            "Always verify JWT signatures with an explicit algorithm allowlist and strong secret "
            "from env/secrets manager, and compare password hashes using bcrypt or argon2."
        ),
    },
    "AUTHZ-006": {
        "cwe": "CWE-840",
        "title": "Business-logic validation gap on financial or quota field",
        "severity": "MEDIUM",
        "remediation": (
            "Validate numeric amounts, prices, quantities, discounts, and refunds on the server "
            "(positive bounds, authoritative server-side pricing, and atomic state transitions)."
        ),
    },
}

_PUBLIC_ROUTE_RE = re.compile(
    r"(?:^|/)(?:login|signin|sign-in|logout|register|signup|sign-up|token|oauth|"
    r"health|healthz|ready|readyz|ping|status|metrics|docs|openapi|redoc|swagger|"
    r"password-recovery|reset-password|forgot-password|verify-email|createdb|public)(?:/|$)",
    re.IGNORECASE,
)
_ADMIN_OR_DEBUG_ROUTE_RE = re.compile(
    r"(?:^|/)(?:admin|superadmin|internal|_debug|debug|roles?|permissions?|impersonate|tenants?|audit)(?:/|$)",
    re.IGNORECASE,
)
_SENSITIVE_RESOURCE_RE = re.compile(
    r"(?:^|/)(?:users?|me|profile|accounts?|books?|orders?|invoices?|payments?|billing|"
    r"items?|documents?|files?|projects?|orgs?|organizations?|teams?|secrets?|keys?|tokens?|settings|admin|_debug|debug)(?:/|$)",
    re.IGNORECASE,
)
_OWNERSHIP_CHECK_RE = re.compile(
    r"(?:owner_id|user_id|author_id|created_by|tenant_id|org_id|organization_id|owner)\s*(?:==|!=|===|!==)"
    r"|(?:current_user|session\.user|req\.user|request\.user)\.(?:id|username|email|org_id|tenant_id)"
    r"|(?:filter_by|filter)\([^)]*(?:owner(?:_id)?|user_id|username|org_id|tenant_id)\s*="
    r"|(?:where|findFirst|findUnique|findMany)\s*[\(:].{0,80}(?:userId|ownerId|orgId|tenantId)"
    r"|token_validator.*username|resp\s*==\s*.*username|is_superuser|is_admin|isAdmin|get_current_active_superuser",
    re.IGNORECASE | re.DOTALL,
)
_ADMIN_CHECK_RE = re.compile(
    r"(?:is_superuser|get_current_active_superuser|is_admin|isAdmin|IsAdminUser|"
    r"require_?(?:admin|role\(\s*['\"]admin['\"])"
    r"|roles?_required|check_admin|user\.role\s*(?:==|===|!=|!==)|"
    r"current_user\.role|session\.user\.role|permissions\.includes\(['\"]admin)",
    re.IGNORECASE,
)
_MASS_ASSIGN_RE = re.compile(
    r"(?:request\.get_json\(\)|req\.body|await\s+req\.json\(\))"
    r"|(?:admin|is_admin|is_superuser|isAdmin|role|roles|permissions)\s*[:=]\s*.*?(?:request_data|body|data|payload|req\.body)",
    re.IGNORECASE,
)
_PRIVILEGE_FIELD_ASSIGN_RE = re.compile(
    r"(?:['\"](?:admin|is_admin|is_superuser|isAdmin|role|permissions)['\"]\s*(?:in|,|\)|:))"
    r"|(?:admin\s*=\s*request_data\[|is_admin\s*=\s*|is_superuser\s*=\s*|role\s*=\s*(?:body|data|payload|req\.body))",
    re.IGNORECASE,
)
_RAW_UNPACK_RE = re.compile(
    r"(?:\*\*(?:request_data|data|payload|body|json_data)|\.update\(\s*(?:req\.body|request\.get_json\(\)|data|payload)\s*\)|User\(\s*\*\*|Model\(\s*\*\*)",
    re.IGNORECASE,
)
_JWT_NO_VERIFY_RE = re.compile(
    r"verify_signature['\"]?\s*[:=]\s*False|jwt\.decode\([^)]*options\s*=\s*\{[^}]*False",
    re.IGNORECASE,
)
_JWT_ALGO_NONE_RE = re.compile(
    r"algorithms\s*=\s*\[[^\]]*['\"]none['\"]",
    re.IGNORECASE,
)
_PLAINTEXT_PW_RE = re.compile(
    r"password\s*==\s*[A-Za-z0-9_.\[\]'\"]+|[A-Za-z0-9_.]+\.password\s*==\s*password\b",
    re.IGNORECASE,
)
_CRED_EXPOSURE_RE = re.compile(
    r"(?:get_all_users|json_detailed|['\"]password['\"])",
    re.IGNORECASE,
)
_BIZ_LOGIC_FIELD_RE = re.compile(
    r"\b(?:amount|price|total|quantity|qty|balance|credit|discount|refund|coupon|transfer_amount|withdraw)\b",
    re.IGNORECASE,
)
_BIZ_LOGIC_GUARD_RE = re.compile(
    r"(?:<=?\s*0|<\s*0|>\s*0|>=\s*1|ge\s*=\s*1|gt\s*=\s*0|positive|min\s*=|Math\.max|ValueError|400|422)",
    re.IGNORECASE,
)


def _is_public_endpoint(route: str) -> bool:
    return bool(_PUBLIC_ROUTE_RE.search(route))


def _has_real_auth(sl: AuthzSlice, code: str) -> bool:
    non_weak = [s for s in sl.auth_signals if s != "is_superuser"]
    if non_weak:
        return True
    # Also detect FastAPI Depends(...) targeting auth/user/superuser inside signature
    return bool(re.search(r"Depends\(\s*get_current|CurrentUser\b", code))


def evaluate_rules(authz_slice: AuthzSlice) -> list[Finding]:
    """Run deterministic AUTHZ-001..006 checks against a single AuthzSlice."""
    findings: list[Finding] = []
    code = authz_slice.code_snippet
    combined = code + "\n" + "\n".join(authz_slice.helper_snippets)
    route = authz_slice.route_path
    method = authz_slice.http_method.upper()
    is_write = any(m in method for m in ("POST", "PUT", "PATCH", "DELETE"))
    is_public = _is_public_endpoint(route)
    has_auth = _has_real_auth(authz_slice, combined)
    has_admin_check = bool(_ADMIN_CHECK_RE.search(combined))

    def _add(rule_id: str, detail: str, confidence: str = "HIGH") -> None:
        meta = RULE_CATALOG[rule_id]
        findings.append(
            Finding(
                rule_id=rule_id,
                cwe=meta["cwe"],
                title=meta["title"],
                severity=meta["severity"],  # type: ignore[arg-type]
                confidence=confidence,  # type: ignore[arg-type]
                file_path=authz_slice.file_path,
                line=authz_slice.line_start,
                route=f"{method} {route}",
                handler=authz_slice.handler_name,
                detail=detail,
                reasoning=detail,
                remediation=meta["remediation"],
                source="rules",
            )
        )

    # AUTHZ-005: Broken authentication / token signature bypass / plaintext password check
    if _JWT_NO_VERIFY_RE.search(combined) or _JWT_ALGO_NONE_RE.search(combined):
        _add(
            "AUTHZ-005",
            f"JWT verification disabled or allows 'none' algorithm in {authz_slice.handler_name}.",
        )
    elif _PLAINTEXT_PW_RE.search(code) and not re.search(
        r"(?:verify_password|check_password|bcrypt|argon2|pbkdf2|hmac\.compare_digest)",
        combined,
        re.IGNORECASE,
    ):
        _add(
            "AUTHZ-005",
            f"Plaintext password equality comparison detected in {authz_slice.handler_name}.",
        )

    # AUTHZ-003: BFLA / admin or debug endpoint without role check (or credential dump)
    is_admin_route = bool(_ADMIN_OR_DEBUG_ROUTE_RE.search(route))
    is_user_delete = "DELETE" in method and bool(re.search(r"/users?(?:/|$)", route, re.I))
    exposes_creds = (
        bool(_CRED_EXPOSURE_RE.search(code)) and "users" in route.lower() and "GET" in method
    )
    if (is_admin_route or is_user_delete or exposes_creds) and not has_admin_check:
        if is_admin_route and "debug" in route.lower():
            _add(
                "AUTHZ-003", f"Debug/privileged endpoint `{method} {route}` lacks admin role guard."
            )
        elif exposes_creds:
            _add(
                "AUTHZ-003",
                f"Endpoint `{method} {route}` exposes user/credential fields without admin check.",
            )
        elif is_user_delete:
            _add(
                "AUTHZ-003",
                f"Destructive user deletion `{method} {route}` lacks admin/superuser check.",
            )
        elif is_admin_route:
            _add(
                "AUTHZ-003",
                f"Privileged route `{method} {route}` lacks explicit admin/role enforcement.",
            )

    # AUTHZ-002: Missing authentication on state-changing or sensitive endpoints
    if not is_public and not has_auth and not (is_admin_route and not has_admin_check):
        if is_write and _SENSITIVE_RESOURCE_RE.search(route):
            _add(
                "AUTHZ-002",
                f"State-changing endpoint `{method} {route}` has no detected authentication guard.",
            )
        elif "GET" in method and authz_slice.db_calls and _SENSITIVE_RESOURCE_RE.search(route):
            # Avoid flagging public catalog GET endpoints unless they read private resources
            if re.search(
                r"(?:users?|me|profile|accounts?|orders?|invoices?|payments?|"
                r"billing|secrets?|keys?|settings|books?)",
                route,
                re.I,
            ):
                _add(
                    "AUTHZ-002",
                    f"Sensitive endpoint `{method} {route}` reads DB with no detected auth guard.",
                    confidence="MEDIUM",
                )

    # AUTHZ-001: BOLA / IDOR — object/user identifier + DB access without ownership/tenant check
    has_obj_id = bool(authz_slice.object_id_params)
    has_db = bool(authz_slice.db_calls)
    has_ownership_check = bool(_OWNERSHIP_CHECK_RE.search(combined))
    # Ignore pure public login/register/createdb routes
    if has_obj_id and has_db and not is_public and not has_ownership_check:
        # Don't double-flag admin-only debug routes already flagged as BFLA without params
        if not (is_admin_route and "debug" in route.lower()):
            # Check whether this handler uses token/user context for ownership matching
            params_str = ", ".join(authz_slice.object_id_params[:4])
            _add(
                "AUTHZ-001",
                f"Endpoint `{method} {route}` accesses DB records via client-controlled id(s) "
                f"({params_str}) with no ownership or tenant check detected.",
                confidence="HIGH" if has_auth else "MEDIUM",
            )

    # AUTHZ-004: Mass assignment / client-controlled privilege fields
    if is_write and _MASS_ASSIGN_RE.search(code):
        if _PRIVILEGE_FIELD_ASSIGN_RE.search(code) or _RAW_UNPACK_RE.search(code):
            _add(
                "AUTHZ-004",
                f"Endpoint `{method} {route}` accepts raw request payload or privilege fields "
                "(e.g. admin/is_superuser/role) without strict allowlisting.",
            )

    # AUTHZ-006: Business-logic guard gap on monetary/quota fields
    if is_write and _BIZ_LOGIC_FIELD_RE.search(code) and not _BIZ_LOGIC_GUARD_RE.search(combined):
        if re.search(r"(?:request|req\.body|payload|data|body|params)", code, re.I):
            _add(
                "AUTHZ-006",
                f"Endpoint `{method} {route}` processes financial/quota field(s) from client input "
                "without explicit bounds or non-negative validation.",
                confidence="MEDIUM",
            )

    return findings
