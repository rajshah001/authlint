"""Tests for deterministic AUTHZ-001..006 rules."""

from __future__ import annotations

from authlint.models import AuthzSlice
from authlint.rules import evaluate_rules


def _mk_slice(**kwargs) -> AuthzSlice:
    defaults = {
        "slice_id": "s1",
        "file_path": "app/api.py",
        "line_start": 10,
        "line_end": 20,
        "language": "python",
        "framework": "fastapi",
        "http_method": "GET",
        "route_path": "/api/items/{item_id}",
        "handler_name": "get_item",
        "auth_signals": [],
        "object_id_params": [],
        "db_calls": [],
        "code_snippet": "",
        "helper_snippets": [],
    }
    defaults.update(kwargs)
    return AuthzSlice(**defaults)


def test_authz001_bola_flagged_and_safe_passes() -> None:
    vuln = _mk_slice(
        auth_signals=["CurrentUser"],
        object_id_params=["item_id"],
        db_calls=["session_get"],
        code_snippet="item = session.get(Item, item_id)\nreturn item",
    )
    assert "AUTHZ-001" in {f.rule_id for f in evaluate_rules(vuln)}

    safe = _mk_slice(
        auth_signals=["CurrentUser"],
        object_id_params=["item_id"],
        db_calls=["session_get"],
        code_snippet=(
            "item = session.get(Item, item_id)\n"
            "if item.owner_id != current_user.id:\n"
            "    raise HTTPException(403)\n"
            "return item"
        ),
    )
    assert "AUTHZ-001" not in {f.rule_id for f in evaluate_rules(safe)}


def test_authz002_missing_auth_and_public_exempt() -> None:
    vuln = _mk_slice(
        http_method="POST",
        route_path="/api/orders",
        db_calls=["session_get"],
        code_snippet="order = Order(total=10); session.add(order); session.commit()",
    )
    assert "AUTHZ-002" in {f.rule_id for f in evaluate_rules(vuln)}

    public = _mk_slice(
        http_method="GET",
        route_path="/api/health",
        code_snippet="return {'status': 'ok'}",
    )
    assert evaluate_rules(public) == []


def test_authz003_bfla_admin_and_debug() -> None:
    vuln = _mk_slice(
        http_method="GET",
        route_path="/users/v1/_debug",
        db_calls=["orm_get_all"],
        code_snippet="return User.get_all_users_debug()",
    )
    assert "AUTHZ-003" in {f.rule_id for f in evaluate_rules(vuln)}

    safe = _mk_slice(
        http_method="GET",
        route_path="/api/admin/users",
        auth_signals=["get_current_active_superuser"],
        db_calls=["session_get"],
        code_snippet="def read(deps=Depends(get_current_active_superuser)): return []",
    )
    assert "AUTHZ-003" not in {f.rule_id for f in evaluate_rules(safe)}


def test_authz004_mass_assignment() -> None:
    vuln = _mk_slice(
        http_method="POST",
        route_path="/users/v1/register",
        code_snippet=(
            "request_data = request.get_json()\n"
            "User.register_user(request_data['u'], request_data['p'], admin=request_data['admin'])"
        ),
    )
    assert "AUTHZ-004" in {f.rule_id for f in evaluate_rules(vuln)}


def test_authz005_weak_jwt_and_plaintext_password() -> None:
    jwt_bad = _mk_slice(
        route_path="/api/me",
        auth_signals=["jwt_verify"],
        code_snippet="jwt.decode(tok, options={'verify_signature': False})",
    )
    assert "AUTHZ-005" in {f.rule_id for f in evaluate_rules(jwt_bad)}

    pw_bad = _mk_slice(
        http_method="POST",
        route_path="/api/login",
        code_snippet="if user.password == password:\n    return token",
    )
    assert "AUTHZ-005" in {f.rule_id for f in evaluate_rules(pw_bad)}


def test_authz006_business_logic_bounds() -> None:
    vuln = _mk_slice(
        http_method="POST",
        route_path="/api/wallet/transfer",
        auth_signals=["CurrentUser"],
        db_calls=["session_get"],
        code_snippet="sender.balance -= payload.amount\nrecipient.balance += payload.amount",
    )
    assert "AUTHZ-006" in {f.rule_id for f in evaluate_rules(vuln)}

    safe = _mk_slice(
        http_method="POST",
        route_path="/api/wallet/transfer",
        auth_signals=["CurrentUser"],
        db_calls=["session_get"],
        code_snippet=(
            "if payload.amount <= 0: raise HTTPException(422)\nsender.balance -= payload.amount"
        ),
    )
    assert "AUTHZ-006" not in {f.rule_id for f in evaluate_rules(safe)}
