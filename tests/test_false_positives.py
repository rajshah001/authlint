"""False-positive regression tests for rules mode on correctly guarded handlers.

Each fixture is sliced by ``extract_slices`` and evaluated by ``evaluate_rules`` and
must raise none of AUTHZ-001, AUTHZ-002 or AUTHZ-003. Its control is the same handler
with only the guard removed or weakened, and must still raise the rule that guard
exists to satisfy, so a fixture cannot pass vacuously.
"""

from __future__ import annotations

from pathlib import Path

from authlint.rules import evaluate_rules
from authlint.slicer import extract_slices

FASTAPI_SCOPED = """from fastapi import APIRouter, Depends, HTTPException

router = APIRouter(prefix="/api")


@router.get("/orders/{order_id}")
def read_order(order_id: int, user: CurrentUser, db=Depends(get_db)):
    order = db.query(Order).filter_by(id=order_id, owner_id=user.id).first()
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    return order
"""

EXPRESS_SCOPED = """const express = require("express");
const router = express.Router();

router.get("/api/invoices/:invoiceId", requireAuth, async (req, res) => {
  const invoice = await prisma.invoice.findUnique({
    where: { id: req.params.invoiceId, ownerId: req.user.id },
  });
  if (!invoice) return res.status(404).json({ error: "Not found" });
  res.json(invoice);
});
"""

FLASK_LOGIN_REQUIRED = """from flask import Blueprint, jsonify
from flask_login import current_user, login_required

bp = Blueprint("api", __name__, url_prefix="/api/v1")


@bp.route("/projects/<int:project_id>", methods=["DELETE"])
@login_required
def delete_project(project_id):
    project = Project.query.filter_by(id=project_id, owner_id=current_user.id).first_or_404()
    db.session.delete(project)
    db.session.commit()
    return jsonify({"deleted": project_id})
"""

EXPRESS_ROUTER_USE = """const express = require("express");
const router = express.Router();

router.use(requireAuth);

router.delete("/api/projects/:projectId", async (req, res) => {
  await Project.deleteOne({ _id: req.params.projectId, ownerId: req.user.id });
  res.status(204).end();
});
"""

EXPRESS_MOUNTED_USE = """const express = require("express");
const app = express();

app.use("/api/v1", requireAuth);

app.delete("/api/v1/orders/:orderId", async (req, res) => {
  await Order.deleteOne({ _id: req.params.orderId, ownerId: req.user.id });
  res.status(204).end();
});
"""

EXPRESS_REQUIRE_ROLE = """import { Router } from "express";

const router = Router();

router.get("/api/admin/users", requireRole("admin"), async (_req, res) => {
  const users = await User.find();
  res.json(users);
});
"""

FASTAPI_403 = """from fastapi import APIRouter, Depends, HTTPException

router = APIRouter(prefix="/api")


@router.get("/items/{item_id}")
def read_item(item_id: int, user: CurrentUser, db=Depends(get_db)):
    item = db.query(Item).filter(Item.id == item_id).first()
    if item.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Not the item owner")
    return item
"""

DJANGO_403 = """from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def invoice_detail(request, invoice_id):
    invoice = Invoice.objects.get(pk=invoice_id)
    if invoice.owner != request.user:
        raise PermissionDenied("You do not own this invoice")
    return JsonResponse({"total": str(invoice.total)})
"""

EXPRESS_403 = """const express = require("express");
const router = express.Router();

router.get("/api/orders/:orderId", requireAuth, async (req, res) => {
  const order = await Order.findById(req.params.orderId);
  if (order.ownerId !== req.user.id) {
    return res.status(403).json({ error: "Forbidden" });
  }
  res.json(order);
});
"""

FASTAPI_PROJECT_GUARD = """from fastapi import HTTPException


def require_project_member(db, project_id, user):
    if db.query(Member).filter_by(project_id=project_id, user_id=user.id).first() is None:
        raise HTTPException(status_code=403, detail="Not a project member")
"""

FASTAPI_TASKS = """from models import Task


def list_tasks(db, project_id):
    return db.query(Task).filter(Task.project_id == project_id).all()
"""

FASTAPI_PROJECT_TASKS = """from fastapi import APIRouter, Depends

import crud
from deps import require_project_member

router = APIRouter(prefix="/api")


@router.get("/projects/{project_id}/tasks")
def list_project_tasks(project_id: int, user: CurrentUser, db=Depends(get_db)):
    require_project_member(db, project_id, user)
    return crud.list_tasks(db, project_id)
"""

NEXTJS_TEAM_ADMIN = """export async function assertTeamAdmin(userId: string, teamId: string) {
  const membership = await db.membership.findFirst({
    where: { userId, teamId, role: "admin" },
  });
  if (!membership) throw new HttpError(403, "Not a team admin");
}
"""

NEXTJS_INVITES = """export async function createTeamInvites(teamId: string, emails: string[]) {
  return Promise.all(emails.map((email) => db.invite.create({ data: { teamId, email } })));
}
"""

NEXTJS_TEAM_INVITES = """import { assertTeamAdmin } from "@/lib/auth";
import { createTeamInvites } from "@/lib/invites";

export async function POST(req: Request, { params }: { params: Promise<{ teamId: string }> }) {
  const session = await auth();
  if (!session) return Response.json({ error: "Unauthorized" }, { status: 401 });
  await assertTeamAdmin(session.user.id, params.teamId);
  const body = await req.json();
  const invites = await createTeamInvites(params.teamId, body.emails);
  return Response.json(invites, { status: 201 });
}
"""


def _rule_ids(tmp_path: Path, files: dict[str, str]) -> set[str]:
    """Write ``files`` under ``tmp_path`` and return the rule ids raised for its route."""
    for rel_path, source in files.items():
        path = tmp_path / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    slices, _ = extract_slices(tmp_path)
    assert len(slices) == 1, [f"{s.http_method} {s.route_path}" for s in slices]
    return {f.rule_id for f in evaluate_rules(slices[0])}


def _control(source: str, guard: str, replacement: str = "") -> str:
    """Replace the ``guard`` in a fixture to derive its unguarded control."""
    assert source.count(guard) == 1, guard
    return source.replace(guard, replacement)


def test_ownership_check_before_use(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path / "fastapi", {"app/routes.py": FASTAPI_SCOPED}) == set()
    assert "AUTHZ-001" in _rule_ids(
        tmp_path / "fastapi-unscoped",
        {"app/routes.py": _control(FASTAPI_SCOPED, ", owner_id=user.id")},
    )
    assert _rule_ids(tmp_path / "express", {"app/routes.js": EXPRESS_SCOPED}) == set()
    assert "AUTHZ-001" in _rule_ids(
        tmp_path / "express-unscoped",
        {"app/routes.js": _control(EXPRESS_SCOPED, ", ownerId: req.user.id")},
    )


def test_auth_enforced_by_decorator_or_middleware(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path / "flask", {"app/routes.py": FLASK_LOGIN_REQUIRED}) == set()
    assert "AUTHZ-002" in _rule_ids(
        tmp_path / "flask-anonymous",
        {"app/routes.py": _control(FLASK_LOGIN_REQUIRED, "@login_required\n")},
    )
    assert _rule_ids(tmp_path / "express", {"app/routes.js": EXPRESS_ROUTER_USE}) == set()
    assert "AUTHZ-002" in _rule_ids(
        tmp_path / "express-open",
        {"app/routes.js": _control(EXPRESS_ROUTER_USE, "router.use(requireAuth);\n\n")},
    )
    assert _rule_ids(tmp_path / "mounted", {"app.js": EXPRESS_MOUNTED_USE}) == set()
    assert "AUTHZ-002" in _rule_ids(
        tmp_path / "outside-mount",
        {"app.js": _control(EXPRESS_MOUNTED_USE, "v1/")},
    )
    assert _rule_ids(tmp_path / "admin", {"app/routes.ts": EXPRESS_REQUIRE_ROLE}) == set()
    assert "AUTHZ-003" in _rule_ids(
        tmp_path / "admin-open",
        {"app/routes.ts": _control(EXPRESS_REQUIRE_ROLE, 'requireRole("admin"), ')},
    )
    assert "AUTHZ-003" in _rule_ids(
        tmp_path / "admin-non-admin-role",
        {"app/routes.ts": _control(EXPRESS_REQUIRE_ROLE, '"admin"', '"editor"')},
    )


def test_403_on_failed_ownership_check(tmp_path: Path) -> None:
    assert _rule_ids(tmp_path / "fastapi", {"app/routes.py": FASTAPI_403}) == set()
    assert "AUTHZ-001" in _rule_ids(
        tmp_path / "fastapi-unchecked",
        {
            "app/routes.py": _control(
                FASTAPI_403,
                "    if item.owner_id != user.id:\n"
                '        raise HTTPException(status_code=403, detail="Not the item owner")\n',
            )
        },
    )
    assert _rule_ids(tmp_path / "django", {"app/views.py": DJANGO_403}) == set()
    assert "AUTHZ-001" in _rule_ids(
        tmp_path / "django-unchecked",
        {
            "app/views.py": _control(
                DJANGO_403,
                "    if invoice.owner != request.user:\n"
                '        raise PermissionDenied("You do not own this invoice")\n',
            )
        },
    )
    assert _rule_ids(tmp_path / "express", {"app/routes.js": EXPRESS_403}) == set()
    assert "AUTHZ-001" in _rule_ids(
        tmp_path / "express-unchecked",
        {
            "app/routes.js": _control(
                EXPRESS_403,
                "  if (order.ownerId !== req.user.id) {\n"
                '    return res.status(403).json({ error: "Forbidden" });\n'
                "  }\n",
            )
        },
    )


def test_only_helper_runs_after_upstream_guard(tmp_path: Path) -> None:
    fastapi = {
        "app/deps.py": FASTAPI_PROJECT_GUARD,
        "app/crud.py": FASTAPI_TASKS,
        "app/routes.py": FASTAPI_PROJECT_TASKS,
    }
    assert _rule_ids(tmp_path / "fastapi", fastapi) == set()
    assert "AUTHZ-001" in _rule_ids(
        tmp_path / "fastapi-unguarded",
        {
            **fastapi,
            "app/routes.py": _control(
                FASTAPI_PROJECT_TASKS, "    require_project_member(db, project_id, user)\n"
            ),
        },
    )
    nextjs = {
        "lib/auth.ts": NEXTJS_TEAM_ADMIN,
        "lib/invites.ts": NEXTJS_INVITES,
        "app/api/teams/[teamId]/invites/route.ts": NEXTJS_TEAM_INVITES,
    }
    assert _rule_ids(tmp_path / "nextjs", nextjs) == set()
    assert "AUTHZ-001" in _rule_ids(
        tmp_path / "nextjs-unguarded",
        {
            **nextjs,
            "app/api/teams/[teamId]/invites/route.ts": _control(
                NEXTJS_TEAM_INVITES, "  await assertTeamAdmin(session.user.id, params.teamId);\n"
            ),
        },
    )
