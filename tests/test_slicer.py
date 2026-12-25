"""Tests for the Tree-sitter authorization context slicer."""

from __future__ import annotations

from pathlib import Path

from authlint.rules import evaluate_rules
from authlint.slicer import extract_slices

HONO_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "hono"


def _hono_routes(fixture: str) -> dict[str, tuple[set[str], list[str]]]:
    """Map `METHOD /path` to `(rule ids, unknown middleware)` for one Hono fixture."""
    slices, files_count = extract_slices(HONO_FIXTURES / fixture)
    assert files_count == 1
    assert {s.framework for s in slices} == {"hono"}
    assert {s.language for s in slices} == {"typescript"}
    return {
        f"{s.http_method} {s.route_path}": (
            {f.rule_id for f in evaluate_rules(s)},
            s.unknown_middleware,
        )
        for s in slices
    }


def test_hono_public_app_is_denied() -> None:
    routes = _hono_routes("public.ts")
    assert set(routes) == {
        "GET /health",
        "GET /api/users/:id",
        "POST /api/users",
        "PUT /api/users/:id",
        "PATCH /api/users/:id",
        "GET/POST/PUT/PATCH/DELETE /api/projects",
    }
    assert routes["GET /health"] == (set(), [])
    assert routes["GET /api/users/:id"] == ({"AUTHZ-001", "AUTHZ-002"}, [])
    for route in (
        "POST /api/users",
        "PUT /api/users/:id",
        "PATCH /api/users/:id",
        "GET/POST/PUT/PATCH/DELETE /api/projects",
    ):
        assert "AUTHZ-002" in routes[route][0], route


def test_hono_guarded_app_allows_only_authenticated_routes() -> None:
    routes = _hono_routes("guarded.ts")
    assert set(routes) == {
        "POST /api/users",
        "PUT/PATCH /api/users/:id",
        "GET /account",
        "GET /account/orders",
        "POST /shop/orders",
    }
    # Allow: behind `jwt()`, or an aliased `basicAuth` import recognized by its import.
    assert routes["POST /api/users"] == (set(), [])
    assert routes["GET /account"] == (set(), [])
    assert "AUTHZ-002" not in routes["PUT/PATCH /api/users/:id"][0]
    # Deny: as in Hono itself, a literal `use` path guards that exact route only.
    assert routes["GET /account/orders"] == ({"AUTHZ-002"}, [])
    # Deny: middleware that is not a known auth guard is recorded, never trusted.
    assert routes["POST /shop/orders"] == ({"AUTHZ-002"}, ["logger"])


def test_hono_mounted_router_inherits_middleware() -> None:
    routes = _hono_routes("mounted_router.ts")
    assert set(routes) == {"GET /api/users/:id", "POST /api/orders", "DELETE /v1/users/:id"}
    assert "AUTHZ-002" not in routes["GET /api/users/:id"][0]
    assert "AUTHZ-002" not in routes["DELETE /v1/users/:id"][0]
    assert routes["POST /api/orders"] == ({"AUTHZ-002"}, ["logger"])


def test_hono_and_express_apps_in_one_file(tmp_path: Path) -> None:
    (tmp_path / "server.ts").write_text(
        "import { Hono } from 'hono'\n"
        "import { jwt } from 'hono/jwt'\n"
        "const app = new Hono()\n"
        "app.use('/api/*', jwt())\n"
        "app.get('/api/users/:id', (c) => c.text('u'))\n"
        "router.get('/api/users/:id', requireAuth, (req, res) => res.json({}))\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [(s.framework, s.auth_signals) for s in slices] == [
        ("hono", ["hono_auth_middleware"]),
        ("express", ["require_auth"]),
    ]


def test_hono_inline_chained_app_without_import(tmp_path: Path) -> None:
    (tmp_path / "snippet.ts").write_text(
        "new Hono()\n"
        "  .use('/api/*', jwt())\n"
        "  .get('/api/users/:id', (c) => c.text('u'))\n"
        "  .get('/open/users/:id', (c) => c.text('u'))\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [(s.framework, s.route_path, s.auth_signals) for s in slices] == [
        ("hono", "/api/users/:id", ["hono_auth_middleware"]),
        ("hono", "/open/users/:id", []),
    ]


def test_fastapi_router_prefix_and_helper(tmp_path: Path) -> None:
    (tmp_path / "crud.py").write_text(
        "def get_invoice(db, invoice_id):\n    return db.get(Invoice, invoice_id)\n",
        encoding="utf-8",
    )
    (tmp_path / "routes.py").write_text(
        "from fastapi import APIRouter, Depends\n"
        "import crud\n"
        "router = APIRouter(prefix='/api/v1')\n"
        "@router.get('/invoices/{invoice_id}')\n"
        "def read_invoice(invoice_id: int, db=Depends(get_db), user: CurrentUser = None):\n"
        "    return crud.get_invoice(db, invoice_id)\n",
        encoding="utf-8",
    )
    slices, files_count = extract_slices(tmp_path)
    assert files_count == 2
    assert len(slices) == 1
    sl = slices[0]
    assert sl.framework == "fastapi"
    assert sl.http_method == "GET"
    assert sl.route_path == "/api/v1/invoices/{invoice_id}"
    assert "CurrentUser" in sl.auth_signals
    assert "invoice_id" in sl.object_id_params
    assert "crud_call" in sl.db_calls
    assert any("def get_invoice" in h for h in sl.helper_snippets)


def test_flask_and_connexion_openapi(tmp_path: Path) -> None:
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "books.py").write_text(
        "def get_by_title(book_title):\n"
        "    return Book.query.filter_by(book_title=book_title).first()\n",
        encoding="utf-8",
    )
    (tmp_path / "openapi.yml").write_text(
        "openapi: 3.0.0\n"
        "paths:\n"
        "  /books/v1/{book_title}:\n"
        "    get:\n"
        "      operationId: api.books.get_by_title\n"
        "      parameters:\n"
        "        - name: book_title\n"
        "          in: path\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert len(slices) == 1
    assert slices[0].framework == "connexion"
    assert slices[0].route_path == "/books/v1/{book_title}"
    assert "book_title" in slices[0].object_id_params
    assert "filter_by" in slices[0].db_calls


def test_django_apiview_slicing(tmp_path: Path) -> None:
    (tmp_path / "views.py").write_text(
        "class OrderView(APIView):\n"
        "    permission_classes = [IsAuthenticated]\n"
        "    def get(self, request, pk):\n"
        "        return Order.objects.get(pk=pk)\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert len(slices) == 1
    assert slices[0].framework == "django"
    assert "IsAuthenticated" in slices[0].auth_signals
    assert "django_objects" in slices[0].db_calls


def test_express_and_nextjs_slicing(tmp_path: Path) -> None:
    (tmp_path / "server.js").write_text(
        "function requireAuth(req, res, next) { return next(); }\n"
        "router.delete('/api/items/:id', requireAuth, async (req, res) => {\n"
        "  await Item.findByIdAndDelete(req.params.id);\n"
        "  res.status(204).send();\n"
        "});\n",
        encoding="utf-8",
    )
    next_dir = tmp_path / "app" / "api" / "orgs" / "[orgId]"
    next_dir.mkdir(parents=True)
    (next_dir / "route.ts").write_text(
        "export async function GET(req: Request, { params }: { params: { orgId: string } }) {\n"
        "  const session = await getServerSession();\n"
        "  return db.org.findUnique({ where: { id: params.orgId } });\n"
        "}\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert len(slices) == 2
    by_fw = {s.framework: s for s in slices}
    assert by_fw["express"].http_method == "DELETE"
    assert "id" in by_fw["express"].object_id_params
    assert "require_auth" in by_fw["express"].auth_signals
    assert by_fw["nextjs"].route_path == "/api/orgs/[orgId]"
    assert "orgId" in by_fw["nextjs"].object_id_params
    assert "getServerSession" in by_fw["nextjs"].auth_signals
