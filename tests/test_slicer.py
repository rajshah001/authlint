"""Tests for the Tree-sitter authorization context slicer."""

from __future__ import annotations

from pathlib import Path

from authlint.slicer import extract_slices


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


def test_express_router_use_middleware_scoping(tmp_path: Path) -> None:
    (tmp_path / "app.js").write_text(
        "const express = require('express');\n"
        "const router = express.Router();\n"
        "const publicRouter = express.Router();\n"
        "router.get('/api/orders/:orderId', async (req, res) => {\n"
        "  res.json(await Order.findById(req.params.orderId));\n"
        "});\n"
        "router.use(requireAuth);\n"
        "router.get('/api/invoices/:invoiceId', async (req, res) => {\n"
        "  res.json(await Invoice.findById(req.params.invoiceId));\n"
        "});\n"
        "publicRouter.get('/api/users/:userId', async (req, res) => {\n"
        "  res.json(await User.findById(req.params.userId));\n"
        "});\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [(s.route_path, s.auth_signals) for s in slices] == [
        ("/api/orders/:orderId", []),
        ("/api/invoices/:invoiceId", ["require_auth"]),
        ("/api/users/:userId", []),
    ]
