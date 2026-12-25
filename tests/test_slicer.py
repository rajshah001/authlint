"""Tests for the Tree-sitter authorization context slicer."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from authlint.models import AuthzSlice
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


LAMBDA_FIXTURES = Path(__file__).parent / "fixtures" / "lambda"


def _lambda_slices(target: Path) -> list[AuthzSlice]:
    slices, _ = extract_slices(target)
    assert all(sl.framework == "lambda" for sl in slices)
    return slices


def _function_source(path: Path, name: str) -> str:
    """Return the verbatim source of a fixture's trailing handler function."""
    source = path.read_text(encoding="utf-8")
    start = source.index(f"def {name}(")
    return source[start:].rstrip("\n")


def test_lambda_token_authorizer_slice_contains_policy_effect_statements() -> None:
    fixture = LAMBDA_FIXTURES / "authorizer_token.py"
    source = fixture.read_text(encoding="utf-8")
    (sl,) = _lambda_slices(fixture)
    assert sl.handler_name == "lambda_handler"
    assert sl.http_method == "ANY"
    assert sl.route_path == "/lambda_handler"
    # The whole function body is emitted as one untruncated slice.
    assert sl.code_snippet == _function_source(fixture, "lambda_handler")
    assert re.findall(r'"Effect": "(\w+)"', sl.code_snippet) == ["Deny", "Allow"]
    assert sl.line_start == source[: source.index("def lambda_handler")].count("\n") + 1
    assert sl.line_end == source.count("\n")
    assert "verify_token" in sl.auth_signals
    assert any("def verify_token" in helper for helper in sl.helper_snippets)


def test_lambda_request_authorizer_slice_detects_header_check() -> None:
    fixture = LAMBDA_FIXTURES / "authorizer_request.py"
    (sl,) = _lambda_slices(fixture)
    assert sl.handler_name == "handler"
    assert sl.route_path == "/handler"
    assert "auth_header_read" in sl.auth_signals
    assert sl.code_snippet == _function_source(fixture, "handler")


def test_lambda_plain_handler_yields_no_slice() -> None:
    assert extract_slices(LAMBDA_FIXTURES / "plain_handler.py")[0] == []
    # Scanning every Lambda fixture still yields only the two authorizers.
    slices, files_count = extract_slices(LAMBDA_FIXTURES)
    assert files_count == 3
    assert [sl.file_path for sl in slices] == ["authorizer_request.py", "authorizer_token.py"]


@pytest.mark.parametrize(
    "read",
    [
        'event["headers"]',
        "event.get('queryStringParameters')",
        'event["requestContext"]["authorizer"]["principalId"]',
        'event.get("authorizationToken", "")',
        "event.get('rawPath') or '/'",
    ],
)
def test_lambda_handler_selected_by_event_key_read(tmp_path: Path, read: str) -> None:
    (tmp_path / "app.py").write_text(
        f"def handler(event, context):\n    value = {read}\n", encoding="utf-8"
    )
    (sl,) = _lambda_slices(tmp_path)
    assert sl.handler_name == "handler"


@pytest.mark.parametrize(
    "code",
    [
        # Listed key read from something other than the handler's event argument
        'def handler(event, context):\n    headers = json.loads(event["body"])["headers"]\n',
        # Not a Lambda handler name
        'def authorizer(event, context):\n    return event["headers"]\n',
        # Nested inside another function, so not module-level
        "def outer(event, context):\n"
        "    def handler(event, context):\n"
        '        return event["headers"]\n',
    ],
)
def test_lambda_handler_rejected(tmp_path: Path, code: str) -> None:
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    assert extract_slices(tmp_path)[0] == []


def test_lambda_handler_event_argument_matched_by_position(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'def lambda_handler(evt: dict, ctx: object) -> dict:\n    return evt["headers"]\n',
        encoding="utf-8",
    )
    (sl,) = _lambda_slices(tmp_path)
    assert sl.handler_name == "lambda_handler"


def test_lambda_decorated_handler_sliced_once_without_route_duplicates(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(
        "@tracer.capture_lambda_handler\n"
        "def handler(event, context):\n"
        "    return event['headers']\n"
        "@app.route('/items')\n"
        "def handler(event):\n"
        "    return jsonify(event['headers'])\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    # The traced handler is sliced once; the route decorator keeps its Flask slice only.
    assert [(sl.framework, sl.line_start) for sl in slices] == [("lambda", 1), ("flask", 4)]
    assert slices[0].code_snippet.startswith("@tracer.capture_lambda_handler\n")
