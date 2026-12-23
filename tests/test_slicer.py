"""Tests for the Tree-sitter authorization context slicer."""

from __future__ import annotations

from pathlib import Path

from authlint.rules import evaluate_rules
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


def test_spring_routes_resolve_with_class_prefix(tmp_path: Path) -> None:
    (tmp_path / "OrderController.java").write_text(
        "package com.example.web;\n"
        "import org.springframework.web.bind.annotation.*;\n"
        "@RestController\n"
        '@RequestMapping("/api/orders")\n'
        "public class OrderController {\n"
        "    @GetMapping\n"
        "    public List<Order> list() { return repository.findAll(); }\n"
        "\n"
        '    @PostMapping(path = "/")\n'
        "    public Order create(@RequestBody Order order) {\n"
        "        return repository.save(order);\n"
        "    }\n"
        "\n"
        '    @PutMapping({"/{id}", "/by-ref/{ref}"})\n'
        "    public Order replace(@PathVariable Long id) { return null; }\n"
        "\n"
        '    @PatchMapping(consumes = "application/json", value = "/{id}")\n'
        "    public Order patch(@PathVariable Long id) { return null; }\n"
        "\n"
        '    @org.springframework.web.bind.annotation.DeleteMapping("/{id}")\n'
        "    public void delete(@PathVariable Long id) { repository.deleteById(id); }\n"
        "\n"
        "    @RequestMapping(\n"
        '        value = "/legacy",\n'
        "        method = {RequestMethod.GET, RequestMethod.POST})\n"
        "    public Order legacy() { return null; }\n"
        "\n"
        '    @RequestMapping("/anything")\n'
        "    public Order anything() { return null; }\n"
        "}\n",
        encoding="utf-8",
    )
    slices, files_count = extract_slices(tmp_path)
    assert files_count == 1
    assert [(s.http_method, s.route_path) for s in slices] == [
        ("GET", "/api/orders"),
        ("POST", "/api/orders"),
        ("PUT", "/api/orders/{id}"),
        ("PUT", "/api/orders/by-ref/{ref}"),
        ("PATCH", "/api/orders/{id}"),
        ("DELETE", "/api/orders/{id}"),
        ("GET/POST", "/api/orders/legacy"),
        ("GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS", "/api/orders/anything"),
    ]
    sl = slices[2]
    assert sl.language == "java"
    assert sl.framework == "spring"
    assert sl.handler_name == "OrderController.replace"
    assert (sl.line_start, sl.line_end) == (14, 15)
    assert sl.code_snippet.startswith("@PutMapping(")
    assert sl.auth_signals == []
    assert "id" in slices[5].object_id_params
    assert slices[5].db_calls == ["spring_data_call", "spring_data_query"]


def test_spring_mixed_guards(tmp_path: Path) -> None:
    (tmp_path / "InvoiceController.java").write_text(
        "@RestController\n"
        '@RequestMapping("/api/invoices")\n'
        "public class InvoiceController {\n"
        '    @PreAuthorize("isAuthenticated()")\n'
        "    @GetMapping\n"
        "    public List<Invoice> list() { return invoiceRepository.findAll(); }\n"
        "\n"
        '    @Secured("ROLE_ADMIN")\n'
        "    @PostMapping\n"
        "    public Invoice create(@RequestBody Invoice invoice) {\n"
        "        return invoiceRepository.save(invoice);\n"
        "    }\n"
        "\n"
        '    @RolesAllowed("ADMIN")\n'
        '    @PutMapping("/{invoiceId}")\n'
        "    public Invoice replace(@PathVariable Long invoiceId) { return null; }\n"
        "\n"
        "    @PermitAll\n"
        '    @GetMapping("/public")\n'
        "    public List<Invoice> publicList() { return invoiceRepository.findPublic(); }\n"
        "\n"
        "    @DenyAll\n"
        '    @DeleteMapping("/{invoiceId}")\n'
        "    public void delete(@PathVariable Long invoiceId) {\n"
        "        invoiceRepository.deleteById(invoiceId);\n"
        "    }\n"
        "\n"
        '    @GetMapping("/{invoiceId}")\n'
        "    public Invoice byId(@PathVariable Long invoiceId) {\n"
        "        return invoiceRepository.findById(invoiceId).orElse(null);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [(s.http_method, s.route_path, s.auth_signals) for s in slices] == [
        ("GET", "/api/invoices", ["PreAuthorize"]),
        ("POST", "/api/invoices", ["Secured"]),
        ("PUT", "/api/invoices/{invoiceId}", ["RolesAllowed"]),
        ("GET", "/api/invoices/public", ["PermitAll"]),
        ("DELETE", "/api/invoices/{invoiceId}", ["DenyAll"]),
        ("GET", "/api/invoices/{invoiceId}", []),
    ]
    assert "invoiceId" in slices[5].object_id_params
    assert "spring_data_call" in slices[5].db_calls
    missing_auth = [
        s.route_path for s in slices if "AUTHZ-002" in {f.rule_id for f in evaluate_rules(s)}
    ]
    assert missing_auth == ["/api/invoices/{invoiceId}"]


def test_spring_class_level_guard_inheritance(tmp_path: Path) -> None:
    controllers = tmp_path / "controllers"
    controllers.mkdir()
    (controllers / "OrderController.java").write_text(
        '@PreAuthorize("isAuthenticated()")\n'
        "@RestController\n"
        '@RequestMapping("/api/orders")\n'
        "public class OrderController {\n"
        "    private final OrderRepository orderRepository;\n"
        "\n"
        "    @GetMapping\n"
        "    public List<Order> list() { return orderRepository.findAll(); }\n"
        "\n"
        "    @PostAuthorize(\"hasRole('ADMIN')\")\n"
        '    @GetMapping("/{id}")\n'
        "    public Order get(@PathVariable Long id) {\n"
        "        return orderRepository.findById(id).orElse(null);\n"
        "    }\n"
        "\n"
        "    private Order load(Long id) { return orderRepository.findById(id).orElse(null); }\n"
        "}\n"
        "\n"
        "class ReportController {\n"
        '    @GetMapping("/api/reports")\n'
        "    public List<Report> all() { return reportRepository.findAll(); }\n"
        "}\n",
        encoding="utf-8",
    )
    slices, files_count = extract_slices(tmp_path)
    assert files_count == 1
    assert [(s.http_method, s.route_path, s.auth_signals) for s in slices] == [
        ("GET", "/api/orders", ["PreAuthorize"]),
        ("GET", "/api/orders/{id}", ["PreAuthorize", "PostAuthorize"]),
        ("GET", "/api/reports", []),
    ]


def test_spring_unguarded_endpoint_is_reported(tmp_path: Path) -> None:
    (tmp_path / "OrderController.java").write_text(
        "@RestController\n"
        '@RequestMapping("/api/orders")\n'
        "public class OrderController {\n"
        '    @DeleteMapping("/{id}")\n'
        "    public void delete(@PathVariable Long id) { orderRepository.deleteById(id); }\n"
        "\n"
        '    @GetMapping("/{id}")\n'
        "    public Order get(@PathVariable Long id) {\n"
        '        return jdbcTemplate.queryForObject("SELECT * FROM orders WHERE id = ?", mapper);\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [(s.http_method, s.route_path) for s in slices] == [
        ("DELETE", "/api/orders/{id}"),
        ("GET", "/api/orders/{id}"),
    ]
    assert all(sl.auth_signals == [] for sl in slices)
    assert all("id" in sl.object_id_params for sl in slices)
    assert slices[0].db_calls == ["spring_data_call", "spring_data_query"]
    assert slices[1].db_calls == ["jpa_call"]
    assert all("AUTHZ-002" in {f.rule_id for f in evaluate_rules(sl)} for sl in slices)
    assert "AUTHZ-001" in {f.rule_id for f in evaluate_rules(slices[0])}


def test_spring_persistence_calls_on_plain_named_repositories(tmp_path: Path) -> None:
    (tmp_path / "OrderController.java").write_text(
        "@RestController\n"
        '@RequestMapping("/api/orders")\n'
        "class OrderController {\n"
        "    private final OrderRepository orders;\n"
        "\n"
        '    @GetMapping("/search")\n'
        "    public List<Order> search(@RequestParam String status) {\n"
        "        return orders.findByStatusStartingWith(status);\n"
        "    }\n"
        "\n"
        '    @PostMapping("/search")\n'
        "    public Order save(@RequestBody Order order) {\n"
        "        orders.saveAndFlush(order);\n"
        "        return order;\n"
        "    }\n"
        "\n"
        '    @GetMapping("/{orderId}/preview")\n'
        "    public String preview(@PathVariable Long orderId) {\n"
        '        return Jsoup.parse(template).getElementById("order-" + orderId).html();\n'
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [sl.db_calls for sl in slices] == [["spring_data_query"], ["jpa_call"], []]


def test_spring_mapping_paths_from_constants(tmp_path: Path) -> None:
    (tmp_path / "TrackController.java").write_text(
        "@RestController\n"
        "@RequestMapping(URL_BASE)\n"
        "class TrackController {\n"
        '    public static final String URL_BASE = "/service/tracks", URL_EXPORT = "/export";\n'
        '    private static final String URL_CURRENT_TRACK = "/current";\n'
        "\n"
        "    @GetMapping(path = URL_EXPORT)\n"
        "    public void export() {}\n"
        "\n"
        "    @PostMapping(URL_CURRENT_TRACK)\n"
        "    public void choose() {}\n"
        "\n"
        "    @PutMapping(Other.URL_EXTERNAL)\n"
        "    public void importTrack() {}\n"
        "}\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [sl.route_path for sl in slices] == [
        "/service/tracks/export",
        "/service/tracks/current",
        "/service/tracks/URL_EXTERNAL",
    ]


def test_spring_non_literal_paths_and_regex_variables(tmp_path: Path) -> None:
    (tmp_path / "A.java").write_text(
        '@RequestMapping(path = Base.PREFIX + "/computed")\n'
        "class A {\n"
        '    @GetMapping(path = {"/literal", OTHER + "/dynamic"})\n'
        "    public void a() {}\n"
        "\n"
        "    @PostMapping(computePath())\n"
        "    public void b() {}\n"
        "\n"
        '    @GetMapping("///users/{userId:[0-9]+}")\n'
        "    public void c(@PathVariable Long userId) { userRepository.deleteById(userId); }\n"
        "}\n",
        encoding="utf-8",
    )
    slices, _ = extract_slices(tmp_path)
    assert [(s.http_method, s.route_path) for s in slices] == [
        ("GET", "/literal"),
        ("POST", "/"),
        ("GET", "/users/{userId:[0-9]+}"),
    ]
    assert slices[2].object_id_params == ["userId"]


def test_spring_malformed_source_does_not_abort_scan(tmp_path: Path) -> None:
    (tmp_path / "Broken.java").write_text(
        'class Broken { @PostMapping("/dangling" public void broken() { ',
        encoding="utf-8",
    )
    (tmp_path / "Ok.java").write_text(
        'class Ok { @GetMapping("/ok") public String ok() { return "ok"; } }\n', encoding="utf-8"
    )
    slices, files_count = extract_slices(tmp_path)
    assert files_count == 2
    assert ("GET", "/ok") in [(s.http_method, s.route_path) for s in slices]
