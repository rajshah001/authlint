"""Tree-sitter powered authorization context slicer for Python and JS/TS APIs."""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_javascript as ts_js
import tree_sitter_python as ts_py
import tree_sitter_typescript as ts_ts
import yaml
from tree_sitter import Language, Node, Parser

from authlint.models import AuthzSlice

PY_LANG = Language(ts_py.language())
JS_LANG = Language(ts_js.language())
TS_LANG = Language(ts_ts.language_typescript())
TSX_LANG = Language(ts_ts.language_tsx())

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
        "migrations",
        "alembic",
        "site-packages",
    }
)
TEST_DIRS = frozenset({"tests", "test", "__tests__", "spec", "e2e"})

HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
HONO_ALL_METHODS = "GET/POST/PUT/PATCH/DELETE"
HONO_AUTH_MW_RE = re.compile(r"jwt|auth|session|basicAuth|bearerAuth|csrf", re.I)

_ID_PARAM_RE = re.compile(
    r"^(?:id|uuid|pk|slug|username|user_name|email|title|book_title|name|"
    r"[a-z0-9_]*_(?:id|uuid|pk|slug|key|ref|code|num|number|name|email|title)|"
    r"(?:user|org|tenant|account|project|team|item|order|invoice|doc|document|file|record|member|role)Id)$",
    re.IGNORECASE,
)
_AUTH_SIGNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("login_required", re.compile(r"\blogin_required\b")),
    ("jwt_required", re.compile(r"\bjwt_required\b")),
    ("roles_required", re.compile(r"\broles?_required\b")),
    ("permission_required", re.compile(r"\bpermission_required\b")),
    ("permission_classes", re.compile(r"\bpermission_classes\b")),
    ("IsAuthenticated", re.compile(r"\bIsAuthenticated\b")),
    ("IsAdminUser", re.compile(r"\bIsAdminUser\b")),
    ("CurrentUser", re.compile(r"\bCurrentUser\b")),
    ("get_current_user", re.compile(r"\bget_current_(?:active_)?user\b")),
    ("get_current_active_superuser", re.compile(r"\bget_current_active_superuser\b")),
    ("token_validator", re.compile(r"\btoken_validator\b")),
    (
        "verify_token",
        re.compile(r"\b(?:verify|validate|check|decode)_(?:auth_)?(?:token|jwt|api_key)\b", re.I),
    ),
    (
        "require_auth",
        re.compile(
            r"\b(?:require|ensure|check|verify)(?:_|\b)?(?:auth|user|session|login|jwt|role|admin|perm|owner)",
            re.I,
        ),
    ),
    ("getServerSession", re.compile(r"\bgetServerSession\b|\bauth\(\)")),
    ("jwt_verify", re.compile(r"\bjwt\.verify\b|\bjwt\.decode\b|\bjose\.jwtVerify\b")),
    (
        "auth_header_read",
        re.compile(
            r"headers\.get\(\s*['\"]Authorization['\"]\s*\)|req\.headers\.authorization", re.I
        ),
    ),
    ("is_superuser", re.compile(r"\bis_superuser\b|\bis_admin\b|\bisAdmin\b")),
    ("has_role", re.compile(r"\b(?:has_role|check_role|require_role|hasPermission)\b")),
)
_DB_CALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sqlalchemy_query", re.compile(r"\.query\(")),
    ("filter_by", re.compile(r"\.filter_by\(")),
    ("filter", re.compile(r"\.filter\(")),
    ("session_get", re.compile(r"\bsession\.(?:get|exec|execute|add|delete|commit)\(")),
    (
        "orm_get_all",
        re.compile(
            r"\b(?:get_user|get_all_users|get_book|get_item|delete_user|add_book|add_user|register_user|update_password|update_email)\("
        ),
    ),
    ("django_objects", re.compile(r"\.objects\.(?:get|filter|all|create|update|delete|exclude)\(")),
    (
        "prisma_or_mongoose",
        re.compile(
            r"\.(?:findUnique|findFirst|findMany|findById|findOne|findByIdAndUpdate|findByIdAndDelete|updateOne|deleteOne|destroy|create|update|save)\("
        ),
    ),
    ("sql_query", re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE)\s+.+\b(?:FROM|INTO|SET)\b", re.I)),
    (
        "db_exec",
        re.compile(
            r"\b(?:db|conn|cursor|pool|knex|drizzle)\.(?:query|execute|select|insert|update|delete|raw)\("
        ),
    ),
    ("crud_call", re.compile(r"\bcrud\.[a-zA-Z_][a-zA-Z0-9_]*\(")),
    ("db_delete_commit", re.compile(r"\bdb\.(?:session\.)?(?:add|delete|commit)\(")),
)
_CALL_NAME_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_METHOD_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_IGNORED_CALLS = frozenset(
    {
        "if",
        "for",
        "while",
        "return",
        "print",
        "len",
        "str",
        "int",
        "float",
        "bool",
        "dict",
        "list",
        "set",
        "tuple",
        "isinstance",
        "getattr",
        "setattr",
        "hasattr",
        "Response",
        "jsonify",
        "make_response",
        "HTTPException",
        "JSONResponse",
        "status",
        "dumps",
        "loads",
        "format",
        "range",
        "enumerate",
        "zip",
        "min",
        "max",
        "sum",
        "any",
        "all",
        "sorted",
        "super",
        "type",
        "ValueError",
        "TypeError",
        "KeyError",
        "Exception",
        "console",
        "JSON",
        "Object",
        "Array",
        "Promise",
        "Number",
        "String",
        "Boolean",
        "Error",
        "Date",
        "Map",
        "Set",
    }
)


@dataclass
class _SymbolDef:
    file_path: str
    name: str
    code: str
    line_start: int
    line_end: int
    language: str
    module_hint: str


@dataclass(eq=False)
class _HonoApp:
    """A `new Hono()` instance: its base path, `use()` middleware, and apps mounting it."""

    base_path: str = ""
    uses: list[tuple[str | None, list[tuple[str, bool]]]] = field(default_factory=list)
    parents: list[tuple[str, _HonoApp]] = field(default_factory=list)


@dataclass
class _HonoApps:
    """Hono instances in one file, keyed by variable name or by `new Hono()` node id."""

    source_bytes: bytes
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)
    named: dict[str, _HonoApp] = field(default_factory=dict)
    inline: dict[int, _HonoApp] = field(default_factory=dict)
    routes: list[tuple[_HonoApp, Node]] = field(default_factory=list)

    def app(self, expr: Node) -> _HonoApp | None:
        """The app an expression acts on, following method chains to their base."""
        root = _chain_base(expr)
        if root.type == "identifier":
            return self.named.get(_node_text(root, self.source_bytes))
        if _is_hono_ctor(root, self.source_bytes, self.imports):
            return self.inline.get(root.id)
        return None


def _make_slice_id(rel_path: str, line_start: int, method: str, route: str) -> str:
    raw = f"{rel_path}:{line_start}:{method.upper()}:{route}"
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:10]


def _node_text(node: Node | None, source_bytes: bytes) -> str:
    if node is None:
        return ""
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _strip_quotes(text: str) -> str:
    s = text.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`"):
        return s[1:-1]
    return s


def _walk_nodes(root: Node) -> list[Node]:
    stack = [root]
    out: list[Node] = []
    while stack:
        cur = stack.pop()
        out.append(cur)
        for child in reversed(cur.children):
            stack.append(child)
    return out


def _detect_signals(text: str, patterns: tuple[tuple[str, re.Pattern[str]], ...]) -> list[str]:
    found: list[str] = []
    for label, regex in patterns:
        if regex.search(text) and label not in found:
            found.append(label)
    return found


def _extract_route_params(route_path: str) -> list[str]:
    params: list[str] = []
    # FastAPI / OpenAPI {param}, Flask <type:param> or <param>, Express :param, Next.js [param]
    for m in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", route_path):
        params.append(m)
    for m in re.findall(r"<(?:[A-Za-z_]+:)?([A-Za-z_][A-Za-z0-9_]*)>", route_path):
        params.append(m)
    for m in re.findall(r":([A-Za-z_][A-Za-z0-9_]*)", route_path):
        params.append(m)
    for m in re.findall(
        r"\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]|\[([A-Za-z_][A-Za-z0-9_]*)\]", route_path
    ):
        val = m[0] or m[1]
        if val:
            params.append(val)
    return list(dict.fromkeys(params))


def _extract_id_params(route_path: str, param_names: list[str], code: str) -> list[str]:
    found: list[str] = []
    for p in _extract_route_params(route_path):
        if p not in found:
            found.append(p)
    for p in param_names:
        clean = p.strip().lstrip("*")
        if _ID_PARAM_RE.match(clean) and clean not in found:
            found.append(clean)
    # Request body / query / params lookups inside code
    body_patterns = (
        r"\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]",
        r"\[['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\]",
        r"req\.(?:params|query|body)\.([A-Za-z_][A-Za-z0-9_]*)",
        r"searchParams\.get\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\)",
    )
    for pat in body_patterns:
        for name in re.findall(pat, code):
            if _ID_PARAM_RE.match(name) and name not in found:
                found.append(name)
    return found[:12]


def _get_changed_files(root: Path, base_ref: str) -> set[Path] | None:
    try:
        res = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", base_ref],
            text=True,
            capture_output=True,
            timeout=20,
            check=False,
        )
        if res.returncode != 0:
            return None
        files: set[Path] = set()
        for line in res.stdout.splitlines():
            line = line.strip()
            if line:
                files.add((root / line).resolve())
        return files
    except (OSError, subprocess.TimeoutExpired):
        return None


def _should_skip_path(path: Path, root: Path, include_tests: bool) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        rel_parts = path.parts
    for part in rel_parts[:-1]:
        if part in SKIP_DIRS:
            return True
        if not include_tests and part.lower() in TEST_DIRS:
            return True
    if not include_tests:
        name = path.name.lower()
        if name.startswith("test_") or name.endswith(
            ("_test.py", ".test.ts", ".test.js", ".spec.ts", ".spec.js")
        ):
            return True
    return False


def _collect_source_files(root: Path, include_tests: bool) -> tuple[list[Path], list[Path]]:
    if root.is_file():
        if root.suffix in (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
            return [root], []
        if root.suffix in (".yml", ".yaml"):
            return [], [root]
        return [], []
    code_files: list[Path] = []
    spec_files: list[Path] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or _should_skip_path(p, root, include_tests):
            continue
        if p.suffix in (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
            code_files.append(p)
        elif p.suffix in (".yml", ".yaml") and any(
            k in p.name.lower() for k in ("openapi", "swagger")
        ):
            spec_files.append(p)
    return code_files, spec_files


def _parse_file(path: Path) -> tuple[bytes, Node, str]:
    data = path.read_bytes()
    if path.suffix == ".py":
        lang, lang_name = PY_LANG, "python"
    elif path.suffix == ".tsx":
        lang, lang_name = TSX_LANG, "typescript"
    elif path.suffix == ".ts":
        lang, lang_name = TS_LANG, "typescript"
    else:
        lang, lang_name = JS_LANG, "javascript"
    parser = Parser(lang)
    tree = parser.parse(data)
    return data, tree.root_node, lang_name


def _index_python_defs(
    rel_path: str,
    root_node: Node,
    source_bytes: bytes,
    symbols: dict[str, list[_SymbolDef]],
    op_map: dict[str, _SymbolDef],
) -> None:
    module_stem = rel_path.replace("/", ".").removesuffix(".py").removesuffix(".__init__")
    for node in _walk_nodes(root_node):
        if node.type != "function_definition":
            continue
        name_node = node.child_by_field_name("name")
        if name_node is None:
            continue
        fn_name = _node_text(name_node, source_bytes)
        code = _node_text(node, source_bytes)
        if len(code) > 4000:
            code = code[:4000] + "\n# ... [truncated]"
        sym = _SymbolDef(
            file_path=rel_path,
            name=fn_name,
            code=code,
            line_start=node.start_point[0] + 1,
            line_end=node.end_point[0] + 1,
            language="python",
            module_hint=module_stem,
        )
        symbols.setdefault(fn_name, []).append(sym)
        op_map[f"{module_stem}.{fn_name}"] = sym
        # Also register short dotted suffixes (e.g. api.books.get_all_books)
        parts = module_stem.split(".")
        for i in range(1, len(parts)):
            suffix = ".".join(parts[i:])
            op_map.setdefault(f"{suffix}.{fn_name}", sym)


def _index_js_defs(
    rel_path: str,
    root_node: Node,
    source_bytes: bytes,
    symbols: dict[str, list[_SymbolDef]],
) -> None:
    module_stem = rel_path.replace("/", ".").rsplit(".", 1)[0]
    for node in _walk_nodes(root_node):
        fn_name = ""
        if node.type in ("function_declaration", "method_definition"):
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                fn_name = _node_text(name_node, source_bytes)
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            val_node = node.child_by_field_name("value")
            if (
                name_node is not None
                and val_node is not None
                and val_node.type
                in (
                    "arrow_function",
                    "function_expression",
                )
            ):
                fn_name = _node_text(name_node, source_bytes)
        if not fn_name or len(fn_name) < 3:
            continue
        code = _node_text(node, source_bytes)
        if len(code) > 4000:
            code = code[:4000] + "\n// ... [truncated]"
        sym = _SymbolDef(
            file_path=rel_path,
            name=fn_name,
            code=code,
            line_start=node.start_point[0] + 1,
            line_end=node.end_point[0] + 1,
            language="typescript" if rel_path.endswith((".ts", ".tsx")) else "javascript",
            module_hint=module_stem,
        )
        symbols.setdefault(fn_name, []).append(sym)


def _resolve_helpers(
    code: str,
    current_name: str,
    current_file: str,
    symbols: dict[str, list[_SymbolDef]],
    max_helpers: int = 3,
) -> list[str]:
    candidates: list[str] = []
    # Prefer module.func calls first (e.g. crud.get_item, token_validator)
    for mod, fn in _METHOD_CALL_RE.findall(code):
        if fn not in _IGNORED_CALLS and fn != current_name and len(fn) >= 4:
            candidates.append(f"{mod}.{fn}")
            candidates.append(fn)
    for fn in _CALL_NAME_RE.findall(code):
        if fn not in _IGNORED_CALLS and fn != current_name and len(fn) >= 4:
            candidates.append(fn)

    snippets: list[str] = []
    seen_defs: set[tuple[str, str]] = set()
    for cand in candidates:
        if len(snippets) >= max_helpers:
            break
        if "." in cand:
            mod_part, fn_part = cand.rsplit(".", 1)
            matches = symbols.get(fn_part, [])
            preferred = [m for m in matches if mod_part in m.module_hint]
            chosen_list = preferred
        else:
            matches = symbols.get(cand, [])
            # Avoid resolving generic helpers from unrelated files when ambiguous
            chosen_list = [m for m in matches if m.file_path == current_file] or (
                matches if len(matches) == 1 else []
            )
        for sym in chosen_list:
            key = (sym.file_path, sym.name)
            if key in seen_defs:
                continue
            seen_defs.add(key)
            snippets.append(f"# {sym.file_path}:{sym.line_start}\n{sym.code}")
            break
    return snippets


def _extract_py_router_prefixes(root_node: Node, source_bytes: bytes) -> dict[str, str]:
    prefixes: dict[str, str] = {}
    for node in _walk_nodes(root_node):
        if node.type != "assignment":
            continue
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None or right.type != "call":
            continue
        fn_txt = _node_text(right.child_by_field_name("function"), source_bytes)
        if not any(k in fn_txt for k in ("APIRouter", "Blueprint")):
            continue
        var_name = _node_text(left, source_bytes).strip()
        args = right.child_by_field_name("arguments")
        if args is None:
            continue
        for arg in args.children:
            if arg.type == "keyword_argument":
                k = _node_text(arg.child_by_field_name("name"), source_bytes)
                if k in ("prefix", "url_prefix"):
                    v = _strip_quotes(_node_text(arg.child_by_field_name("value"), source_bytes))
                    prefixes[var_name] = v
    return prefixes


def _extract_py_param_names(func_node: Node, source_bytes: bytes) -> list[str]:
    params_node = func_node.child_by_field_name("parameters")
    if params_node is None:
        return []
    names: list[str] = []
    for child in params_node.children:
        if child.type == "identifier":
            n = _node_text(child, source_bytes)
            if n not in ("self", "cls", "session", "db"):
                names.append(n)
        elif child.type in ("typed_parameter", "default_parameter", "typed_default_parameter"):
            name_part = _node_text(child, source_bytes).split(":", 1)[0].split("=", 1)[0].strip()
            if name_part and name_part not in ("self", "cls", "session", "db"):
                names.append(name_part)
    return names


def _parse_py_route_decorator(
    dec_text: str,
    prefixes: dict[str, str],
) -> tuple[str, str, str] | None:
    """Return (framework, http_method, route_path) for FastAPI/Flask decorators."""
    m = re.match(
        r"^@([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|route|api_route)\s*\((.*)\)\s*$",
        dec_text.strip(),
        flags=re.DOTALL,
    )
    if not m:
        return None
    obj_name, dec_method, args_str = m.group(1), m.group(2).lower(), m.group(3)
    path_match = re.match(r"\s*(['\"])([^'\"]*)\1", args_str)
    route_path = path_match.group(2) if path_match else "/"
    prefix = prefixes.get(obj_name, "")
    if prefix and not route_path.startswith(prefix):
        route_path = f"{prefix.rstrip('/')}/{route_path.lstrip('/')}"
    if dec_method in ("route", "api_route"):
        methods_m = re.search(r"methods\s*=\s*\[([^\]]+)\]", args_str)
        if methods_m:
            raw_methods = re.findall(r"['\"]([A-Za-z]+)['\"]", methods_m.group(1))
            http_method = "/".join(rm.upper() for rm in raw_methods) if raw_methods else "GET"
        else:
            http_method = "GET"
        framework = "fastapi" if dec_method == "api_route" else "flask"
    else:
        http_method = dec_method.upper()
        framework = (
            "fastapi" if "router" in obj_name.lower() or "Depends(" in args_str else "fastapi"
        )
    return framework, http_method, route_path or "/"


def _slice_python_file(
    rel_path: str,
    root_node: Node,
    source_bytes: bytes,
    symbols: dict[str, list[_SymbolDef]],
    connexion_covered: set[tuple[str, str]],
) -> list[AuthzSlice]:
    prefixes = _extract_py_router_prefixes(root_node, source_bytes)
    slices: list[AuthzSlice] = []

    for node in _walk_nodes(root_node):
        if node.type == "decorated_definition":
            decorators = [c for c in node.children if c.type == "decorator"]
            func_node = next(
                (c for c in node.children if c.type == "function_definition"),
                None,
            )
            if func_node is None:
                continue
            dec_texts = [_node_text(d, source_bytes) for d in decorators]
            route_info: tuple[str, str, str] | None = None
            for dt in dec_texts:
                route_info = _parse_py_route_decorator(dt, prefixes)
                if route_info is not None:
                    break
            fn_name = _node_text(func_node.child_by_field_name("name"), source_bytes)
            full_code = _node_text(node, source_bytes)
            if route_info is None:
                # Django function view with @login_required / @permission_classes / @api_view
                param_names = _extract_py_param_names(func_node, source_bytes)
                is_django_view = any(
                    k in " ".join(dec_texts)
                    for k in ("api_view", "login_required", "permission_classes", "csrf_exempt")
                ) and any(p == "request" for p in param_names)
                if not is_django_view:
                    continue
                methods_m = re.search(r"api_view\s*\(\s*\[([^\]]+)\]", " ".join(dec_texts))
                method = (
                    "/".join(re.findall(r"['\"]([A-Za-z]+)['\"]", methods_m.group(1))).upper()
                    if methods_m
                    else "GET/POST"
                )
                route_info = ("django", method, f"/{fn_name}")
            elif (rel_path, fn_name) in connexion_covered:
                continue

            framework, http_method, route_path = route_info
            # Refine Flask vs FastAPI when @app.get(...) used on Flask app
            if framework == "fastapi" and any(
                tok in full_code
                for tok in ("flask", "request.get_json", "jsonify", "make_response")
            ):
                framework = "flask"
            param_names = _extract_py_param_names(func_node, source_bytes)
            helpers = _resolve_helpers(full_code, fn_name, rel_path, symbols)
            combined_for_signals = full_code + "\n" + "\n".join(helpers)
            auth_signals = _detect_signals(combined_for_signals, _AUTH_SIGNAL_PATTERNS)
            # Recognize FastAPI CurrentUser type annotation or Depends on auth/superuser
            if "CurrentUser" in full_code and "CurrentUser" not in auth_signals:
                auth_signals.append("CurrentUser")
            id_params = _extract_id_params(route_path, param_names, full_code)
            db_calls = _detect_signals(combined_for_signals, _DB_CALL_PATTERNS)
            line_start = node.start_point[0] + 1
            line_end = node.end_point[0] + 1
            slices.append(
                AuthzSlice(
                    slice_id=_make_slice_id(rel_path, line_start, http_method, route_path),
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=line_end,
                    language="python",
                    framework=framework,
                    http_method=http_method,
                    route_path=route_path,
                    handler_name=fn_name,
                    auth_signals=auth_signals,
                    object_id_params=id_params,
                    db_calls=db_calls,
                    code_snippet=full_code[:3500],
                    helper_snippets=helpers,
                )
            )
        elif node.type == "class_definition":
            cls_text = _node_text(node, source_bytes)
            if not re.search(
                r"class\s+\w+\([^)]*(?:APIView|ViewSet|GenericAPIView|View)\b", cls_text
            ):
                continue
            cls_name = _node_text(node.child_by_field_name("name"), source_bytes)
            body = node.child_by_field_name("body")
            if body is None:
                continue
            cls_auth = _detect_signals(cls_text.split("def ", 1)[0], _AUTH_SIGNAL_PATTERNS)
            for child in body.children:
                if child.type != "function_definition":
                    continue
                m_name = _node_text(child.child_by_field_name("name"), source_bytes)
                if m_name not in HTTP_METHODS | {
                    "list",
                    "retrieve",
                    "create",
                    "update",
                    "partial_update",
                    "destroy",
                }:
                    continue
                m_code = _node_text(child, source_bytes)
                helpers = _resolve_helpers(m_code, m_name, rel_path, symbols)
                combined = m_code + "\n" + "\n".join(helpers)
                method_map = {
                    "list": "GET",
                    "retrieve": "GET",
                    "create": "POST",
                    "update": "PUT",
                    "partial_update": "PATCH",
                    "destroy": "DELETE",
                }
                http_method = method_map.get(m_name, m_name.upper())
                route_path = (
                    f"/{cls_name.lower()}/{{pk}}"
                    if m_name in ("retrieve", "update", "partial_update", "destroy")
                    else f"/{cls_name.lower()}"
                )
                auth_signals = list(
                    dict.fromkeys(cls_auth + _detect_signals(combined, _AUTH_SIGNAL_PATTERNS))
                )
                param_names = _extract_py_param_names(child, source_bytes)
                line_start = child.start_point[0] + 1
                slices.append(
                    AuthzSlice(
                        slice_id=_make_slice_id(rel_path, line_start, http_method, route_path),
                        file_path=rel_path,
                        line_start=line_start,
                        line_end=child.end_point[0] + 1,
                        language="python",
                        framework="django",
                        http_method=http_method,
                        route_path=route_path,
                        handler_name=f"{cls_name}.{m_name}",
                        auth_signals=auth_signals,
                        object_id_params=_extract_id_params(route_path, param_names, m_code),
                        db_calls=_detect_signals(combined, _DB_CALL_PATTERNS),
                        code_snippet=m_code[:3500],
                        helper_snippets=helpers,
                    )
                )
    return slices


def _slice_openapi_connexion(
    spec_files: list[Path],
    op_map: dict[str, _SymbolDef],
    symbols: dict[str, list[_SymbolDef]],
    allowed_files: set[Path] | None,
    root: Path,
) -> tuple[list[AuthzSlice], set[tuple[str, str]]]:
    slices: list[AuthzSlice] = []
    covered: set[tuple[str, str]] = set()
    for spec_path in spec_files:
        try:
            doc = yaml.safe_load(spec_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
            continue
        for route_path, methods_obj in doc["paths"].items():
            if not isinstance(methods_obj, dict):
                continue
            for method, op_obj in methods_obj.items():
                if method.lower() not in HTTP_METHODS or not isinstance(op_obj, dict):
                    continue
                op_id = str(op_obj.get("operationId") or "").strip()
                if not op_id:
                    continue
                sym = op_map.get(op_id)
                if sym is None:
                    # Try matching trailing suffix
                    for k, v in op_map.items():
                        if k.endswith("." + op_id) or op_id.endswith(k):
                            sym = v
                            break
                if sym is None:
                    continue
                if (
                    allowed_files is not None
                    and (root / sym.file_path).resolve() not in allowed_files
                ):
                    continue
                covered.add((sym.file_path, sym.name))
                helpers = _resolve_helpers(sym.code, sym.name, sym.file_path, symbols)
                combined = sym.code + "\n" + "\n".join(helpers)
                param_names: list[str] = []
                for p in op_obj.get("parameters") or []:
                    if isinstance(p, dict) and p.get("name"):
                        param_names.append(str(p["name"]))
                auth_signals = _detect_signals(combined, _AUTH_SIGNAL_PATTERNS)
                if op_obj.get("security"):
                    auth_signals.append("openapi_security")
                slices.append(
                    AuthzSlice(
                        slice_id=_make_slice_id(sym.file_path, sym.line_start, method, route_path),
                        file_path=sym.file_path,
                        line_start=sym.line_start,
                        line_end=sym.line_end,
                        language="python",
                        framework="connexion",
                        http_method=method.upper(),
                        route_path=route_path,
                        handler_name=sym.name,
                        auth_signals=list(dict.fromkeys(auth_signals)),
                        object_id_params=_extract_id_params(route_path, param_names, sym.code),
                        db_calls=_detect_signals(combined, _DB_CALL_PATTERNS),
                        code_snippet=sym.code[:3500],
                        helper_snippets=helpers,
                    )
                )
    return slices, covered


def _infer_nextjs_route(rel_path: str) -> str | None:
    m = re.search(r"(?:^|/)app/(.*?)/route\.(?:ts|js|tsx|jsx)$", rel_path)
    if not m:
        return None
    sub = m.group(1)
    # Strip Next.js route groups like (dashboard)
    parts = [p for p in sub.split("/") if not (p.startswith("(") and p.endswith(")"))]
    return "/" + "/".join(parts)


def _hono_imports(root_node: Node, source_bytes: bytes) -> dict[str, tuple[str, str]]:
    """Map local names to `(imported name, module)`, e.g. `requireToken -> ("jwt", "hono/jwt")`."""
    imports: dict[str, tuple[str, str]] = {}
    for node in _walk_nodes(root_node):
        if node.type != "import_statement":
            continue
        module = _strip_quotes(_node_text(node.child_by_field_name("source"), source_bytes))
        clause = next((c for c in node.children if c.type == "import_clause"), None)
        if clause is None:
            continue
        for part in clause.children:
            if part.type == "identifier":
                imports[_node_text(part, source_bytes)] = ("default", module)
            elif part.type == "namespace_import":
                name = part.named_children[-1]
                imports[_node_text(name, source_bytes)] = ("*", module)
            elif part.type == "named_imports":
                for spec in part.children:
                    if spec.type != "import_specifier":
                        continue
                    original = spec.child_by_field_name("name")
                    alias = spec.child_by_field_name("alias")
                    imports[_node_text(alias or spec, source_bytes)] = (
                        _node_text(original or alias, source_bytes),
                        module,
                    )
    return imports


def _is_hono_ctor(node: Node, source_bytes: bytes, imports: dict[str, tuple[str, str]]) -> bool:
    """Whether `node` is a `new Hono()` expression."""
    if node.type != "new_expression":
        return False
    name = _node_text(node.child_by_field_name("constructor"), source_bytes)
    return name == "Hono" or imports.get(name) == ("Hono", "hono")


def _chain_base(expr: Node) -> Node:
    """Base of a method chain: `app` for `app.use()`, the `new Hono()` for `new Hono().get()`."""
    root = expr
    while root.type in ("member_expression", "call_expression"):
        base = root.child_by_field_name("object")
        fn = root.child_by_field_name("function")
        if base is None and fn is not None:
            base = fn.child_by_field_name("object")
        if base is None:
            break
        root = base
    return root


def _hono_mw(
    node: Node, source_bytes: bytes, imports: dict[str, tuple[str, str]]
) -> tuple[str, bool]:
    """Resolve a middleware argument to `(name, is_auth)`, e.g. `jwt({...})` -> `("jwt", True)`."""
    callee = node
    if node.type == "call_expression":
        callee = node.child_by_field_name("function") or node
    if callee.type not in ("identifier", "member_expression"):
        return "(anonymous)", False
    name = _node_text(callee, source_bytes)
    imported, module = imports.get(
        _node_text(callee.child_by_field_name("object") or callee, source_bytes), ("", "")
    )
    return name, bool(HONO_AUTH_MW_RE.search(f"{name} {imported} {module}"))


def _hono_join(prefix: str, path: str) -> str:
    """Join Hono path segments the way `app.route()` / `basePath()` do (`/api` + `/` -> `/api`)."""
    if path == "/":
        return prefix or "/"
    return prefix.rstrip("/") + path


def _hono_use_covers(use_path: str | None, route_path: str) -> bool:
    """Whether an `app.use(path, mw)` registration applies to a route path."""
    if use_path is None:
        return True
    if use_path.endswith("/*"):
        return route_path.startswith(f"{use_path[:-2]}/") or route_path == use_path[:-2]
    return route_path == use_path


def _hono_mount_chains(
    app: _HonoApp, trail: tuple[_HonoApp, ...] = ()
) -> tuple[tuple[tuple[_HonoApp, str], ...], ...]:
    """Chains of `(app, mount prefix)` ending at `app`; an unmounted app is its own root."""
    parents = [(path, parent) for path, parent in app.parents if parent not in trail]
    if not parents:
        return (((app, ""),),)
    return tuple(
        (*chain, (app, _hono_join(chain[-1][1], path)))
        for path, parent in parents
        for chain in _hono_mount_chains(parent, (*trail, app))
    )


def _index_hono(root_node: Node, source_bytes: bytes) -> _HonoApps:
    """Collect the Hono apps in a file with their middleware, mounts, and route registrations."""
    hono = _HonoApps(source_bytes=source_bytes, imports=_hono_imports(root_node, source_bytes))
    # Pass 1: `new Hono()` expressions and the variables bound to them.
    for node in _walk_nodes(root_node):
        root: Node = node
        if node.type == "variable_declarator":
            name, root = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is None or name.type != "identifier" or root is None:
                continue
            root = _chain_base(root)
        if _is_hono_ctor(root, source_bytes, hono.imports):
            app = hono.inline.setdefault(root.id, _HonoApp())
            if node.type == "variable_declarator":
                hono.named[_node_text(name, source_bytes)] = app
    # Pass 2: middleware, mounts, and base paths, once every app is registered.
    for node in _walk_nodes(root_node):
        if node.type != "call_expression":
            continue
        fn, args = node.child_by_field_name("function"), node.child_by_field_name("arguments")
        if fn is None or fn.type != "member_expression" or args is None:
            continue
        app = hono.app(node)
        if app is None:
            continue
        prop = _node_text(fn.child_by_field_name("property"), source_bytes)
        arg_nodes = [c for c in args.children if c.type not in ("(", ")", ",")]
        if prop in HTTP_METHODS or prop in ("all", "on"):
            hono.routes.append((app, node))
            continue
        first = _node_text(arg_nodes[0], source_bytes) if arg_nodes else ""
        is_path = first.startswith(("'", '"', "`"))
        if prop == "use":
            path = _strip_quotes(first) if is_path else None
            mws = arg_nodes[1:] if is_path else arg_nodes
            app.uses.append((path, [_hono_mw(m, source_bytes, hono.imports) for m in mws]))
        elif prop == "route" and arg_nodes:
            mount_path = _strip_quotes(first) if is_path and len(arg_nodes) > 1 else "/"
            child = hono.app(arg_nodes[-1])
            if child is not None:
                child.parents.append((mount_path, app))
        elif prop == "basePath" and is_path:
            app.base_path = _strip_quotes(first)
    return hono


def _slice_hono_routes(
    hono: _HonoApps,
    rel_path: str,
    lang_name: str,
    symbols: dict[str, list[_SymbolDef]],
) -> list[AuthzSlice]:
    slices: list[AuthzSlice] = []
    src = hono.source_bytes
    for app, node in hono.routes:
        fn = node.child_by_field_name("function")
        args = node.child_by_field_name("arguments")
        prop = _node_text(fn.child_by_field_name("property"), src)
        arg_nodes = [c for c in args.children if c.type not in ("(", ")", ",")]
        if len(arg_nodes) < (3 if prop == "on" else 2):
            continue
        if prop == "on":
            methods = [
                m.upper()
                for m in re.findall(r"['\"]([A-Za-z]+)['\"]", _node_text(arg_nodes[0], src))
                if m.lower() in HTTP_METHODS
            ]
            http_method = "/".join(methods) or HONO_ALL_METHODS
            arg_nodes = arg_nodes[1:]
        else:
            http_method = HONO_ALL_METHODS if prop == "all" else prop.upper()
        path_text = _node_text(arg_nodes[0], src)
        if not path_text.startswith(("'", '"', "`")):
            continue
        route_path = _strip_quotes(path_text)
        receiver = _node_text(_chain_base(node), src)
        call_code = f"{receiver}.{prop}{_node_text(args, src)}"
        inline = [_hono_mw(a, src, hono.imports) for a in arg_nodes[1:-1]]
        handler = arg_nodes[-1]
        handler_name = (
            _node_text(handler, src)
            if handler.type == "identifier"
            else f"{prop}_{route_path.strip('/').replace('/', '_') or 'root'}"
        )
        for chain in _hono_mount_chains(app):
            route = _hono_join(chain[-1][1], _hono_join(app.base_path, route_path))
            guards = [
                mw
                for owner, prefix in chain
                for use_path, mws in owner.uses
                if _hono_use_covers(
                    _hono_join(prefix, _hono_join(owner.base_path, use_path)) if use_path else None,
                    route,
                )
                for mw in mws
            ] + inline
            names = [name for name, _ in guards]
            helpers = _resolve_helpers(call_code, prop, rel_path, symbols)
            for name in names:
                for sym in symbols.get(name, [])[:1]:
                    helpers.append(f"// {sym.file_path}:{sym.line_start}\n{sym.code}")
            combined = call_code + "\n" + " ".join(names) + "\n" + "\n".join(helpers)
            auth_signals = _detect_signals(combined, _AUTH_SIGNAL_PATTERNS)
            unknown_middleware: list[str] = []
            if any(is_auth for _, is_auth in guards):
                auth_signals.append("hono_auth_middleware")
            elif guards:
                unknown_middleware = names
            line_start = args.start_point[0] + 1
            slices.append(
                AuthzSlice(
                    slice_id=_make_slice_id(rel_path, line_start, http_method, route),
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=node.end_point[0] + 1,
                    language=lang_name,
                    framework="hono",
                    http_method=http_method,
                    route_path=route,
                    handler_name=handler_name,
                    auth_signals=auth_signals,
                    object_id_params=_extract_id_params(route, [], call_code),
                    db_calls=_detect_signals(combined, _DB_CALL_PATTERNS),
                    code_snippet=call_code[:3500],
                    helper_snippets=helpers[:3],
                    unknown_middleware=unknown_middleware,
                )
            )
    return slices


def _slice_js_ts_file(
    rel_path: str,
    root_node: Node,
    source_bytes: bytes,
    lang_name: str,
    symbols: dict[str, list[_SymbolDef]],
) -> list[AuthzSlice]:
    slices: list[AuthzSlice] = []
    nextjs_route = _infer_nextjs_route(rel_path)
    file_text = source_bytes.decode("utf-8", errors="replace")

    # 1. Next.js App Router: export async function GET/POST/PUT/PATCH/DELETE(req)
    if nextjs_route:
        for node in _walk_nodes(root_node):
            if node.type != "export_statement":
                continue
            decl = node.child_by_field_name("declaration")
            if decl is None or decl.type != "function_declaration":
                continue
            fn_name = _node_text(decl.child_by_field_name("name"), source_bytes)
            if fn_name.lower() not in HTTP_METHODS:
                continue
            code = _node_text(node, source_bytes)
            helpers = _resolve_helpers(code, fn_name, rel_path, symbols)
            combined = code + "\n" + "\n".join(helpers)
            line_start = node.start_point[0] + 1
            slices.append(
                AuthzSlice(
                    slice_id=_make_slice_id(rel_path, line_start, fn_name, nextjs_route),
                    file_path=rel_path,
                    line_start=line_start,
                    line_end=node.end_point[0] + 1,
                    language=lang_name,
                    framework="nextjs",
                    http_method=fn_name.upper(),
                    route_path=nextjs_route,
                    handler_name=fn_name,
                    auth_signals=_detect_signals(combined, _AUTH_SIGNAL_PATTERNS),
                    object_id_params=_extract_id_params(nextjs_route, [], code),
                    db_calls=_detect_signals(combined, _DB_CALL_PATTERNS),
                    code_snippet=code[:3500],
                    helper_snippets=helpers,
                )
            )
        if slices:
            return slices

    # 2. Hono route registrations on `new Hono()` instances
    hono = _index_hono(root_node, source_bytes) if b"Hono" in source_bytes else None
    if hono is not None:
        slices.extend(_slice_hono_routes(hono, rel_path, lang_name, symbols))

    # 3. Express / Fastify route registrations: router.get('/path', mw, handler)
    for node in _walk_nodes(root_node):
        if node.type != "call_expression":
            continue
        fn_node = node.child_by_field_name("function")
        args_node = node.child_by_field_name("arguments")
        if fn_node is None or args_node is None or fn_node.type != "member_expression":
            continue
        if hono is not None and hono.app(node) is not None:
            continue
        obj_txt = _node_text(fn_node.child_by_field_name("object"), source_bytes)
        prop_txt = _node_text(fn_node.child_by_field_name("property"), source_bytes).lower()
        if prop_txt not in HTTP_METHODS:
            continue
        if not re.match(
            r"^(?:app|router|server|fastify|api|v\d+Router|[a-zA-Z0-9_]*[Rr]outer)$", obj_txt
        ):
            continue
        arg_children = [c for c in args_node.children if c.type not in ("(", ")", ",")]
        if len(arg_children) < 2:
            continue
        first_arg = _node_text(arg_children[0], source_bytes)
        if not (first_arg.startswith(("'", '"', "`")) and "/" in first_arg):
            continue
        route_path = _strip_quotes(first_arg)
        call_code = _node_text(node, source_bytes)
        mw_names = [
            _node_text(a, source_bytes).strip()
            for a in arg_children[1:-1]
            if len(_node_text(a, source_bytes)) < 60
        ]
        helpers = _resolve_helpers(call_code + "\n" + file_text[:0], prop_txt, rel_path, symbols)
        for mw in mw_names:
            clean_mw = mw.split("(", 1)[0].strip()
            for sym in symbols.get(clean_mw, [])[:1]:
                helpers.append(f"// {sym.file_path}:{sym.line_start}\n{sym.code}")
        combined = call_code + "\n" + " ".join(mw_names) + "\n" + "\n".join(helpers)
        line_start = node.start_point[0] + 1
        handler_node = arg_children[-1]
        handler_name = (
            _node_text(handler_node, source_bytes)[:40]
            if handler_node.type == "identifier"
            else f"{prop_txt}_{route_path.strip('/').replace('/', '_') or 'root'}"
        )
        slices.append(
            AuthzSlice(
                slice_id=_make_slice_id(rel_path, line_start, prop_txt, route_path),
                file_path=rel_path,
                line_start=line_start,
                line_end=node.end_point[0] + 1,
                language=lang_name,
                framework="express",
                http_method=prop_txt.upper(),
                route_path=route_path,
                handler_name=handler_name,
                auth_signals=_detect_signals(combined, _AUTH_SIGNAL_PATTERNS),
                object_id_params=_extract_id_params(route_path, [], call_code),
                db_calls=_detect_signals(combined, _DB_CALL_PATTERNS),
                code_snippet=call_code[:3500],
                helper_snippets=helpers[:3],
            )
        )
    return slices


def extract_slices(
    target: str | Path,
    diff_base: str | None = None,
    include_tests: bool = False,
) -> tuple[list[AuthzSlice], int]:
    """Extract authorization slices from a file or repository directory."""
    root = Path(target).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")
    base_dir = root.parent if root.is_file() else root
    code_files, spec_files = _collect_source_files(root, include_tests=include_tests)
    allowed_files = _get_changed_files(base_dir, diff_base) if diff_base else None

    symbols: dict[str, list[_SymbolDef]] = {}
    op_map: dict[str, _SymbolDef] = {}
    parsed: list[tuple[Path, str, bytes, Node, str]] = []

    for path in code_files:
        try:
            data, tree_root, lang_name = _parse_file(path)
        except Exception:
            continue
        rel_path = str(path.relative_to(base_dir)).replace("\\", "/")
        parsed.append((path, rel_path, data, tree_root, lang_name))
        if lang_name == "python":
            _index_python_defs(rel_path, tree_root, data, symbols, op_map)
        else:
            _index_js_defs(rel_path, tree_root, data, symbols)

    slices, covered = _slice_openapi_connexion(spec_files, op_map, symbols, allowed_files, base_dir)
    for path, rel_path, data, tree_root, lang_name in parsed:
        if allowed_files is not None and path.resolve() not in allowed_files:
            continue
        if lang_name == "python":
            slices.extend(_slice_python_file(rel_path, tree_root, data, symbols, covered))
        else:
            slices.extend(_slice_js_ts_file(rel_path, tree_root, data, lang_name, symbols))

    # Deduplicate slices sharing exact file/line/method/route
    unique: list[AuthzSlice] = []
    seen_ids: set[str] = set()
    for sl in slices:
        if sl.slice_id not in seen_ids:
            seen_ids.add(sl.slice_id)
            unique.append(sl)
    unique.sort(key=lambda s: (s.file_path, s.line_start))
    files_count = len(
        {p for p, *_ in parsed if allowed_files is None or p.resolve() in allowed_files}
    )
    return unique, files_count
