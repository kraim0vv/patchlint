"""Heuristic, local-only source checks for common web application risks.

These checks identify suspicious code paths for review. They do not prove an
exploit is possible and deliberately avoid executing application code.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
import re

from patchlint.models import Category, Finding, Remediation, Severity


CHECKS = ("sqli", "xss", "authz", "business-logic")
SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
MAX_FILES = 4000
MAX_FILE_BYTES = 1_000_000


@dataclass(frozen=True, slots=True)
class SourceIssue:
    check: str
    severity: Severity
    title: str
    path: Path
    line: int
    evidence: str


def _finding(issue: SourceIssue, root: Path) -> Finding:
    relative = issue.path.relative_to(root).as_posix()
    return Finding(
        rule_id=f"source-{issue.check}",
        title=issue.title,
        severity=issue.severity,
        category=Category.MISCONFIGURATION,
        url=f"file:///{relative}#L{issue.line}",
        description=(
            "Static source heuristic flagged this code for manual review. "
            "The result is not proof of exploitability."
        ),
        evidence=f"{relative}:{issue.line}: {issue.evidence}",
        remediation=Remediation(
            guidance={
                "sqli": "Use parameterized queries or the ORM's bound-parameter API; never concatenate user input into SQL.",
                "xss": "Use context-aware output encoding and safe DOM APIs; avoid raw HTML sinks for untrusted values.",
                "authz": "Enforce authorization on the server for every sensitive object/action, independently of UI visibility.",
                "business-logic": "Validate price, ownership, quantities, state transitions, and limits on the server for every request.",
            }[issue.check],
        ),
    )


def _python_issues(path: Path, text: str, enabled: set[str]) -> list[SourceIssue]:
    try:
        tree = ast.parse(text, filename=str(path))
    except (SyntaxError, ValueError):
        return []
    lines = text.splitlines()
    issues: list[SourceIssue] = []

    def add(check: str, severity: Severity, title: str, node: ast.AST, note: str) -> None:
        issues.append(SourceIssue(check, severity, title, path, getattr(node, "lineno", 1), note))

    for node in ast.walk(tree):
        if "sqli" in enabled and isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else (
                node.func.id if isinstance(node.func, ast.Name) else ""
            )
            if name in {"execute", "executemany", "raw", "extra", "where"} and node.args:
                query = node.args[0]
                if isinstance(query, (ast.JoinedStr, ast.BinOp, ast.Call)):
                    add("sqli", Severity.HIGH, "Possible SQL Injection", node,
                        f"{name}() receives dynamically constructed query text; verify parameter binding.")
        if "xss" in enabled and isinstance(node, ast.Call):
            name = node.func.attr if isinstance(node.func, ast.Attribute) else (
                node.func.id if isinstance(node.func, ast.Name) else ""
            )
            if name in {"mark_safe", "Markup", "safe"}:
                add("xss", Severity.HIGH, "Possible Unsafe HTML Rendering", node,
                    f"{name}() bypasses normal HTML escaping; verify the value is trusted or encoded.")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decorator_text = " ".join(ast.unparse(d) for d in node.decorator_list)
            route = any(token in decorator_text.lower() for token in (".get(", ".post(", ".put(", ".patch(", ".delete(", ".route("))
            if not route:
                continue
            body_text = "\n".join(lines[node.lineno - 1:getattr(node, "end_lineno", node.lineno)])
            path_text = decorator_text.lower()
            sensitive = any(word in (path_text + " " + node.name.lower()) for word in
                            ("admin", "user", "account", "order", "payment", "invoice", "profile", "role"))
            guard = any(word in body_text.lower() for word in
                        ("current_user", "currentuser", "login_required", "authorize", "permission", "is_authenticated", "depends(", "require_role", "check_access"))
            if "authz" in enabled and sensitive and not guard:
                add("authz", Severity.HIGH, "Sensitive Route May Lack Authorization", node,
                    f"Route handler {node.name} has a sensitive name/path but no recognizable server-side authz guard.")
            if "business-logic" in enabled and any(word in body_text.lower() for word in
                    ("discount", "coupon", "price", "balance", "quantity", "transfer", "refund", "checkout")):
                validation = any(word in body_text.lower() for word in
                                 ("validate", "max_", "min_", "limit", "owner", "Decimal", "transaction", "atomic"))
                if not validation:
                    add("business-logic", Severity.MEDIUM, "Sensitive Business Flow Needs Validation Review", node,
                        f"Route handler {node.name} touches pricing, quantity, money, or state without an obvious validation marker.")
            if "xss" in enabled:
                # Server-rendered HTML is a distinct sink from browser DOM APIs.
                # Only flag dynamic HTML returned from a route when interpolation
                # includes request-derived values or named route parameters.
                route_params: set[str] = set()
                for converter, param_name in re.findall(
                    r"<(?:(\w+):)?([A-Za-z_]\w*)>", decorator_text
                ):
                    if converter.lower() not in {"int", "float", "uuid"}:
                        route_params.add(param_name)
                for argument in node.args.args:
                    if argument.annotation and ast.unparse(argument.annotation).lower() in {"int", "float", "uuid"}:
                        route_params.discard(argument.arg)
                request_sources = {"args", "form", "values", "json", "query_params", "path_params"}
                for returned in (item for item in ast.walk(node) if isinstance(item, ast.Return) and item.value):
                    value = returned.value
                    html_parts: list[str] = []
                    dynamic_parts: list[ast.AST] = []
                    if isinstance(value, ast.JoinedStr):
                        for part in value.values:
                            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                                html_parts.append(part.value)
                            elif isinstance(part, ast.FormattedValue):
                                dynamic_parts.append(part.value)
                    else:
                        continue
                    if not re.search(r"</?[A-Za-z][^>]{0,100}>", "".join(html_parts)):
                        continue
                    html_expr = ast.unparse(value)
                    if any(token in html_expr.lower() for token in ("escape(", "html.escape(", "markupsafe.escape(")):
                        continue
                    unsafe_parts: list[str] = []
                    for part in dynamic_parts:
                        part_text = ast.unparse(part)
                        names = {child.id for child in ast.walk(part) if isinstance(child, ast.Name)}
                        attrs = {child.attr.lower() for child in ast.walk(part) if isinstance(child, ast.Attribute)}
                        if names.intersection(route_params) or attrs.intersection(request_sources) or "request." in part_text.lower():
                            unsafe_parts.append(part_text)
                    if unsafe_parts:
                        add("xss", Severity.HIGH, "Possible Reflected XSS in Server-Rendered HTML", returned,
                            "HTML response interpolates request-derived value(s) without visible escaping: "
                            + ", ".join(unsafe_parts[:3]))

    return issues


def _javascript_issues(path: Path, text: str, enabled: set[str]) -> list[SourceIssue]:
    issues: list[SourceIssue] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if "sqli" in enabled and re.search(r"\.(?:query|execute|raw)\s*\(\s*[`'\"]?[^\n]*(?:\$\{|\+\s*(?:req\.|request\.|params\.|query\.))", line, re.I):
            issues.append(SourceIssue("sqli", Severity.HIGH, "Possible SQL Injection", path, number,
                                      "Database query appears to include dynamically interpolated request data."))
        if "xss" in enabled and re.search(r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(", line, re.I):
            issues.append(SourceIssue("xss", Severity.HIGH, "Possible Unsafe HTML Sink", path, number,
                                      "HTML sink detected; verify untrusted values are contextually encoded."))
        if "xss" in enabled and re.search(r"dangerouslySetInnerHTML\s*=", line):
            issues.append(SourceIssue("xss", Severity.HIGH, "Possible Unsafe React HTML Rendering", path, number,
                                      "dangerouslySetInnerHTML bypasses React escaping."))
    if "authz" in enabled:
        route_re = re.compile(r"(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]")
        lines = text.splitlines()
        for index, line in enumerate(lines):
            match = route_re.search(line)
            if not match:
                continue
            route = match.group(1).lower()
            if not any(word in route for word in ("admin", "user", "account", "order", "payment", "profile", "role")):
                continue
            block = "\n".join(lines[index:min(index + 12, len(lines))]).lower()
            if not any(word in block for word in ("auth", "authorize", "permission", "role", "isowner", "currentuser")):
                issues.append(SourceIssue("authz", Severity.HIGH, "Sensitive Route May Lack Authorization",
                                          path, index + 1, f"Sensitive route {match.group(1)} has no recognizable authorization middleware."))
    return issues


def audit_source(source: str | Path, checks: list[str] | tuple[str, ...] | None = None) -> list[Finding]:
    """Scan local source files without importing or executing project code."""
    root = Path(source).expanduser().resolve()
    if not root.exists():
        raise ValueError(f"Source path does not exist: {root}")
    if root.is_file():
        files = [root]
        display_root = root.parent
    else:
        files = [p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in SOURCE_SUFFIXES
                 and not any(part in {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"} for part in p.parts)]
        display_root = root
    if len(files) > MAX_FILES:
        files = files[:MAX_FILES]
    enabled = set(checks or CHECKS)
    unknown = enabled - set(CHECKS)
    if unknown:
        raise ValueError("Unknown source checks: " + ", ".join(sorted(unknown)))
    issues: list[SourceIssue] = []
    for path in files:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if path.suffix.lower() == ".py":
            issues.extend(_python_issues(path, text, enabled))
        else:
            issues.extend(_javascript_issues(path, text, enabled))
    unique = {(i.check, i.path, i.line, i.evidence): i for i in issues}
    return [_finding(issue, display_root) for issue in unique.values()]
