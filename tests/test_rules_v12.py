"""Tests for the v1.2 security rules and SARIF output."""

import json

import httpx
import pytest

from patchlint.models import Category, Finding, Remediation, ScanReport, ScanSummary, Severity
from patchlint.reporter import SarifReporter
from patchlint.rules.base import ScanContext
from patchlint.rules.cookies import CookieSecurityRule
from patchlint.rules.cors import PermissiveCORSRule
from patchlint.rules.csp import WeakCSPRule
from patchlint.rules.methods import DangerousMethodsRule
from patchlint.rules.lab import DirectoryListingRule, ErrorDisclosureRule, SensitiveEndpointRule
from patchlint.engine import AuditEngine


def context(headers: list[tuple[str, str]]) -> ScanContext:
    request = httpx.Request("GET", "https://example.test/")
    response = httpx.Response(200, headers=headers, request=request)
    return ScanContext("https://example.test", httpx.AsyncClient(), response)


@pytest.mark.asyncio
async def test_cookie_rule_checks_all_set_cookie_headers():
    rule = CookieSecurityRule()
    bad = context([("set-cookie", "session=abc; Path=/"), ("set-cookie", "prefs=x; Secure; HttpOnly; SameSite=Lax")])
    good = context([("set-cookie", "session=abc; Secure; HttpOnly; SameSite=Lax")])
    findings = await rule.check(bad)
    assert len(findings) == 1
    assert "session" in findings[0].evidence
    assert await rule.check(good) == []


@pytest.mark.asyncio
async def test_cors_and_csp_rules_report_unsafe_policies():
    cors = PermissiveCORSRule()
    weak_csp = WeakCSPRule()
    csp_context = context([("content-security-policy", "default-src 'self'; script-src * 'unsafe-eval'")])
    assert "unsafe-eval" in (await weak_csp.check(csp_context))[0].evidence
    assert await cors.check(context([("access-control-allow-origin", "*")])) == []


@pytest.mark.asyncio
async def test_cors_rule_reports_reflected_untrusted_origin():
    rule = PermissiveCORSRule()
    transport = httpx.MockTransport(lambda request: httpx.Response(
        204,
        headers={
            "access-control-allow-origin": request.headers.get("origin", ""),
            "access-control-allow-credentials": "true",
        },
    ))
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await rule.check(ScanContext("https://example.test", client, discovered_urls=["https://example.test/api"]))
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


@pytest.mark.asyncio
async def test_discovery_follows_same_origin_links_and_js_routes():
    from patchlint.discovery import discover

    def respond(request):
        path = request.url.path
        if path == "/":
            return httpx.Response(200, headers={"content-type": "text/html"}, text='<a href="/account">Account</a><script src="/app.js"></script>')
        if path == "/app.js":
            return httpx.Response(200, headers={"content-type": "application/javascript"}, text="fetch('/api/session')")
        if path in {"/account", "/api/session"}:
            return httpx.Response(200, headers={"content-type": "application/json"}, json={"ok": True})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        responses, scripts = await discover(client, "https://example.test/", lambda: None)
    paths = {response.url.path for response in responses}
    assert "/account" in paths
    assert "/api/session" in paths
    assert scripts and scripts[0][0].endswith("/app.js")


def test_header_finding_priority_prefers_root_and_html_over_static_assets():
    def finding(url):
        return Finding("missing-csp-header", "Missing CSP", Severity.HIGH,
                       Category.SECURITY_HEADERS, url, "missing", "evidence", Remediation("fix"))

    asset = finding("http://127.0.0.1:3000/assets/app.js")
    page = finding("http://127.0.0.1:3000/account")
    root = finding("http://127.0.0.1:3000/")
    selected = AuditEngine._dedupe_header_findings([asset, page, root])
    assert selected["missing-csp-header"].url == root.url
    selected = AuditEngine._dedupe_header_findings([asset, page])
    assert selected["missing-csp-header"].url == page.url


@pytest.mark.asyncio
async def test_directory_listing_requires_index_signature():
    rule = DirectoryListingRule()
    request = httpx.Request("GET", "https://example.test/ftp/")
    indexed = httpx.Response(200, request=request, headers={"content-type": "text/html"},
                             text="<title>Index of /ftp/</title><a href='a.zip'>a.zip</a>")
    ctx = ScanContext("https://example.test", httpx.AsyncClient(), endpoint_responses=[indexed],
                      discovered_urls=[str(indexed.url)])
    assert len(await rule.check(ctx)) == 1

    plain = httpx.Response(200, request=request, headers={"content-type": "text/html"},
                           text="<html><title>FTP</title><a href='/'>home</a></html>")
    ctx.endpoint_responses = [plain]
    assert await rule.check(ctx) == []


@pytest.mark.asyncio
async def test_sensitive_endpoint_and_error_disclosure_checks():
    request = httpx.Request("GET", "https://example.test/metrics")
    metrics = httpx.Response(200, request=request, headers={"content-type": "text/plain"},
                             text="# HELP process_cpu_seconds_total CPU\n# TYPE process_cpu_seconds_total counter\n")
    ctx = ScanContext("https://example.test", httpx.AsyncClient(), endpoint_responses=[metrics])
    assert len(await SensitiveEndpointRule().check(ctx)) == 1

    async def handler(request):
        return httpx.Response(500, request=request, text="Traceback (most recent call last):\nDatabaseError")
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = ScanContext("https://example.test", client, discovered_urls=["https://example.test/api"])
        findings = await ErrorDisclosureRule().check(ctx)
    assert len(findings) == 1
    assert "stack trace" in findings[0].evidence


def test_lab_profile_requires_explicit_scope_confirmation():
    with pytest.raises(ValueError, match="explicit scope"):
        AuditEngine(profile="lab")
    assert AuditEngine(profile="lab", lab_confirmed=True, rate_limit=1).profile == "lab"


def test_source_audit_finds_sqli_xss_authz_and_business_logic(tmp_path):
    from patchlint.source_audit import audit_source

    app = tmp_path / "app.py"
    app.write_text('''
from flask import request
@app.get("/admin/users/<int:user_id>")
def admin_user(user_id):
    db.execute(f"SELECT * FROM users WHERE id={user_id}")
    return Markup(request.args["name"])

@app.post("/checkout")
def checkout():
    price = request.json["price"]
    return charge(price)
''', encoding="utf-8")

    findings = audit_source(tmp_path)
    rule_ids = {finding.rule_id for finding in findings}
    assert {"source-sqli", "source-xss", "source-authz", "source-business-logic"} <= rule_ids
    assert all("app.py:" in finding.evidence for finding in findings)
    assert all("not proof of exploitability" in finding.description for finding in findings)


def test_source_audit_checks_can_be_selected(tmp_path):
    from patchlint.source_audit import audit_source

    (tmp_path / "view.js").write_text("element.innerHTML = req.query.name;", encoding="utf-8")
    findings = audit_source(tmp_path, ["xss"])
    assert len(findings) == 1
    assert findings[0].rule_id == "source-xss"


def test_source_audit_detects_reflected_xss_in_flask_fstring(tmp_path):
    from patchlint.source_audit import audit_source

    (tmp_path / "app.py").write_text('''
from flask import request
@app.get("/users/<uid>")
def user(uid):
    return f"<div>Deleted {uid}</div>"

@app.get("/search")
def search():
    return f"<p>{request.args['q']}</p>"
''', encoding="utf-8")
    findings = audit_source(tmp_path, ["xss"])
    assert len(findings) == 2
    assert all(finding.severity == Severity.HIGH for finding in findings)
    assert {"app.py:5", "app.py:9"} == {
        finding.evidence.split(": ", 1)[0] for finding in findings
    }


def test_source_audit_does_not_flag_static_server_html_fstring(tmp_path):
    from patchlint.source_audit import audit_source

    (tmp_path / "app.py").write_text('''
@app.get("/")
def home():
    return f"<h1>Welcome</h1>"
''', encoding="utf-8")
    assert audit_source(tmp_path, ["xss"]) == []


@pytest.mark.asyncio
async def test_methods_rule_detects_dangerous_allow_header():
    rule = DangerousMethodsRule()
    transport = httpx.MockTransport(lambda request: httpx.Response(204, headers={"allow": "GET, TRACE, DELETE"}))
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await rule.check(ScanContext("https://example.test", client))
    assert len(findings) == 1
    assert findings[0].severity == Severity.CRITICAL
    assert "TRACE" in findings[0].evidence


def test_sarif_export_includes_rules_and_results():
    finding = Finding(
        rule_id="weak-csp-policy", title="Weak CSP", severity=Severity.HIGH,
        category=Category.SECURITY_HEADERS, url="https://example.test/",
        description="Weak policy", evidence="unsafe-eval found", remediation=Remediation("Remove unsafe-eval"),
    )
    report = ScanReport(
        ScanSummary("https://example.test", finding.timestamp, finding.timestamp, 0.1, 1, 1, {"HIGH": 1}),
        [finding],
    )
    data = json.loads(SarifReporter().render(report))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "weak-csp-policy"
    result = data["runs"][0]["results"][0]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == finding.url
