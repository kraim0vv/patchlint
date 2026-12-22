"""Non-destructive checks for public directories, operations endpoints, and error leaks."""

from __future__ import annotations

import re

from patchlint.models import Category, Remediation, RemediationExample, Severity
from patchlint.rules.base import BaseRule, ScanContext


def _remediation(guidance: str) -> Remediation:
    return Remediation(guidance, [
        RemediationExample("Nginx", "nginx", "location ~ ^/(ftp|uploads|metrics|actuator|rest/admin) { deny all; return 404; }"),
        RemediationExample("Apache", "apache", "<LocationMatch \"^/(ftp|uploads|metrics|actuator|rest/admin)\">\n    Require all denied\n</LocationMatch>"),
    ])


class DirectoryListingRule(BaseRule):
    def __init__(self) -> None:
        super().__init__(
            "open-directory-listing", Severity.MEDIUM, Category.MISCONFIGURATION,
            "Public Directory Listing Enabled",
            "A public directory index exposes filenames and potentially downloadable files.",
            _remediation("Disable directory indexes and restrict access to upload and backup directories."),
            tags=["directory-listing", "exposure"],
        )

    async def check(self, context: ScanContext) -> list:
        findings = []
        candidates = [url for url in context.discovered_urls if any(
            part in url.lower() for part in ("/ftp", "/uploads", "/static", "/assets")
        )]
        for url in candidates[:8]:
            response = next((item for item in context.endpoint_responses if str(item.url) == url), None)
            if response is None or response.status_code != 200 or "text/html" not in response.headers.get("content-type", "").lower():
                continue
            body = response.text[:200_000].lower()
            title = re.search(r"<title[^>]*>\s*(?:index of|directory listing|listing of)\b", body)
            signature = any(marker in body for marker in ("index of /", "directory listing for", "parent directory"))
            links = len(re.findall(r"<a\b[^>]+href=", body))
            if title or (signature and links >= 2):
                findings.append(self.create_finding(
                    url=url,
                    evidence=f"Endpoint returns an index page with {links} links (HTTP 200).",
                    response_status=response.status_code,
                ))
        return findings


class SensitiveEndpointRule(BaseRule):
    def __init__(self) -> None:
        super().__init__(
            "public-sensitive-endpoint", Severity.HIGH, Category.INFORMATION_DISCLOSURE,
            "Public Sensitive Service Endpoint",
            "A likely operational or administrative endpoint returns recognizable data without authentication.",
            _remediation("Require authentication and network restrictions for operational and administrative endpoints."),
            tags=["endpoint", "admin", "metrics"],
        )

    async def check(self, context: ScanContext) -> list:
        findings = []
        for response in context.endpoint_responses:
            path = response.url.path.lower()
            sensitive = any(part in path for part in ("/metrics", "/actuator", "/api-docs", "/swagger", "/rest/admin"))
            if not sensitive or response.status_code != 200:
                continue
            ctype = response.headers.get("content-type", "").lower()
            body = response.text[:100_000].lower()
            recognizable = (
                ("metrics" in path and ("# help " in body or "# type " in body))
                or ("actuator" in path and ("_links" in body or '"status"' in body or '"components"' in body))
                or ("api-docs" in path or "swagger" in path) and ("openapi" in body or '"swagger"' in body)
                or "/rest/admin" in path and ("application/json" in ctype or "application/xml" in ctype)
            )
            if not recognizable:
                continue
            finding = self.create_finding(
                url=str(response.url),
                evidence=f"Sensitive endpoint returned recognizable content (HTTP 200, {ctype or 'unknown content type'}).",
                response_status=response.status_code,
            )
            findings.append(finding)
        return findings


class ErrorDisclosureRule(BaseRule):
    SIGNATURES = (
        (re.compile(r"Traceback \(most recent call last\):| at [\w.$]+\([^\n]+:\d+\)", re.I), "stack trace"),
        (re.compile(r"SQLSTATE\[|ORA-\d{4,}|SQL syntax.*MySQL|PostgreSQL.*ERROR|sqlite3\.OperationalError", re.I), "database error details"),
        (re.compile(r"Werkzeug Debugger|Django Debug|Laravel Ignition|debug mode", re.I), "framework debug output"),
    )

    def __init__(self) -> None:
        super().__init__(
            "verbose-error-disclosure", Severity.HIGH, Category.INFORMATION_DISCLOSURE,
            "Verbose Error or Stack Trace Disclosure",
            "An error response includes framework internals or database diagnostics.",
            _remediation("Disable debug responses in production and return generic errors with a server-side correlation ID."),
            tags=["errors", "stack-trace", "database"],
        )

    async def check(self, context: ScanContext) -> list:
        findings = []
        targets = context.discovered_urls[:4] or [context.base_url]
        for target in targets:
            try:
                await context.wait_for_rate_limit()
                context.increment_request_count()
                response = await context.client.get(
                    target,
                    params={"__patchlint_invalid_probe": "%"},
                    headers={"Accept": "application/json,text/plain,*/*"},
                    follow_redirects=False,
                )
            except Exception:
                continue
            if response.status_code < 400:
                continue
            body = response.text[:200_000]
            for pattern, label in self.SIGNATURES:
                if pattern.search(body):
                    findings.append(self.create_finding(
                        url=str(response.url),
                        evidence=f"HTTP {response.status_code} error response reveals {label}; response excerpt omitted.",
                        response_status=response.status_code,
                    ))
                    break
        return findings
