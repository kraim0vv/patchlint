"""Content-Security-Policy quality checks beyond a missing-header check."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx

from patchlint.models import Category, Remediation, RemediationExample, Severity
from patchlint.rules.base import HeaderRule


class WeakCSPRule(HeaderRule):
    """Detect dangerous CSP directives in an otherwise present policy."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="weak-csp-policy",
            severity=Severity.HIGH,
            category=Category.SECURITY_HEADERS,
            title="Weak Content-Security-Policy",
            description="The Content-Security-Policy contains directives that substantially reduce XSS protection.",
            remediation=Remediation(
                guidance="Remove unsafe-eval and broad wildcards; use nonces or hashes for unavoidable inline scripts.",
                examples=[
                    RemediationExample("Nginx", "nginx", "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\" always;"),
                    RemediationExample("Caddy", "caddy", "header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\""),
                    RemediationExample("Apache", "apache", "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'\""),
                    RemediationExample("FastAPI", "python", "response.headers['Content-Security-Policy'] = \"default-src 'self'; script-src 'self'; object-src 'none'\""),
                    RemediationExample("Express", "javascript", "app.use(helmet.contentSecurityPolicy({ directives: { defaultSrc: [\"'self'\"], objectSrc: [\"'none'\"] } }));"),
                ],
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
            ),
            target_header="content-security-policy",
            tags=["headers", "csp", "xss"],
        )

    def evaluate_headers(
        self, headers: httpx.Headers, response: httpx.Response
    ) -> tuple[bool, str]:
        policy = headers.get("content-security-policy", "")
        if not policy:
            return False, ""  # MissingCSPRule owns the missing-header finding.
        lowered = policy.lower()
        problems: list[str] = []
        if "unsafe-eval" in lowered:
            problems.append("'unsafe-eval'")
        if "script-src *" in lowered or "default-src *" in lowered:
            problems.append("wildcard script/default source")
        if problems:
            return True, "CSP contains weak directives: " + ", ".join(problems)
        return False, ""


CSPRule = WeakCSPRule
