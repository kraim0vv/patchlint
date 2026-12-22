"""HTTP method exposure checks."""

from __future__ import annotations

from patchlint.models import Category, Remediation, RemediationExample, Severity
from patchlint.rules.base import BaseRule, ScanContext


class DangerousMethodsRule(BaseRule):
    """Inspect OPTIONS metadata for methods that should not be public."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="dangerous-http-methods",
            severity=Severity.HIGH,
            category=Category.MISCONFIGURATION,
            title="Dangerous HTTP Methods Enabled",
            description="The server advertises TRACE or state-changing methods at the public target.",
            remediation=Remediation(
                guidance="Disable TRACE and expose PUT, PATCH, or DELETE only on authenticated API routes.",
                examples=[
                    RemediationExample("Nginx", "nginx", "if ($request_method = TRACE) { return 405; }\nlimit_except GET HEAD OPTIONS { allow 127.0.0.1; deny all; }"),
                    RemediationExample("Caddy", "caddy", "@trace method TRACE\nrespond @trace 405"),
                    RemediationExample("Apache", "apache", "TraceEnable Off\n<LimitExcept GET HEAD OPTIONS>\n    Require all denied\n</LimitExcept>"),
                    RemediationExample("FastAPI", "python", "# Do not add mutating routes without authentication and authorization checks."),
                    RemediationExample("Express", "javascript", "app.use((req, res, next) => req.method === 'TRACE' ? res.sendStatus(405) : next());"),
                ],
                references=["https://owasp.org/www-community/attacks/HTTP_Method_Override"],
            ),
            tags=["methods", "trace", "access-control"],
        )

    async def check(self, context: ScanContext) -> list:
        targets = context.discovered_urls or [context.base_url.rstrip("/") + "/"]
        findings = []
        for target_url in targets[:8]:
            try:
                await context.wait_for_rate_limit()
                context.increment_request_count()
                response = await context.client.options(target_url, follow_redirects=False)
            except Exception:
                continue
            if response.status_code < 200 or response.status_code >= 400:
                continue
            allow = response.headers.get("allow", "")
            methods = {method.strip().upper() for method in allow.split(",") if method.strip()}
            dangerous = sorted(methods.intersection({"TRACE", "PUT", "PATCH", "DELETE", "CONNECT"}))
            if not dangerous:
                continue
            severity = Severity.CRITICAL if "TRACE" in dangerous or "CONNECT" in dangerous else Severity.HIGH
            finding = self.create_finding(
                url=target_url,
                evidence=f"OPTIONS advertises dangerous methods: {', '.join(dangerous)} (Allow: {allow}).",
                response_status=response.status_code,
            )
            finding.severity = severity
            findings.append(finding)
        return findings


MethodsRule = DangerousMethodsRule
HTTPMethodsRule = DangerousMethodsRule
