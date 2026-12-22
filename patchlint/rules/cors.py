"""Cross-Origin Resource Sharing security checks."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx

from patchlint.models import Category, Finding, Remediation, RemediationExample, Severity
from patchlint.rules.base import HeaderRule


class PermissiveCORSRule(HeaderRule):
    """Detect wildcard or otherwise unsafe CORS response policies."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="permissive-cors-policy",
            severity=Severity.MEDIUM,
            category=Category.MISCONFIGURATION,
            title="Permissive CORS Policy",
            description=(
                "The response permits cross-origin reads too broadly. A wildcard policy with "
                "credentials can expose authenticated data to untrusted websites."
            ),
            remediation=Remediation(
                guidance="Allow only the exact trusted origins required by the application and avoid credentials with '*'.",
                examples=[
                    RemediationExample("Nginx", "nginx", "add_header Access-Control-Allow-Origin https://app.example.com always;\nadd_header Access-Control-Allow-Credentials true always;"),
                    RemediationExample("Caddy", "caddy", "header Access-Control-Allow-Origin https://app.example.com\nheader Access-Control-Allow-Credentials true"),
                    RemediationExample("Apache", "apache", "Header always set Access-Control-Allow-Origin \"https://app.example.com\"\nHeader always set Access-Control-Allow-Credentials \"true\""),
                    RemediationExample("FastAPI", "python", "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)"),
                    RemediationExample("Express", "javascript", "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));"),
                ],
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
            ),
            target_header="access-control-allow-origin",
            tags=["cors", "cross-origin"],
        )

    def evaluate_headers(
        self, headers: httpx.Headers, response: httpx.Response
    ) -> tuple[bool, str]:
        origin = headers.get("access-control-allow-origin", "").strip()
        credentials = headers.get("access-control-allow-credentials", "").strip().lower()
        if origin == "*" and credentials == "true":
            return True, "Access-Control-Allow-Origin is '*' while credentials are enabled (invalid browser policy; verify actual credentialed access)."
        if origin == "*":
            return False, ""
        if origin.lower() == "null":
            return True, "Access-Control-Allow-Origin permits the opaque 'null' origin."
        return False, ""

    async def check(self, context) -> list[Finding]:
        findings = await super().check(context)
        urls = context.discovered_urls or [context.base_url]
        api_urls = [
            url for url in urls
            if any(part in url.lower() for part in ("/api", "/rest", "/graphql", "/actuator", "/metrics"))
        ]
        urls = api_urls or [context.base_url]
        probe_origin = f"https://patchlint-untrusted.invalid"
        for url in urls[:8]:
            try:
                await context.wait_for_rate_limit()
                context.increment_request_count()
                response = await context.client.options(
                    url,
                    headers={
                        "Origin": probe_origin,
                        "Access-Control-Request-Method": "GET",
                        "Access-Control-Request-Headers": "authorization,content-type",
                    },
                    follow_redirects=False,
                )
            except Exception:
                continue
            allowed = response.headers.get("access-control-allow-origin", "").strip()
            credentials = response.headers.get("access-control-allow-credentials", "").strip().lower()
            if allowed == probe_origin and credentials == "true":
                finding = self.create_finding(
                    url=url,
                    evidence=(
                        f"CORS preflight reflected untrusted Origin {probe_origin!r} and enabled credentials "
                        f"(HTTP {response.status_code}); authenticated cross-origin reads may be possible."
                    ),
                    response_status=response.status_code,
                )
                finding.severity = Severity.HIGH
                findings.append(finding)
            elif allowed == probe_origin:
                finding = self.create_finding(
                    url=url,
                    evidence=f"CORS preflight reflects arbitrary Origin {probe_origin!r} without credentials.",
                    response_status=response.status_code,
                )
                finding.severity = Severity.LOW
                findings.append(finding)
        return findings


CorsRule = PermissiveCORSRule
