"""High confidence secret patterns in publicly served JavaScript bundles."""

from __future__ import annotations

import re

from patchlint.models import Category, Remediation, RemediationExample, Severity
from patchlint.rules.base import BaseRule, ScanContext


class ClientSecretRule(BaseRule):
    def __init__(self) -> None:
        super().__init__(
            "client-side-secret-exposure", Severity.CRITICAL,
            Category.INFORMATION_DISCLOSURE, "Potential Secret in Client-Side JavaScript",
            "A high-confidence credential pattern appears in a publicly served JavaScript bundle.",
            Remediation(
                "Revoke and rotate the exposed credential, then move secret operations to a trusted server.",
                [RemediationExample("General", "text", "# Rotate the exposed key immediately; remove it from client bundles and source history.")],
                ["https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password"],
            ),
            tags=["javascript", "secret", "credential"],
        )
        self.patterns = (
            (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
            (re.compile(r"\bsk_live_[0-9a-zA-Z]{16,}\b"), "Stripe live secret key"),
            (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "private key material"),
            (re.compile(r"(?i)\b(?:jwt|token|secret|password)\s*[:=]\s*['\"]([^'\"]{24,})['\"]"), "hard-coded secret-like value"),
        )

    async def check(self, context: ScanContext) -> list:
        findings = []
        seen: set[tuple[str, str]] = set()
        for url, body in context.javascript_bodies:
            for pattern, label in self.patterns:
                match = pattern.search(body)
                if not match or (url, label) in seen:
                    continue
                seen.add((url, label))
                # Do not place the credential itself in evidence or reports.
                findings.append(self.create_finding(
                    url=url,
                    evidence=f"JavaScript bundle matches high-confidence pattern: {label}; value redacted.",
                    response_status=200,
                ))
        return findings
