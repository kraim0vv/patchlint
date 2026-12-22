"""Cookie security checks."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import httpx

from patchlint.models import Category, Remediation, RemediationExample, Severity
from patchlint.rules.base import HeaderRule


class CookieSecurityRule(HeaderRule):
    """Check that cookies set by the application have defensive attributes."""

    def __init__(self) -> None:
        super().__init__(
            rule_id="insecure-cookie-attributes",
            severity=Severity.MEDIUM,
            category=Category.MISCONFIGURATION,
            title="Insecure Cookie Attributes",
            description=(
                "One or more cookies are missing Secure, HttpOnly, or SameSite attributes. "
                "Such cookies are easier to steal through XSS, send over plaintext HTTP, or "
                "abuse in cross-site request forgery attacks."
            ),
            remediation=Remediation(
                guidance="Set Secure, HttpOnly, and SameSite=Lax (or Strict) on session cookies.",
                examples=[
                    RemediationExample("Nginx", "nginx", "# Prefer setting these in the application; proxy_cookie_flags ~ secure httponly samesite=lax;"),
                    RemediationExample("Caddy", "caddy", "header Set-Cookie * \"Secure; HttpOnly; SameSite=Lax\""),
                    RemediationExample("FastAPI", "python", "response.set_cookie('session', value, secure=True, httponly=True, samesite='lax')"),
                    RemediationExample("Express", "javascript", "res.cookie('session', value, { secure: true, httpOnly: true, sameSite: 'lax' });"),
                ],
                references=["https://owasp.org/www-community/controls/SecureCookieAttribute"],
            ),
            target_header="set-cookie",
            tags=["cookies", "session", "csrf"],
        )

    def evaluate_headers(
        self, headers: httpx.Headers, response: httpx.Response
    ) -> tuple[bool, str]:
        cookies = headers.get_list("set-cookie")
        problems: list[str] = []
        for raw_cookie in cookies:
            parts = [part.strip() for part in raw_cookie.split(";")]
            if not parts or "=" not in parts[0]:
                continue
            name = parts[0].split("=", 1)[0].strip() or "unnamed"
            attributes = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in attributes]
            same_site_none = any(part.lower() == "samesite=none" for part in parts[1:])
            if same_site_none and "secure" not in attributes:
                missing.append("Secure (required with SameSite=None)")
            if missing:
                problems.append(f"{name}: missing {', '.join(missing)}")
        if problems:
            return True, "Cookie attribute issues: " + "; ".join(problems)
        return False, ""


# Friendly names retained for callers that prefer the shorter rule name.
InsecureCookieRule = CookieSecurityRule
