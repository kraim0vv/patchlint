# Security policy

## Scope

PatchLint is an authorized security auditing tool. Run it only against systems
you own or have explicit permission to test. PatchLint does not make a target
safe and does not replace a full penetration test or code review.

The scanner is designed to reduce accidental exposure while it runs:

- only `http://` and `https://` targets are accepted;
- target URLs cannot contain embedded credentials;
- redirects are not followed automatically across origins;
- request concurrency and timeouts are bounded;
- generated reports are written atomically.

`--insecure` disables TLS certificate verification and should be limited to
local development targets.

## Reporting a vulnerability in PatchLint

Please do not open a public issue for an exploitable vulnerability. Send a
private report through GitHub's Security Advisories for this repository and
include:

1. the affected version or commit;
2. reproduction steps or a minimal proof of concept;
3. impact and any required configuration;
4. a suggested fix, if available.

We will acknowledge reports as soon as practical and coordinate disclosure
with the reporter.
