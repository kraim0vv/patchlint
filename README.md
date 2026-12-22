<div align="center">

<img src="assets/patchlint-wordmark.svg" alt="PatchLint" width="520" />

### Actionable web security audits for developers

PatchLint combines local source review for SQLi/XSS/authz/business-flow risks
with same-origin web checks for exposed files, weak headers and dangerous
runtime configuration, then helps developers verify focused fixes.

[![CI](https://github.com/kraim0vv/patchlint/actions/workflows/ci.yml/badge.svg)](https://github.com/kraim0vv/patchlint/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-0f172a?logo=python&logoColor=67e8f9)](https://www.python.org/)
[![Rust](https://img.shields.io/badge/Rust-core-0f172a?logo=rust&logoColor=67e8f9)](rust/patchlint-core)
[![License](https://img.shields.io/badge/license-MIT-0f172a?logo=opensourceinitiative&logoColor=67e8f9)](LICENSE)

English · [Русский](README.ru.md)

</div>

---

## Why PatchLint

Most scanners stop at a finding. PatchLint connects the finding to the next
engineering action: why it matters, what the scanner actually observed, and a
copy-ready fix for Nginx, Apache and common application stacks.

It is built for local development, staging and CI/CD. The scan is deliberately
focused on low-noise checks rather than broad, unauditable crawling.

## What it checks

| Area | Examples |
| --- | --- |
| Security headers | CSP, HSTS, clickjacking, MIME sniffing, referrer policy |
| Exposure | `.env`, `.git/HEAD`, database dumps, Docker Compose and config files |
| API surface | OpenAPI and Swagger specifications |
| Misconfiguration | Debug traces and framework error pages |
| Source review | Heuristic SQL injection, unsafe HTML sinks, missing route authorization and sensitive business flows |
| Delivery | Terminal, JSON and offline HTML reports with remediation snippets |

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\\Scripts\\activate
python -m pip install -e ".[dev]"

patchlint http://localhost:8000
```

Choose a scan profile and connect PatchLint to an AI coding agent:

```bash
patchlint --list-profiles
patchlint http://localhost:8000 --profile full-audit -f json -o patchlint-report.json
patchlint --source . --check sqli --check authz -f json -o source-review.json
```

`--source` runs local, non-executing heuristics for SQL injection, XSS sinks,
missing authorization, and sensitive business flows. AI agents should verify
each source finding against the real data flow, fix confirmed issues, add
regression tests, then run a network profile against the local app. Source
findings are review leads, not proof of exploitability.

The repository includes an Agent Skill and setup instructions for Claude Code,
Cursor, OpenCode, Antigravity, and other compatible agents. See
[`docs/ai-skill-setup.md`](docs/ai-skill-setup.md) and the root [`SKILL.md`](SKILL.md).

Save a report:

```bash
patchlint https://staging.example.com -f html -o audit.html
patchlint https://staging.example.com -f json -o audit.json
```

Use the built-in demo target:

```bash
python demo_target.py
patchlint http://127.0.0.1:8888 -f html -o demo_report.html
```

## CI/CD gate

PatchLint returns predictable exit codes:

| Code | Meaning |
| ---: | --- |
| `0` | Scan completed below the failure threshold |
| `1` | A finding reached `--fail-on` severity |
| `2` | The target could not be reached |
| `3` | Invalid command or scan configuration |

Example GitHub Actions step:

```yaml
- name: Audit staging
  run: |
    pip install patchlint
    patchlint https://staging.example.com --fail-on HIGH -f json -o patchlint.json
```

Available controls include `--headers-only`, `--min-severity HIGH`,
`--concurrency 10`, `--timeout 10`, `--insecure` for local certificates, and
`--list-rules`.

## Architecture

```text
target URL
   │
   ▼
target policy ──► baseline response ──► SPA false-positive detection
   │                       │
   └───────────────────────┴──► rule registry ──► findings
                                                   │
                         ┌─────────────────────────┼────────────────────┐
                         ▼                         ▼                    ▼
                   terminal                   JSON report          HTML report
```

The current scanner and rule ecosystem are Python-native for compatibility.
`rust/patchlint-core` is the first typed Rust layer: it owns canonical target
parsing and same-origin redirect policy. The network transport can migrate in
small, reviewable steps while the existing CLI remains stable.

## Safety boundaries

PatchLint is an authorized auditing tool. Run it only against systems you own
or have explicit permission to test. The scanner:

- accepts only HTTP and HTTPS targets;
- rejects embedded credentials in target URLs;
- does not automatically follow redirects to another origin;
- bounds timeout and concurrency values;
- writes generated reports atomically.

`--insecure` disables TLS certificate verification and is intended for local
development only. Read the full [security policy](SECURITY.md) before using
PatchLint in a shared or production environment.

## Development

```bash
pip install -e ".[dev]"
python -m pytest -q

cd rust/patchlint-core
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

Rules are small, composable classes. See `patchlint/rules/base.py` and the
existing rules for the extension contract.

## Project map

```text
patchlint/
├── patchlint/              # Python CLI, engine, rules and reporters
├── rust/patchlint-core/    # Typed Rust security primitives
├── tests/                  # Rule, engine and CLI tests
├── assets/                 # Project mark and wordmark
├── demo_target.py          # Local intentionally vulnerable target
├── SECURITY.md
└── pyproject.toml
```

## License

MIT. See [LICENSE](LICENSE).
