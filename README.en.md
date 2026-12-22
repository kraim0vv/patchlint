# PatchLint

PatchLint is an actionable web security auditor for local development,
staging and CI/CD. It checks security headers, exposed files, API schemas and
debug traces, then produces evidence and remediation snippets.

The main documentation is in [README.md](README.md). The project is available
under the MIT license. Read [SECURITY.md](SECURITY.md) before scanning shared
or production systems.

```bash
python -m pip install patchlint
patchlint https://staging.example.com --fail-on HIGH -f json -o audit.json
```

PatchLint accepts only HTTP(S) targets, rejects embedded credentials, bounds
network concurrency and timeout values, and does not follow redirects across
origins. The Rust security core lives in [rust/patchlint-core](rust/patchlint-core).
