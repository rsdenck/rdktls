# Security Policy

## Scope

`rdktls` is a TLS assessment and PQC readiness tool. It inspects local environments and remote TLS endpoints. It must **not** become an attack vector.

## Threat Model (practical)

| Area | Risk | Mitigation |
|---|---|---|
| Command injection | Malicious domain/flag passed to external tool | Strict input validation; no shell; `exec.CommandContext` with fixed args |
| Argument injection | Inputs beginning with `-` or containing metacharacters | Reject unsafe chars; allowlist group/engine values |
| Path traversal / unsafe file writes | Server configure writing arbitrary files | Read-only by default; apply requires explicit confirmation; backup+validation+rollback required before any write feature is enabled |
| Sensitive data leakage | Debug logs exposing secrets/certs/keys | Redact/sanitize untrusted output; no secret material logging; bounded output |
| Denial of service | Large outputs, hangs, malformed certs | Command timeouts, output limits, parsing limits, context cancellation |
| Supply chain | Malicious dependencies/actions | Minimal deps, `govulncheck`, dependency review, pinned CI actions, checksums on release |
| TLS verification bypass misuse | False trust | Verification status reported explicitly; insecure modes only explicit opt-in (not default) |

## Secure Development Rules

- Validate all external input (CLI args, remote cert fields, tool output).
- Prefer Go standard library; keep dependencies minimal.
- No `sh -c`, no string-built shell commands.
- Every external command must have timeout and bounded output.
- Do not modify system/server configuration without explicit user authorization.
- Default to safe behavior; dangerous behavior requires explicit flag + confirmation.
- Treat parser failures as errors, never panics.

## Reporting Vulnerabilities

Please report security issues privately to the maintainers before public disclosure. Include reproduction steps, impact, and affected versions.

Maintainer contact: open a GitHub issue in this repository (maintainer: rsdenck).
