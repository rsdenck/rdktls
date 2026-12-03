# CI Security Scope

This document defines the security scope for `rdktls` GitHub Actions CI/CD.

## Objectives

- Prevent CI from becoming a supply-chain or code-execution attack vector.
- Detect vulnerabilities in code, dependencies, and workflows.
- Ensure releases are reproducible, auditable, and minimally privileged.

## CI Scope

### In Scope

- Source code in this repository (Go packages, scripts, Makefile, docs).
- GitHub Actions workflows under `.github/workflows/`.
- Dependencies declared in `go.mod` / `go.sum`.
- Build/release artifacts produced by CI.
- Repository secrets and GitHub token permissions.

### Out of Scope

- End-user infrastructure where `rdktls` runs.
- Third-party services scanned by users with `rdktls`.
- Vulnerabilities in external OpenSSL/wolfSSL/NGINX/Apache installations outside this repo.

## Required Controls

### Permissions

- Default workflow permission: `contents: read`.
- Release workflow may elevate to `contents: write` only for publishing artifacts.
- Do not use `permissions: write-all`.
- Set `persist-credentials: false` where possible.

### Action Supply Chain

- Pin third-party actions to immutable SHAs (recommended) or at minimum trusted version tags reviewed by maintainers.
- Avoid untrusted actions; prefer official GitHub actions.
- Use Dependabot/periodic review for action updates.

### Code & Dependency Scanning

- `gofmt` formatting check.
- `go vet` static analysis.
- `go test ./...` on supported Go versions and OS matrix.
- `govulncheck ./...` for Go vulnerabilities.
- Optional/additive: CodeQL, golangci-lint, gosec, secret scanning.

### Build Integrity

- Cross-platform build matrix (Linux/Windows/macOS, amd64/arm64 where supported).
- Release artifacts include SHA256 checksums.
- Semver tags only (`vX.Y.Z`).
- Release performed via `gh` CLI.

### Secret Handling

- No secrets in logs.
- No secrets committed to repo.
- Use GitHub Secrets only when required; prefer `GITHUB_TOKEN` with least privilege.

### PR / Untrusted Input

- `pull_request` workflows must not expose write secrets to untrusted forks.
- Dangerous steps (release, deploy) only on trusted refs/tags.
- Validate inputs and avoid shell interpolation of PR metadata.

## Versioning & Identity Policy

- Git identity for versioning/release operations: **only** `rsdenck`. Configure Git identity locally; do not commit personal email or credentials.
- GitHub operations use `gh` CLI.
- Tag format: `vMAJOR.MINOR.PATCH`.

## Incident Response

- Revoke/rotate compromised tokens.
- Yank or patch vulnerable releases.
- Publish advisory with affected versions, impact, and remediation.
