# Changelog

All notable changes to this project will be documented in this file.

## [rdktls_beta_001] - 2026-12-03

### Added
- Initial `rdktls` CLI with commands: `scan`, `pqc`, `certificate`, `detect`, `server`, `engines`, `version`, `help`.
- Native Go TLS engine using `crypto/tls` and `crypto/x509`.
- OpenSSL and wolfSSL engine adapters (best effort, capability-aware).
- TLS scan, certificate inspection, and PQC/hybrid group negotiation tests.
- Environment and web server detection (NGINX/Apache), read-only inspection, guarded managed snippet generation.
- Security controls: strict input validation, no shell execution, command timeouts, bounded output, explicit confirmation for sensitive actions.
- Documentation: README, SECURITY, CI security scope, releasing guide.
- GitHub Actions workflows: CI, security, docs, release.

### Security
- Manual certificate verification path is explicitly documented and annotated for diagnostic scans.
- No personal emails or credentials committed to repository files.
- CI includes `gofmt`, `go vet`, tests, race detector, `govulncheck`, `gosec`, and documentation checks.
