<p align="center">
  <img src="assets/rdktls-logo.png" alt="rdktls logo" width="520">
</p>

# rdktls

**Post-Quantum TLS Manager** - discovery, assessment, and automation for TLS environments with post-quantum readiness in mind.

## Description

`rdktls` is a Go CLI for inspecting TLS endpoints, checking certificate details, detecting local TLS/web server environments, and evaluating post-quantum/hybrid TLS capabilities based on available engines and runtime support.

## Objectives

- Make post-quantum TLS assessment accessible and reproducible.
- Provide capability-aware diagnostics instead of unsupported claims.
- Keep operation safe by default: no shell execution, no silent configuration changes.

## Features effectively implemented

- `scan`: TLS connection scan (version, cipher, ALPN, cert summary, verification status).
- `pqc`: PQC/hybrid group negotiation test (capability-aware by engine/runtime).
- `certificate`: certificate inspection (subject, issuer, validity, SAN, signature/public key algorithms, chain).
- `detect`: local environment detection (OS, arch, Go, tools, engines).
- `server detect|inspect|configure`: NGINX/Apache detection and read-only inspection; `configure` generates a managed snippet and only writes to an explicit `--output` path after confirmation.
- `engines`: engine availability/capability inspection.
- `version` and global options: `-h`, `-v`, `-q`, `-d`, `-y`.

## Requirements

- Go 1.26+ for building from source (see `go.mod`).
- Optional external tools detected at runtime: `openssl`, `curl`, `nginx`, `apache2/httpd`.
- No mandatory OpenSSL dependency; native Go engine is always available.

## Installation

### Build from source

```bash
git clone https://github.com/rsdenck/rdktls.git
cd rdktls
make build
./bin/rdktls --help
```

### Go install/build

```bash
go build -o rdktls ./cmd/rdktls
```

## Build

```bash
make build
make build-all
```

Cross-platform artifacts can be built for Linux, macOS, and Windows (amd64/arm64) using the Makefile or release workflow.

## CLI usage

```bash
rdktls --help
rdktls scan --domain example.com
rdktls scan --domain example.com --port 443 --servername example.com
rdktls scan --domain example.com --engine openssl
rdktls pqc --domain example.com --group X25519MLKEM768
rdktls certificate --domain example.com
rdktls detect
rdktls server detect
rdktls server inspect --type nginx
rdktls server configure --type nginx --apply --yes --output /tmp/rdktls-nginx.conf
rdktls engines
```

## Cryptographic engines

| Engine | Type | Status |
|---|---|---|
| `native` | Go `crypto/tls`, `crypto/x509` | Implemented, always available |
| `openssl` | OpenSSL CLI adapter | Best effort, depends on local OpenSSL build/capabilities |
| `wolfssl` | wolfSSL adapter | Best effort, limited in current build; reports availability/capability clearly |

## Post-quantum resources

- The project is capability-aware: it reports what the selected engine/runtime supports.
- PQC/hybrid group testing depends on the target, engine, and local/runtime crypto capabilities.
- The tool does not claim a server is post-quantum unless the negotiated/tested capability is confirmed by the engine result.

## Tests

```bash
go test ./...
go test -race ./...
go vet ./...
gofmt -l .
./scripts/check-docs.sh
```

## CI/CD

GitHub Actions workflows:
- `CI`: format, vet, tests, race, build, govulncheck, docs check, cross-platform build matrix.
- `Security`: govulncheck, gosec, gitleaks, dependency review.
- `Docs`: Markdown/em dash validation, logo/link checks, command consistency.
- `Release`: essential checks, cross-platform artifacts, SHA256 checksums, GitHub release publishing.

## Supported platforms

Build targets validated by CI matrix/workflow configuration:
- Linux (amd64, arm64)
- macOS (amd64, arm64)
- Windows (amd64, arm64)

Actual runtime capabilities for external engines depend on installed local tools/libraries.

## Security

- No shell command execution; external tools run via `exec.CommandContext` with argument arrays.
- Strict input validation for domain, SNI, port, group, and engine.
- No silent configuration mutation; server configuration writes require explicit output path and confirmation.
- No credentials or personal emails committed to repository files.
- See [docs/SECURITY.md](docs/SECURITY.md) and [docs/CI-SECURITY.md](docs/CI-SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
