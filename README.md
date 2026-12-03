<p align="center">
  <img src="assets/rdktls-logo.png" alt="rdktls logo" width="520">
</p>

# rdktls

**Post-Quantum TLS Manager** - discovery, assessment, and automation for TLS environments with post-quantum readiness in mind.

> Objective: make post-quantum cryptography assessment and adoption accessible, automated, and reproducible.

## Highlights

- **Language**: Go
- **Distribution**: standalone binary
- **Platforms**: Linux, Windows, macOS
- **Integrations**: OpenSSL, wolfSSL, NGINX, Apache HTTP Server (best-effort/detected)
- **Protocols**: TLS 1.2 and TLS 1.3
- **PQC focus**: ML-KEM, ML-DSA, hybrid groups (capability-aware by engine/runtime)

## Security & UX Principles

- No GUI, no report generation.
- No mandatory OpenSSL dependency (native Go engine always available).
- Never modify configurations without explicit authorization.
- Every interactive answer requires confirmation `(y/n)?`.
- Direct CLI arguments supported for automation.
- Results displayed immediately after each operation.
- `Ctrl+C` cancels the current operation; in direct mode exits cleanly.

## Install / Build

```bash
# Build
make build

# Cross-platform builds
make build-all

# Run tests
make test
```

Or directly:

```bash
go build -o bin/rdktls ./cmd/rdktls
```

## Usage

```bash
rdktls --help
rdktls scan --domain example.com
rdktls scan --domain example.com --port 443
rdktls scan --domain example.com --servername example.com
rdktls scan --domain example.com --engine openssl
rdktls scan --domain example.com --engine wolfssl
rdktls pqc --domain example.com --group X25519MLKEM768
rdktls certificate --domain example.com
rdktls detect
rdktls server detect
rdktls engines
```

## Commands

| Command | Description |
|---|---|
| `scan` | Check TLS connection, version, cipher, certificate summary |
| `pqc` | Test post-quantum/hybrid group negotiation (capability-aware) |
| `certificate` | Inspect TLS certificate details |
| `detect` | Detect local TLS environment, tools, engines |
| `server` | Inspect/detect web servers (configure is guarded/dry-run by default) |
| `engines` | Inspect cryptographic engines and capabilities |
| `version` | Display version/build information |

## Global Options

| Option | Description |
|---|---|
| `-h, --help` | Show help |
| `-v, --version` | Show version |
| `-q, --quiet` | Suppress informational output |
| `-d, --debug` | Enable debug output |
| `-y, --yes` | Skip safe confirmation prompts (for automation) |

## Architecture

```text
rdktls/
├── cmd/rdktls/                 # CLI entrypoint
├── internal/
│   ├── app/                    # signal/context lifecycle
│   ├── cli/                    # commands, flags, output
│   ├── prompts/                # y/n prompts and confirmations
│   ├── discovery/              # environment detection
│   ├── tls/                    # TLS scan/types
│   ├── pqc/                    # PQC types/tests
│   ├── engines/
│   │   ├── native/             # Go crypto/tls + crypto/x509
│   │   ├── openssl/            # OpenSSL CLI adapter (best effort)
│   │   └── wolfssl/            # wolfSSL adapter (best effort)
│   ├── certificates/           # certificate helpers (extensible)
│   ├── servers/                # NGINX/Apache detection/inspection
│   ├── config/                 # build/default config
│   └── security/               # input validation, safe command exec
├── docs/
├── tests/
├── .github/workflows/
├── Makefile
├── go.mod
├── LICENSE
└── README.md
```

## Security Model

- No shell execution (`sh -c` not used). External tools run via `exec.CommandContext` with fixed args.
- Strict input validation for domain, SNI, port, group, and engine.
- Command output bounded; logs sanitized.
- TLS scan reports verification state; manual verification used to provide diagnostic details.
- Server configuration is **read-only by default**. Any apply path requires explicit authorization and safety checks.

See [docs/SECURITY.md](docs/SECURITY.md) and [docs/CI-SECURITY.md](docs/CI-SECURITY.md).

## CI/CD

GitHub Actions workflows provide:

- CI: fmt/vet/test/build matrix across OS/Go versions
- Security: govulncheck, static checks, dependency review, secret scan
- Release: semver tags, cross-platform builds, checksums, GitHub Release via `gh`

Versioning/release identity policy: use only `rsdenck` with `gh` CLI; configure Git identity locally and do not commit personal email or credentials.

## License

MIT - see [LICENSE](LICENSE).
