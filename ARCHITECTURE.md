# rdktls Architecture

## Purpose

This document describes the current architecture of `rdktls` and the target architecture for evolving it into a Post-Quantum Cryptography Lifecycle Platform. It is a technical guide for incremental implementation.

## Current architecture (as implemented)

### High-level layout

```text
cmd/rdktls/                 CLI entrypoint
internal/app/               signal-aware context
internal/cli/               command parsing, dispatch, output
internal/config/            build/version/default constants
internal/core/              core data models, capability normalization, evidence (new)
  models/                   Asset, Endpoint, Certificate, Finding, AssessmentResult, ScanResultCompat, ToTLSScanResult, ToPQCResult
  capabilities/             Capability, NormalizedCapability, MapFromNativeEngineCapability
  evidence/                 Evidence, NewEvidence, evidence conventions
internal/security/          input validation, safe command exec, file controls, prompts
internal/tls/               TLS target/options/result/cert models
internal/pqc/               PQC options/result/capability models
internal/engines/           engine interface and registry
internal/engines/native/    Go crypto/tls engine
internal/engines/openssl/   OpenSSL CLI adapter (best effort)
internal/engines/wolfssl/   wolfSSL adapter (minimal/best effort)
internal/core/              core data models, capability normalization, evidence (new)
  models/                   Asset, Endpoint, Certificate, Finding, AssessmentResult, ScanResultCompat, ToTLSScanResult, ToPQCResult
  capabilities/             Capability, NormalizedCapability, MapFromNativeEngineCapability
  evidence/                 Evidence, NewEvidence, evidence conventions
internal/discovery/         local environment/tool detection; Inventory struct; EndpointFromBinary/FromCurlAvailability
internal/servers/           NGINX/Apache detection and read-only inspection
internal/certificates/      x509-to-model helper
internal/prompts/           confirmation prompt handling
docs/                       security/release/CI docs
.github/workflows/          CI, security, docs, release, version policy
scripts/                    documentation checks
```

### Runtime flow

1. `cmd/rdktls/main.go` creates a signal-aware context and runs `cli.App`.
2. `cli.App` parses global flags and dispatches to command handlers.
3. Command handlers validate input through `internal/security`.
4. Handlers resolve an engine from `internal/engines.Registry`.
5. Engines perform scan/certificate/PQC operations and return normalized structs (`tls.ScanResult`, `pqc.Result`).
6. Optionally, core models may be used to enrich outputs: `ToTLSScanResult` / `ToPQCResult` convert core `AssessmentResult`/`Finding` to compatibility structs; `Evidence` provides traceable metadata (method, timestamp, engine, limitations).
7. CLI renders human-readable output and exit codes.

### Current interfaces

```go
type Engine interface {
    Name() string
    Detect(ctx context.Context) (pqc.Capability, error)
    Scan(ctx context.Context, target tls.Target, opts tls.ScanOptions) (tls.ScanResult, error)
    InspectCertificate(ctx context.Context, target tls.Target, opts tls.ScanOptions) (tls.CertInfo, error)
    TestPQC(ctx context.Context, target tls.Target, opts pqc.TestOptions) (pqc.Result, error)
}
```

### Current strengths

- Simple CLI with clear command separation.
- Native engine works without external OpenSSL dependency.
- Input validation and no-shell command execution reduce common injection risks.
- Server configuration flow is guarded (dry-run, explicit output, confirmation).
- CI includes tests, race, vet, govulncheck, gosec, gitleaks, docs validation.

### Current limitations

- Models are result-oriented, not evidence/audit oriented.
- No persistent inventory, policy, plan, monitoring, or governance state.
- Engine capabilities are coarse and not fully normalized across backends.
- OpenSSL/wolfSSL adapters have limited probing and negotiated-behavior visibility.
- Assessment does not produce structured findings with remediation/blocker metadata.
- Test coverage is concentrated in cli/prompts/security; no deterministic interop harness.

## Target architecture (incremental)

The target architecture follows the lifecycle: Discover, Inventory, Assess, Plan, Migrate, Validate, Monitor, Govern. Components should be added incrementally without breaking existing CLI behavior.

### Target component map

```text
internal/core/
  models/        Asset, Endpoint, Certificate, Finding, Evidence, Assessment, Plan, Event
  capabilities/  normalized engine/backend capability model
  evidence/      evidence builder/validation
  policy/        policy schema and evaluation primitives
  audit/         audit events and records
  compatibility/ version/feature compatibility helpers

internal/discovery/     authorized asset/endpoint discovery
internal/assessment/    evidence-based readiness assessment
internal/migration/     migration planning and sequencing
internal/remediation/   controlled config generation/apply/rollback
internal/validation/    post-change and interoperability validation
internal/monitoring/    scheduled checks and drift detection
internal/governance/    ownership, exceptions, compliance, reporting

internal/engines/       engine registry and adapters (native/openssl/wolfssl/future)
internal/integrations/  infrastructure adapters (nginx/apache/haproxy/envoy/k8s/cloudflare)
internal/store/          storage interfaces and implementations (embedded first)
internal/cli/           existing CLI + new command groups
```

### Design principles

- **Core independence**: core models and evaluation logic must not depend on NGINX/Apache/OpenSSL CLI output formats.
- **Capability-driven**: never claim support without engine/runtime evidence; represent unknowns explicitly.
- **Separate concerns**: key exchange, signature/authentication, and certificate readiness are evaluated independently.
- **Evidence first**: every assessment/finding includes timestamp, target, engine, method, confidence, limitations, and raw/normalized evidence references where safe.
- **Safe operations**: remediation follows discovery, assessment, proposal, dry-run, explicit authorization, backup, validation, apply, post-verify, rollback, evidence.
- **Incremental delivery**: add smallest complete/testable increments; keep existing commands working.

### Engine abstraction (target)

The existing `engines.Engine` interface remains a compatibility baseline. Phase 1 should introduce a richer capability model, either by extending `pqc.Capability` carefully or by adding a new normalized capability struct and adapter layer.

Target capability fields (normalized):

- Engine identity: name, version, backend type, available.
- Protocols: supported TLS versions.
- Key exchange: supported groups/KEMs/hybrid groups; negotiated-group visibility.
- Signatures/certificates: supported signature algorithms, cert parsing/validation capabilities, PQC cert/signature readiness visibility.
- Operational: timeout behavior, external dependency, limitations, confidence.

Rules:

- If negotiated group cannot be observed reliably, return `Unknown`.
- Do not infer negotiated PQC from local algorithm support.
- Distinguish `supported`, `configured`, `negotiated`, and `unknown`.

### Evidence model (target)

All assessments/findings should carry:

- `id` or stable key (where persisted).
- `timestamp`.
- `target` (domain, port, SNI, scope).
- `engine` and `engineVersion`.
- `method` (native handshake, openssl s_client, config inspection, etc.).
- `confidence` (documented scale or enum).
- `limitations`.
- `result` and `evidence`.
- `recommendation` and `blockers` for findings.

Sensitive material (private keys, tokens, secrets) must never be stored in evidence.

### Storage (target)

- Start with storage interfaces in core/store boundary.
- Initial embedded implementation may be SQLite if/when persistence is needed; schema versioning required.
- Keep business logic independent from storage engine.
- Centralized DB/multi-user service is Phase 12, not an early dependency.

### Integration model (target)

Each infrastructure integration should implement explicit capabilities:

- Detect.
- Identify version.
- Inspect capabilities/config.
- Generate config.
- Validate config.
- Apply with authorization.
- Rollback.
- Post-change verify.

No integration should be exposed as supported until it has real behavior, tests, and documented limitations.

### CLI evolution

Existing commands remain functional. New command groups are added incrementally:

- `inventory`, `assess`, `plan`, `migrate`, `verify`, `monitor`, `policy`, `compliance`.

CLI should continue supporting human-readable output; structured JSON output should be added for automation when models are stable.

## Phase 1 architecture plan (prioritized)

1. **Core model package**: add normalized model types for capability/evidence/finding/assessment with compatibility adapters to current `tls.ScanResult` and `pqc.Result`. Avoid breaking existing CLI.
2. **Capability normalization layer**: define capability schema and map existing engine `Detect()` outputs into it; include unknown/limitations explicitly.
3. **Evidence metadata**: add timestamps/method/confidence/limitations to new assessment paths; keep old fields for compatibility.
4. **Deterministic tests**: unit tests for model serialization/normalization; local TLS fixture tests for native engine where possible.
5. **Documentation and status tracking**: update ROADMAP/ARCHITECTURE after each increment with truthful status.

## Architectural decisions (initial)

- **Go remains core language**: matches current repo and operational model.
- **CLI-first**: no mandatory dashboard/TUI.
- **Embedded/local first**: no centralized service required for early phases.
- **No fake functionality**: unsupported integrations remain Planned/Blocked/Not supported.
- **No em dash in Markdown**: enforced by script and CI.
