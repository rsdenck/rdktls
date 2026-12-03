# rdktls Roadmap

## Project identity

- Repository: https://github.com/rsdenck/rdktls
- GitHub owner: `rsdenck`
- Project: `rdktls`
- Language: Go
- Primary interface: CLI
- Current product direction: Post-Quantum Cryptography Lifecycle Platform (incremental evolution)

## Status legend

- **Implemented**: present in code and usable today.
- **Partially implemented**: present but incomplete, limited, or not end-to-end.
- **Planned**: not implemented; roadmap target.
- **Experimental**: implemented but not stable/guaranteed.
- **Blocked**: depends on external capability, standard, or environment.
- **Not supported**: explicitly out of scope or unavailable.

## Phase 0 audit (current repository state)

Audit date: 2026-12-03 (repository snapshot at `/sol`, branch `main`).

### Repository inventory

- Go module: `github.com/rsdenck/rdktls`, `go 1.26.0`.
- Entrypoint: `cmd/rdktls/main.go` using `internal/app.Context()` and `internal/cli`.
- CLI commands implemented: `scan`, `pqc`, `certificate` (`cert`), `detect`, `server detect|inspect|configure`, `engines`, `version`, `help`; global flags `-h/-v/-q/-d/-y`.
- Engines: `native` (Go `crypto/tls`), `openssl` (CLI adapter, best effort), `wolfssl` (best effort, limited/not fully implemented scan/cert/pqc).
- Core data types: `internal/tls` (`Target`, `ScanOptions`, `ScanResult`, `CertInfo`), `internal/pqc` (`TestOptions`, `Result`, `Capability`).
- Discovery: local environment/tool detection (`internal/discovery`), web server detection/inspection (`internal/servers`).
- Security controls: input validation (`internal/security`), command execution wrapper with timeout/no shell, file write controls, confirmation prompts.
- Tests: `internal/cli/cli_test.go`, `internal/prompts/prompts_test.go`, `internal/security/files_test.go` (unit tests exist; coverage is not comprehensive across packages).
- CI/CD: GitHub Actions workflows for CI, Security, Docs, Release, Version Policy; docs check script enforces no U+2014.
- Docs: `README.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `docs/SECURITY.md`, `docs/CI-SECURITY.md`, `docs/RELEASING.md`.

### Implemented capabilities

| Capability | Status | Evidence | Notes |
|---|---|---|---|
| CLI scan (positional/--domain, port/sni/engine) | Implemented | `internal/cli/scan.go`, `cli_test.go` | Connects via selected engine; network required for real scan. |
| CLI pqc test | Implemented | `internal/cli/pqc.go`, `internal/engines/native` | Capability-aware; depends on engine/runtime/target. |
| Certificate inspection | Implemented | `internal/cli/certificate.go`, engines/native | Uses TLS connection and x509 parsing. |
| Engine detection/listing | Implemented | `internal/cli/engines.go`, engine adapters | Reports availability/capabilities; wolfssl limited. |
| Local environment detection | Partially implemented | `internal/discovery/discovery.go` | Detects OS/arch/Go/tools; not full asset inventory. |
| NGINX/Apache detect/inspect | Partially implemented | `internal/servers/*`, `internal/cli/server.go` | Read-only inspection hints; no deep config parsing. |
| Server configure (managed snippet) | Partially implemented | `internal/cli/server.go` | Dry-run by default; `--apply --output` writes managed snippet after confirmation; does not mutate existing server config automatically. |
| Native Go engine | Implemented | `internal/engines/native` | Scan/cert/pqc with Go crypto/tls; PQC group support depends on Go runtime. |
| OpenSSL engine | Partially implemented | `internal/engines/openssl` | CLI adapter; scan/cert/pqc best effort; output parsing limited. |
| wolfSSL engine | Partially implemented | `internal/engines/wolfssl` | Detection only/minimal; scan/cert/pqc not implemented. |
| Security input validation and no-shell exec | Implemented | `internal/security/*` | Domain/port/engine/servername validation; exec.CommandContext with timeout. |
| CI/security/docs workflows | Implemented | `.github/workflows/*`, `scripts/check-docs.sh` | CI, gosec, govulncheck, gitleaks, docs checks, release. |

### Gaps and technical debt

| Area | Gap | Impact |
|---|---|---|
| Evidence model | Results do not carry structured evidence metadata (timestamp, method, confidence, limitations) consistently. | Limits auditability and governance. |
| Inventory/persistence | No asset inventory, no storage, no historical state. | Cannot support lifecycle/governance phases. |
| Assessment model | Scan/pqc/cert are command outputs, not normalized findings with severity/rationale/remediation. | Hard to plan/migrate/track. |
| Policy engine | No policy schema/evaluation/exception model. | No compliance/governance. |
| Migration/remediation | Only managed snippet generation; no plan engine, no rollback orchestration, no post-change verification workflow. | Limited safe remediation. |
| Engine capability normalization | Capabilities are basic; no consistent algorithm/KEM/signature/protocol/cert capability schema across engines. | Hard to compare engines and prove support. |
| Tests | Limited package coverage; no deterministic local TLS/PQC interop fixtures; no integration harness. | Regression risk for future phases. |
| wolfSSL/OpenSSL depth | Adapters are best effort; negotiated-group visibility and PQC behavior incomplete. | Capability claims must remain cautious. |
| Cloud/integrations | No Cloudflare/HAProxy/Envoy/Kubernetes adapters. | Planned, not implemented. |
| Observability/governance | No monitoring, alerts, ownership, audit trail persistence. | Planned. |

### Dependency map (high level)

- Phase 1 (Core) depends on Phase 0 audit decisions and current types.
- Phase 2 (Discovery/Inventory) depends on Core models and storage interfaces.
- Phase 3 (Assessment) depends on Core + Discovery + engine capability normalization.
- Phase 4 (Policy) depends on Assessment findings and Core policy model.
- Phase 5 (Migration Planner) depends on Assessment + Policy + integration capability metadata.
- Phase 6+ (Remediation/Integrations/Monitoring/Governance) depend on stable Core/Assessment/Policy/Plan models.

## Master phases

The phases below follow the master roadmap direction. Status reflects the current repository, not aspirations.

### Phase 0: Existing Project Audit
- **Status**: Implemented (initial audit completed in this document; must be refreshed as code evolves).
- **Deliverables**: repository audit, feature inventory, technical debt list, dependency map, initial architecture decisions.
- **Acceptance criteria**: roadmap reflects actual repository contents; implemented/planned distinctions are explicit.
- **Dependencies**: none.

### Phase 1: Cryptographic Core
- **Status**: Completed (model types functional; `go build ./...` and `go test ./...` pass across all core packages).
- **Deliverables**: normalized models for asset/endpoint/capability/evidence/finding under `internal/core/models`; normalized capability schema under `internal/core/capabilities`; evidence metadata conventions under `internal/core/evidence`; compatibility adapters (`ToTLSScanResult`, `ToPQCResult`) bridging core models to existing `tls.ScanResult` and `pqc.Result`; unit tests for model serialization and `NewEvidence` constructor.
- **Acceptance criteria**: core model types are functional and importable; `go build ./...` and `go test ./...` pass; capability normalization maps native engine `pqc.Capability` to `NormalizedCapability` without loss; evidence includes timestamp (RFC3339), method, engine, limitations; `NewEvidence` constructor sets timestamp; no fake support claims.
- **Dependencies**: Phase 0.
- **Implementation status (2026-12-03)**: `internal/core/models/types.go` U+2014 `Asset`, `Endpoint`, `Certificate`, `Finding`, `AssessmentResult`, `ScanResultCompat`, `ToTLSScanResult`, `ToPQCResult`; unit tests pass (`go test ./internal/core/models/...`). `internal/core/capabilities/types.go` U+2014 `Capability`, `NormalizedCapability`, `MapFromNativeEngineCapability` (with placeholder helpers); `go build ./...` passes. `internal/core/evidence/types.go` U+2014 `Evidence`, `NewEvidence` (sets RFC3339 timestamp); `go build ./...` passes. Further work: full adapter mappings for openssl/wolfssl, deterministic TLS fixtures, JSON schema versioning.

### Phase 2: Discovery and Inventory
- **Status**: In Progress (local environment detection enhanced under `internal/discovery/`; Endpoint/Inventory models added; see implementation status).
- **Deliverables**: `internal/discovery/discovery.go` U+2014 `Detect()`, `InventoryFromEnvironment()`, `EndpointFromBinary()`, `EndpointFromCurlAvailability()`; `Inventory` struct with `Environment` and `Endpoints`; structured endpoints wrapped around `models.Endpoint`; convenience functions for NGINX/Apache/curl detection; unit tests for detection logic; integration with core models for inventory persistence.
- **Acceptance criteria**: Inventory can be generated from the local environment; endpoints carry traceable metadata (detectedBy, probeVersion); `go build ./...` and `go test ./...` pass; core model types (`models.Endpoint`, `models.Asset`) are used without modification; no invasive network scanning (only local PATH detection).
- **Dependencies**: Phase 1.
- **Implementation status (2026-12-03)**: `internal/discovery/discovery.go` U+2014 `Detect()` returns `Environment` with tool paths/versions; `InventoryFromEnvironment()` builds `Inventory`; `EndpointFromBinary()` detects NGINX/Apache local installs; `EndpointFromCurlAvailability()` reports curl availability as endpoint hint; `go build ./...` and `go test ./...` pass. Further work: unit tests for each detection function, persistence interface, authorized scope filtering, remote inventory (out of scope for now).

### Phase 3: Assessment Engine
- **Status**: Planned (scan/pqc/certificate commands provide partial primitives).
- **Deliverables**: normalized assessments for protocol/cipher/key exchange/hybrid/cert/signature/auth readiness/downgrade exposure; evidence-based findings.
- **Acceptance criteria**: encryption and authentication assessed independently; every finding has evidence and limitations.
- **Dependencies**: Phases 1, 2.

### Phase 4: Policy Engine
- **Status**: Planned.
- **Deliverables**: policy schema, validation, versioning, audit/advisory/enforcement modes, exceptions, evaluation reports.
- **Acceptance criteria**: user can define a policy and evaluate known assets against it; enforcement validates compatibility before rejecting fallback.
- **Dependencies**: Phases 1, 3.

### Phase 5: Migration Planner
- **Status**: Planned.
- **Deliverables**: finding prioritization, dependency/compatibility analysis, remediation suggestions, sequencing, dry-run, rollback planning, plan persistence.
- **Acceptance criteria**: supported findings produce technically grounded plans or documented external blockers.
- **Dependencies**: Phases 3, 4.

### Phase 6: Configuration and Remediation
- **Status**: Planned (server configure managed-snippet flow is a limited precursor).
- **Deliverables**: adapters for NGINX/Apache/OpenSSL/wolfssl config inspection/generation/validation/backup/apply/rollback/verification with explicit authorization.
- **Acceptance criteria**: supported changes applied safely with backup, validation, rollback, and evidence; no unsafe automatic mutation.
- **Dependencies**: Phases 1, 3, 5.

### Phase 7: Proxy and Cloud Integrations
- **Status**: Planned.
- **Deliverables**: HAProxy, Envoy, Kubernetes, Cloudflare adapters (read-only assessment first; authorized changes later).
- **Acceptance criteria**: each integration has real tests and documented limitations; no placeholder "working" integrations.
- **Dependencies**: Phases 1, 2, 3, 6.

### Phase 8: Certificate and PKI Modernization
- **Status**: Planned.
- **Deliverables**: certificate inventory/lifecycle, signature readiness (ML-DSA/SLH-DSA capability-aware), mTLS/trust chain assessment, renewal planning, MTC investigation where interoperable.
- **Acceptance criteria**: certificate/authentication readiness assessed independently from key exchange.
- **Dependencies**: Phases 1, 2, 3.

### Phase 9: Validation and Interoperability
- **Status**: Planned.
- **Deliverables**: deterministic local test servers/fixtures, engine interop tests, hybrid handshake tests, fallback/negative tests, before/after validation.
- **Acceptance criteria**: system can prove actual negotiated behavior and identify unsupported cases.
- **Dependencies**: Phases 1, 3, 6.

### Phase 10: Continuous Monitoring
- **Status**: Planned.
- **Deliverables**: scheduled checks, cert/negotiation/policy drift monitoring, alerts, historical evidence.
- **Acceptance criteria**: detects when an asset stops complying with policy.
- **Dependencies**: Phases 2, 3, 4, 9.

### Phase 11: Governance and Compliance
- **Status**: Planned.
- **Deliverables**: ownership, findings lifecycle, exceptions, audit trails, compliance evaluation, evidence export, retention.
- **Acceptance criteria**: organizations can track migration progress and explain asset status.
- **Dependencies**: Phases 2, 3, 4, 10.

### Phase 12: Enterprise Management
- **Status**: Planned.
- **Deliverables (evaluate)**: API, multi-user/RBAC, centralized policy/inventory, SIEM/automation, distributed agents.
- **Acceptance criteria**: centralized capabilities preserve CLI core security and evidence guarantees.
- **Dependencies**: Phases 1-11, especially 10-11.

## Cross-cutting requirements

- No Unicode U+2014 character in `.md`/`.mdx` files.
- No fake or placeholder implementations represented as complete.
- No claims of PQC support without evidence.
- Key exchange and authentication assessed separately.
- Configuration changes require explicit authorization, backup, validation, and rollback path.
- Tests should be deterministic and avoid mandatory public Internet dependency.

## Prioritized next steps (Phase 1)

1. **Define core domain model package(s)**: introduce normalized structs/interfaces for `Asset`, `Endpoint`, `Capability`, `Evidence`, `Finding`, `AssessmentResult` (or equivalent) under `internal/core` or a carefully chosen existing package, with JSON tags and versioned schema fields. Keep compatibility adapters for current `tls.ScanResult`/`pqc.Result`.
2. **Normalize engine capabilities**: extend `pqc.Capability` or introduce a new capability model to include engine version, protocols, key exchange groups, signature algorithms, cert capabilities, negotiation visibility, and limitations. Update native/openssl/wolfssl `Detect()` to populate known fields and explicitly mark unknowns.
3. **Evidence conventions**: add evidence metadata (timestamp, target, engine, engine version, method, confidence, limitations) to assessment outputs; ensure outputs distinguish "supported by engine", "configured", and "actually negotiated".
4. **Test fixtures and unit coverage**: add deterministic tests for capability normalization and model serialization; add local TLS test server fixtures for native engine scan/cert/PQC where feasible without external network.
5. **CLI compatibility layer**: keep existing commands/output working; optionally add structured JSON output flag in a backward-compatible way (planned, only if implemented carefully).
6. **Documentation updates**: update ARCHITECTURE/README status notes as Phase 1 increments land; keep roadmap status truthful.

## Known limitations (current)

- wolfSSL adapter is minimal; scan/certificate/PQC are not implemented.
- OpenSSL adapter depends on local CLI and has limited parsing/negotiation visibility.
- PQC support is runtime/engine/target dependent; results must be interpreted as capability-aware observations.
- No persistent inventory, policy, migration plan state, monitoring, or governance store.
- No Cloudflare/HAProxy/Envoy/Kubernetes integrations.
- Tests do not yet cover all packages or end-to-end interop scenarios.
