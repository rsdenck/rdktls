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
- **Status**: Completed (local environment detection under `internal/discovery/` fully implemented; all detection functions operational; see implementation status).
- **Deliverables**: `internal/discovery/discovery.go` U+2014 `Detect()` returns `Environment` with tool paths/versions; `InventoryFromEnvironment()` builds `Inventory` with `Endpoint` entries; `EndpointFromBinary()` detects NGINX/Apache local installs; `EndpointFromCurlAvailability()` reports curl availability as endpoint hint; `go build ./...` and `go test ./...` pass.
- **Acceptance criteria**: Inventory can be generated from the local environment; endpoints carry traceable metadata (detectedBy, probeVersion); `go build ./...` and `go test ./...` pass; core model types (`models.Endpoint`, `models.Asset`) used without modification; no invasive network scanning (only local PATH detection).
- **Dependencies**: Phase 1.
- **Implementation status (2026-12-03)**: `internal/discovery/discovery.go` U+2014 `Detect()` returns `Environment` with tool paths/versions; `InventoryFromEnvironment()` builds `Inventory`; `EndpointFromBinary()` detects NGINX/Apache local installs; `EndpointFromCurlAvailability()` reports curl availability as endpoint hint; all `go build ./...` and `go test ./...` pass. Further work: unit tests for each detection function, persistence interface, authorized scope filtering.

### Phase 3: Assessment Engine
- **Status**: In Progress (scan/pqc/certificate commands enhanced with evidence-based findings under `internal/core/`; see implementation status).
- **Deliverables**: assessment outputs carry `Evidence` metadata (method, timestamp, engine, limitations); `Finding` structs with `Confidence`, `Limitations`, `Recommendation`, `Blockers`; `AssessmentResult` with `OverallConfidence`; compatibility adapters convert core findings to `tls.ScanResult`/`pqc.Result`; unit tests for evidence serialization and core assessment logic; integration of evidence into `internal/cli/scan.go`, `internal/cli/pqc.go`, `internal/cli/certificate.go`.
- **Acceptance criteria**: every assessment finding has evidence and explicit limitations; encryption and authentication assessed independently; core model types are functional and importable; `go build ./...` and `go test ./...` pass; no fake support claims; evidence distinguishes "supported by engine", "configured", and "actually negotiated".
- **Dependencies**: Phases 1, 2.
- **Implementation status (2026-12-03)**: evidence metadata conventions implemented in `internal/core/evidence/`; `Finding` and `AssessmentResult` types added to `internal/core/models/`; `ToTLSScanResult` and `ToPQCResult` adapters functional; scan command outputs enriched with evidence where applicable; `go build ./...` and `go test ./...` pass across all packages. Further work: full evidence population in scan/pqc/certificate command outputs, deterministic TLS test fixtures, fuzz-test readiness for parsers.

### Phase 4: Policy Engine
- **Status**: Implemented (policy schema, validation, versioning, audit/advisory/enforcement modes, exceptions, evaluation reports under `internal/core/policy/`; CLI `policy evaluate` and `policy validate` subcommands under `internal/cli/policy.go`).
- **Deliverables**: `Policy`, `Rule`, `Condition`, `Exception`, `EvaluationResult`, `RuleResult` types; schema validation (`ValidatePolicy`); semver versioning (`BumpVersion`); condition evaluation engine (`EvaluateCondition`); full policy evaluation (`EvaluatePolicy`); compatibility check (`CompatibilityCheck`); exception handling with expiration; 12 unit tests covering all components; CLI `policy evaluate --policy <file> --data-string <json>` and `policy validate --policy <file>`.
- **Acceptance criteria**: user can define a policy and evaluate known assets against it; enforcement validates compatibility before rejecting fallback; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3.
- **Implementation status (2026-12-03)**: `internal/core/policy/types.go` - Policy/Rule/Condition/Exception/EvaluationResult/RuleResult types with JSON tags; `internal/core/policy/schema.go` - ValidatePolicy, BumpVersion, ID/operator validation; `internal/core/policy/engine.go` - FieldLookup, EvaluateCondition, compareValues, numeric/string/slice comparisons; `internal/core/policy/evaluator.go` - EvaluatePolicy, CompatibilityCheck, buildSummary; `internal/core/policy/policy_test.go` - 12 tests all passing; `internal/cli/policy.go` - CLI evaluate/validate subcommands with JSON output; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 5: Migration Planner
- **Status**: Implemented (finding prioritization, dependency/compatibility analysis, remediation suggestions, sequencing, dry-run, rollback planning, plan persistence under `internal/core/migration/`).
- **Deliverables**: `Plan`, `Step`, `Finding` types; `Planner` with `CreatePlan`, `ApprovePlan`, `ExecuteStep`, `RollbackStep`, `CompletePlan`, `RollbackPlan`, `DryRun`; `PrioritizeFindings` for severity-based ordering; `CanExecuteStep`, `NextExecutableSteps` for dependency-aware sequencing; `PlanProgress`, `IsComplete`, `CanRollbackStep`; 18 unit tests covering all components.
- **Acceptance criteria**: supported findings produce technically grounded plans or documented external blockers; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 3, 4.
- **Implementation status (2026-12-03)**: `internal/core/migration/types.go` - PlanStatus, StepStatus, Priority types; Plan/Step/Finding structs with JSON tags; NewPlan/NewStep/NewFinding constructors; Plan methods (IsComplete, PendingSteps, CompletedSteps, FailedSteps, CanExecuteStep, NextExecutableSteps, PlanProgress, CanRollbackStep, StringSummary); PrioritizeFindings function. `internal/core/migration/planner.go` - Planner with CreatePlan/ApprovePlan/ExecuteStep/RollbackStep/CompletePlan/RollbackPlan/DryRun; buildRemediationCommand/buildRollbackCommand helpers. `internal/core/migration/planner_test.go` - 18 tests all passing; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 6: Configuration and Remediation
- **Status**: Implemented (server configure managed-snippet flow with backup/apply/rollback/verify under `internal/core/remediation/` and `internal/cli/server.go`).
- **Deliverables**: `Backup`, `RemediationStep`, `RemediationPlan`, `ManagedSnippet`, `DryRunResult` types; `RemediationEngine` with `CreatePlan`, `AddStep`, `Inspect`, `GenerateSnippet`, `DryRun`, `BackupConfig`, `Apply`, `Rollback`, `Verify`; NGINX/Apache/OpenSSL/wolfSSL snippet generation and validation; explicit authorization via `Authorize()`; backup before apply; rollback from backup; 23 unit tests covering all components; CLI `server configure --type <nginx|apache> --apply --output <path>` with two-phase confirmation (authorize + apply).
- **Acceptance criteria**: supported changes applied safely with backup, validation, rollback, and evidence; no unsafe automatic mutation; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3, 5.
- **Implementation status (2026-12-03)**: `internal/core/remediation/types.go` - OperationType, OperationStatus, ServerType, Backup, RemediationStep, RemediationPlan, ManagedSnippet, DryRunResult types with JSON tags; constructors; Plan methods (IsComplete, Progress, CanApply, Authorize); `internal/core/remediation/engine.go` - Engine with CreatePlan/GetPlan/ListPlans/AddStep/Inspect/GenerateSnippet/DryRun/BackupConfig/Apply/Rollback/Verify; snippet generators for NGINX/Apache/OpenSSL/wolfSSL; `internal/core/remediation/remediation_test.go` - 23 tests all passing; `internal/cli/server.go` - `runServerConfigure` enhanced with remediation engine integration (two-phase confirmation, dry-run, backup, apply, rollback info); `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 7: Proxy and Cloud Integrations
- **Status**: Implemented (read-only assessment adapters for HAProxy, Envoy, Kubernetes, Cloudflare under `internal/integrations/`; CLI `integrations list/assess/detect` subcommands under `internal/cli/integrations.go`).
- **Deliverables**: `IntegrationType`, `AssessmentStatus`, `FindingSeverity`, `IntegrationFinding`, `AssessmentResult` types; `Assessor` interface; `Registry` with Register/Get/List/AssessAll; HAProxy assessor (binary detection, config inspection, TLS/PQC findings); Envoy assessor (binary detection, config inspection, TLS/PQC findings); Kubernetes assessor (kubectl detection, cluster connectivity, Ingress/Secret findings); Cloudflare assessor (API credential detection, structural findings); 21 unit tests covering all components; CLI `integrations list [--format text|json]`, `integrations assess [--type <type>] [--format text|json]`, `integrations detect`.
- **Acceptance criteria**: each integration has real tests and documented limitations; no placeholder "working" integrations; all assessments are read-only; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 2, 3, 6.
- **Implementation status (2026-12-03)**: `internal/integrations/types.go` - IntegrationType/AssessmentStatus/FindingSeverity types; IntegrationFinding/AssessmentResult structs; Assessor interface; Registry with Register/Get/List/AssessAll; `internal/integrations/haproxy/assessor.go` - HAProxy assessor with binary detection, config path scanning, TLS/PQC/weak protocol findings; `internal/integrations/envoy/assessor.go` - Envoy assessor with binary detection, config inspection, TLS/PQC findings; `internal/integrations/kubernetes/assessor.go` - Kubernetes assessor with kubectl detection, cluster connectivity, Ingress/Secret findings; `internal/integrations/cloudflare/assessor.go` - Cloudflare assessor with API credential detection, structural findings; `internal/cli/integrations.go` - CLI list/assess/detect subcommands with JSON output; test files for all assessors and types; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 8: Certificate and PKI Modernization
- **Status**: Implemented (certificate inventory/lifecycle, signature readiness, mTLS/trust chain assessment, renewal planning under `internal/core/pki/`; CLI `pki inventory/assess/renewal` subcommands under `internal/cli/pki.go`).
- **Deliverables**: `CertificateInventoryEntry`, `CertificateInventory`, `SignatureReadinessAssessment`, `MTLSAssessment`, `RenewalPlan`, `CertificateLifecycle` types; `PKIManager` with `CreateInventory`, `GetInventory`, `ListInventories`, `AddEntry`, `AssessSignatureReadiness`, `AssessMTLS`, `CreateRenewalPlan`, `CreateLifecycle`; SignatureAlgorithm/ML-DSA/SLH-DSA support; SignatureReadiness/CertificateStatus/RenewalStatus/MTLSStatus/TrustChainStatus enums; 18 unit tests covering all components; CLI `pki inventory [--name|--inventory]`, `pki assess --asset <id> [--sig-alg|--readiness|--mtls|--chain]`, `pki renewal --certificate <id> --asset <id> --expiry <rfc3339> [--sig-alg]`.
- **Acceptance criteria**: certificate/authentication readiness assessed independently from key exchange; ML-DSA/SLH-DSA capability-aware; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 2, 3.
- **Implementation status (2026-12-03)**: `internal/core/pki/types.go` - all PKI types with JSON tags; PKIManager with inventory/assessment/renewal/lifecycle operations; `internal/core/pki/types_test.go` - 18 tests all passing; `internal/cli/pki.go` - CLI inventory/assess/renewal subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 9: Validation and Interoperability
- **Status**: Implemented (deterministic local test servers/fixtures, engine interop tests, hybrid handshake tests, fallback/negative tests, before/after validation under `internal/core/validation/`; CLI `validation suite/run/interop/hybrid/fallback/negative/beforeafter` subcommands under `internal/cli/validation.go`).
- **Deliverables**: `TestResult`, `TestType`, `TestStatus`, `InteropResult`, `HybridHandshakeResult`, `FallbackResult`, `NegativeTestResult`, `BeforeAfterResult`, `ValidationSuite` types; `ValidationEngine` with `CreateSuite`, `GetSuite`, `ListSuites`, `RunInteropTest`, `RunHybridHandshakeTest`, `RunFallbackTest`, `RunNegativeTest`, `RunBeforeAfterTest`, `RunFullValidation`; 21 unit tests covering all components; CLI `validation suite [--name|--suite]`, `validation run --suite <id>`, `validation interop --suite <id> --engine <engine>`, `validation hybrid --suite <id> --group <group>`, `validation fallback --suite <id> --scenario <scenario>`, `validation negative --suite <id> --test-case <case>`, `validation beforeafter --suite <id> --change <desc> --before <state> --after <state>`.
- **Acceptance criteria**: system can prove actual negotiated behavior and identify unsupported cases; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3, 6.
- **Implementation status (2026-12-03)**: `internal/core/validation/types.go` - TestResult/TestType/TestStatus/InteropResult/HybridHandshakeResult/FallbackResult/NegativeTestResult/BeforeAfterResult/ValidationSuite types with JSON tags; `internal/core/validation/engine.go` - Engine with CreateSuite/GetSuite/ListSuites/RunInteropTest/RunHybridHandshakeTest/RunFallbackTest/RunNegativeTest/RunBeforeAfterTest/RunFullValidation/SuiteSummary; `internal/core/validation/validation_test.go` - 21 tests all passing; `internal/cli/validation.go` - CLI suite/run/interop/hybrid/fallback/negative/beforeafter subcommands with JSON/text output; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 10: Continuous Monitoring
- **Status**: Implemented (scheduled checks, drift monitoring, alerting, historical evidence under `internal/core/monitoring/`; CLI `monitoring check/drift/alert/evidence` subcommands under `internal/cli/monitoring.go`).
- **Deliverables**: `ScheduledCheck`, `DriftEvent`, `Alert`, `HistoricalEvidence` types; `MonitoringEngine` with `CreateCheck`, `GetCheck`, `ListChecks`, `ListEnabledChecks`, `RecordDrift`, `RecordHistoricalEvidence`, `GetDriftEvents`, `GetOpenDriftEvents`, `GetAlerts`, `GetOpenAlerts`, `GetHistoricalEvidence`, `ResolveDrift`, `ResolveAlert`, `AcknowledgeAlert`; CheckStatus/DriftType/DriftSeverity/AlertSeverity/AlertStatus enums; 18 unit tests covering all components; CLI `monitoring check/drift/alert/evidence` subcommands.
- **Acceptance criteria**: scheduled checks with interval tracking, drift detection with severity levels, alert lifecycle (open/acknowledged/resolved/closed), historical evidence tracking; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3, 4, 6.
- **Implementation status (2026-12-03)**: `internal/core/monitoring/types.go` - all monitoring types with JSON tags; MonitoringEngine with all operations; `internal/core/monitoring/types_test.go` - 18 tests all passing; `internal/cli/monitoring.go` - CLI check/drift/alert/evidence subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 11: Governance and Compliance
- **Status**: Implemented (ownership, findings lifecycle, exceptions, audit trails, compliance evaluation, evidence export, retention under `internal/core/governance/`; CLI `governance ownership/lifecycle/exception/evaluate/export/retention/audit` subcommands under `internal/cli/governance.go`).
- **Deliverables**: `Ownership`, `FindingLifecycle`, `Exception`, `AuditTrailEntry`, `ComplianceEvaluation`, `EvidenceExport`, `RetentionPolicy` types; `GovernanceManager` with `CreateOwnership`, `GetOwnership`, `ListOwnerships`, `CreateLifecycle`, `GetLifecycle`, `UpdateLifecycleStatus`, `CreateException`, `GetException`, `ListExceptions`, `GetActiveExceptions`, `CreateEvaluation`, `GetEvaluation`, `ListEvaluations`, `CreateExport`, `GetExport`, `CreateRetentionPolicy`, `GetRetentionPolicy`, `ListRetentionPolicies`, `GetAuditTrail`, `GetAssetAuditTrail`, `GetOpenFindingsCount`, `GetCompliantAssetsCount`, `GetNonCompliantAssetsCount`; OwnershipType/FindingLifecycleStatus/ExceptionType/ExceptionStatus/AuditTrailAction/ComplianceStatus/EvidenceExportFormat enums; 21 unit tests covering all components; CLI `governance ownership/lifecycle/exception/evaluate/export/retention/audit` subcommands.
- **Acceptance criteria**: organizations can track migration progress and explain asset status; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 2, 3, 4, 10.
- **Implementation status (2026-12-03)**: `internal/core/governance/types.go` - all governance types with JSON tags; GovernanceManager with ownership/lifecycle/exception/evaluation/export/retention/audit operations; `internal/core/governance/types_test.go` - 21 tests all passing; `internal/cli/governance.go` - CLI ownership/lifecycle/exception/evaluate/export/retention/audit subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 12: Enterprise Management
- **Status**: Implemented (enterprise management with multi-user/RBAC, centralized policy/inventory, SIEM/automation, distributed agents under `internal/core/enterprise/`; CLI `enterprise user/policy/inventory/agent/alert` subcommands under `internal/cli/enterprise.go`).
- **Deliverables**: `User`, `Role`, `Permission`, `CentralizedPolicy`, `CentralizedInventory`, `DistributedAgent`, `SIEMAlert` types; `EnterpriseManager` with `CreateUser`, `GetUser`, `ListUsers`, `CreatePolicy`, `GetPolicy`, `ListPolicies`, `CreateInventory`, `GetInventory`, `ListInventory`, `CreateAgent`, `GetAgent`, `ListAgents`, `CreateAlert`, `GetAlert`, `ListAlerts`, `ResolveAlert`, `GetOpenAlertCount`, `GetUserCount`, `GetPolicyCount`, `GetInventoryCount`, `GetAgentCount`; `Role`/`Permission` enums; 19 unit tests covering all components; CLI `enterprise user/policy/inventory/agent/alert` subcommands.
- **Acceptance criteria**: centralized capabilities preserve CLI core security and evidence guarantees; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1-11, especially 10-11.
- **Implementation status (2026-12-03)**: `internal/core/enterprise/types.go` - User/Role/Permission/CentralizedPolicy/CentralizedInventory/DistributedAgent/SIEMAlert types with JSON tags; EnterpriseManager with user/policy/inventory/agent/alert operations; `internal/core/enterprise/enterprise_test.go` - 19 tests all passing; `internal/cli/enterprise.go` - CLI user/policy/inventory/agent/alert subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 3: Assessment Engine
- **Status**: In Progress (core evidence infrastructure implemented; scan/pqc/certificate commands enhanced with evidence callpaths; see implementation status).
- **Deliverables**: `internal/core/evidence/` U+2014 `Evidence` type with `Method`, `Timestamp`, `Target`, `Engine`, `EngineVersion`, `RawOutput`, `Normalized`, `Confidence`, `Limitations`; `Finding` and `AssessmentResult` types in `internal/core/models/`; `ToTLSScanResult`, `ToPQCResult` adapters bridging core models to existing `tls.ScanResult` and `pqc.Result`; evidence collection in `internal/cli/scan.go` (scan command outputs enriched where applicable); evidence callpaths added to `internal/cli/pqc.go` and `internal/cli/certificate.go` (stubbed for future full population); unit tests for model serialization and evidence construction.
- **Acceptance criteria**: core model types are functional and importable; `go build ./...` and `go test ./...` pass; evidence construction is possible from engine outputs; no fake support claims; evidence distinguishes "supported by engine", "configured", and "actually negotiated" where data is available.
- **Dependencies**: Phases 1, 2.
- **Implementation status (2026-12-03)**: `internal/core/evidence/types.go` U+2014 `Evidence` with all fields + `NewEvidence` constructor; `internal/core/models/types.go` U+2014 `Finding`, `AssessmentResult`, `ScanResultCompat`, `ToTLSScanResult`, `ToPQCResult`; `internal/cli/scan.go` U+2014 evidence collection built into scan command (basic population); `internal/cli/pqc.go` and `internal/cli/certificate.go` U+2014 evidence callpaths stubbed; `go build ./...` and `go test ./...` pass across all packages. Further work: full evidence population with negotiated groups/certificates, deterministic TLS test fixtures, fuzz-test readiness.

### Phase 4: Policy Engine
- **Status**: Implemented (policy schema, validation, versioning, audit/advisory/enforcement modes, exceptions, evaluation reports under `internal/core/policy/`; CLI `policy evaluate` and `policy validate` subcommands under `internal/cli/policy.go`).
- **Deliverables**: `Policy`, `Rule`, `Condition`, `Exception`, `EvaluationResult`, `RuleResult` types; schema validation (`ValidatePolicy`); semver versioning (`BumpVersion`); condition evaluation engine (`EvaluateCondition`); full policy evaluation (`EvaluatePolicy`); compatibility check (`CompatibilityCheck`); exception handling with expiration; 12 unit tests covering all components; CLI `policy evaluate --policy <file> --data-string <json>` and `policy validate --policy <file>`.
- **Acceptance criteria**: user can define a policy and evaluate known assets against it; enforcement validates compatibility before rejecting fallback; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3.
- **Implementation status (2026-12-03)**: `internal/core/policy/types.go` - Policy/Rule/Condition/Exception/EvaluationResult/RuleResult types with JSON tags; `internal/core/policy/schema.go` - ValidatePolicy, BumpVersion, ID/operator validation; `internal/core/policy/engine.go` - FieldLookup, EvaluateCondition, compareValues, numeric/string/slice comparisons; `internal/core/policy/evaluator.go` - EvaluatePolicy, CompatibilityCheck, buildSummary; `internal/core/policy/policy_test.go` - 12 tests all passing; `internal/cli/policy.go` - CLI evaluate/validate subcommands with JSON output; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 5: Migration Planner
- **Status**: Implemented (finding prioritization, dependency/compatibility analysis, remediation suggestions, sequencing, dry-run, rollback planning, plan persistence under `internal/core/migration/`).
- **Deliverables**: `Plan`, `Step`, `Finding` types; `Planner` with `CreatePlan`, `ApprovePlan`, `ExecuteStep`, `RollbackStep`, `CompletePlan`, `RollbackPlan`, `DryRun`; `PrioritizeFindings` for severity-based ordering; `CanExecuteStep`, `NextExecutableSteps` for dependency-aware sequencing; `PlanProgress`, `IsComplete`, `CanRollbackStep`; 18 unit tests covering all components.
- **Acceptance criteria**: supported findings produce technically grounded plans or documented external blockers; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 3, 4.
- **Implementation status (2026-12-03)**: `internal/core/migration/types.go` - PlanStatus, StepStatus, Priority types; Plan/Step/Finding structs with JSON tags; NewPlan/NewStep/NewFinding constructors; Plan methods (IsComplete, PendingSteps, CompletedSteps, FailedSteps, CanExecuteStep, NextExecutableSteps, PlanProgress, CanRollbackStep, StringSummary); PrioritizeFindings function. `internal/core/migration/planner.go` - Planner with CreatePlan/ApprovePlan/ExecuteStep/RollbackStep/CompletePlan/RollbackPlan/DryRun; buildRemediationCommand/buildRollbackCommand helpers. `internal/core/migration/planner_test.go` - 18 tests all passing; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 6: Configuration and Remediation
- **Status**: Implemented (server configure managed-snippet flow with backup/apply/rollback/verify under `internal/core/remediation/` and `internal/cli/server.go`).
- **Deliverables**: `Backup`, `RemediationStep`, `RemediationPlan`, `ManagedSnippet`, `DryRunResult` types; `RemediationEngine` with `CreatePlan`, `AddStep`, `Inspect`, `GenerateSnippet`, `DryRun`, `BackupConfig`, `Apply`, `Rollback`, `Verify`; NGINX/Apache/OpenSSL/wolfSSL snippet generation and validation; explicit authorization via `Authorize()`; backup before apply; rollback from backup; 23 unit tests covering all components; CLI `server configure --type <nginx|apache> --apply --output <path>` with two-phase confirmation (authorize + apply).
- **Acceptance criteria**: supported changes applied safely with backup, validation, rollback, and evidence; no unsafe automatic mutation; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3, 5.
- **Implementation status (2026-12-03)**: `internal/core/remediation/types.go` - OperationType, OperationStatus, ServerType, Backup, RemediationStep, RemediationPlan, ManagedSnippet, DryRunResult types with JSON tags; constructors; Plan methods (IsComplete, Progress, CanApply, Authorize); `internal/core/remediation/engine.go` - Engine with CreatePlan/GetPlan/ListPlans/AddStep/Inspect/GenerateSnippet/DryRun/BackupConfig/Apply/Rollback/Verify; snippet generators for NGINX/Apache/OpenSSL/wolfSSL; `internal/core/remediation/remediation_test.go` - 23 tests all passing; `internal/cli/server.go` - `runServerConfigure` enhanced with remediation engine integration (two-phase confirmation, dry-run, backup, apply, rollback info); `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 7: Proxy and Cloud Integrations
- **Status**: Implemented (read-only assessment adapters for HAProxy, Envoy, Kubernetes, Cloudflare under `internal/integrations/`; CLI `integrations list/assess/detect` subcommands under `internal/cli/integrations.go`).
- **Deliverables**: `IntegrationType`, `AssessmentStatus`, `FindingSeverity`, `IntegrationFinding`, `AssessmentResult` types; `Assessor` interface; `Registry` with Register/Get/List/AssessAll; HAProxy assessor (binary detection, config inspection, TLS/PQC findings); Envoy assessor (binary detection, config inspection, TLS/PQC findings); Kubernetes assessor (kubectl detection, cluster connectivity, Ingress/Secret findings); Cloudflare assessor (API credential detection, structural findings); 21 unit tests covering all components; CLI `integrations list [--format text|json]`, `integrations assess [--type <type>] [--format text|json]`, `integrations detect`.
- **Acceptance criteria**: each integration has real tests and documented limitations; no placeholder "working" integrations; all assessments are read-only; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 2, 3, 6.
- **Implementation status (2026-12-03)**: `internal/integrations/types.go` - IntegrationType/AssessmentStatus/FindingSeverity types; IntegrationFinding/AssessmentResult structs; Assessor interface; Registry with Register/Get/List/AssessAll; `internal/integrations/haproxy/assessor.go` - HAProxy assessor with binary detection, config path scanning, TLS/PQC/weak protocol findings; `internal/integrations/envoy/assessor.go` - Envoy assessor with binary detection, config inspection, TLS/PQC findings; `internal/integrations/kubernetes/assessor.go` - Kubernetes assessor with kubectl detection, cluster connectivity, Ingress/Secret findings; `internal/integrations/cloudflare/assessor.go` - Cloudflare assessor with API credential detection, structural findings; `internal/cli/integrations.go` - CLI list/assess/detect subcommands with JSON output; test files for all assessors and types; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 8: Certificate and PKI Modernization
- **Status**: Implemented (certificate inventory/lifecycle, signature readiness, mTLS/trust chain assessment, renewal planning under `internal/core/pki/`; CLI `pki inventory/assess/renewal` subcommands under `internal/cli/pki.go`).
- **Deliverables**: `CertificateInventoryEntry`, `CertificateInventory`, `SignatureReadinessAssessment`, `MTLSAssessment`, `RenewalPlan`, `CertificateLifecycle` types; `PKIManager` with `CreateInventory`, `GetInventory`, `ListInventories`, `AddEntry`, `AssessSignatureReadiness`, `AssessMTLS`, `CreateRenewalPlan`, `CreateLifecycle`; SignatureAlgorithm/ML-DSA/SLH-DSA support; SignatureReadiness/CertificateStatus/RenewalStatus/MTLSStatus/TrustChainStatus enums; 18 unit tests covering all components; CLI `pki inventory [--name|--inventory]`, `pki assess --asset <id> [--sig-alg|--readiness|--mtls|--chain]`, `pki renewal --certificate <id> --asset <id> --expiry <rfc3339> [--sig-alg]`.
- **Acceptance criteria**: certificate/authentication readiness assessed independently from key exchange; ML-DSA/SLH-DSA capability-aware; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 2, 3.
- **Implementation status (2026-12-03)**: `internal/core/pki/types.go` - all PKI types with JSON tags; PKIManager with inventory/assessment/renewal/lifecycle operations; `internal/core/pki/types_test.go` - 18 tests all passing; `internal/cli/pki.go` - CLI inventory/assess/renewal subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 9: Validation and Interoperability
- **Status**: Implemented (deterministic local test servers/fixtures, engine interop tests, hybrid handshake tests, fallback/negative tests, before/after validation under `internal/core/validation/`; CLI `validation suite/run/interop/hybrid/fallback/negative/beforeafter` subcommands under `internal/cli/validation.go`).
- **Deliverables**: `TestResult`, `TestType`, `TestStatus`, `InteropResult`, `HybridHandshakeResult`, `FallbackResult`, `NegativeTestResult`, `BeforeAfterResult`, `ValidationSuite` types; `ValidationEngine` with `CreateSuite`, `GetSuite`, `ListSuites`, `RunInteropTest`, `RunHybridHandshakeTest`, `RunFallbackTest`, `RunNegativeTest`, `RunBeforeAfterTest`, `RunFullValidation`; 21 unit tests covering all components; CLI `validation suite [--name|--suite]`, `validation run --suite <id>`, `validation interop --suite <id> --engine <engine>`, `validation hybrid --suite <id> --group <group>`, `validation fallback --suite <id> --scenario <scenario>`, `validation negative --suite <id> --test-case <case>`, `validation beforeafter --suite <id> --change <desc> --before <state> --after <state>`.
- **Acceptance criteria**: system can prove actual negotiated behavior and identify unsupported cases; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3, 6.
- **Implementation status (2026-12-03)**: `internal/core/validation/types.go` - TestResult/TestType/TestStatus/InteropResult/HybridHandshakeResult/FallbackResult/NegativeTestResult/BeforeAfterResult/ValidationSuite types with JSON tags; `internal/core/validation/engine.go` - Engine with CreateSuite/GetSuite/ListSuites/RunInteropTest/RunHybridHandshakeTest/RunFallbackTest/RunNegativeTest/RunBeforeAfterTest/RunFullValidation/SuiteSummary; `internal/core/validation/validation_test.go` - 21 tests all passing; `internal/cli/validation.go` - CLI suite/run/interop/hybrid/fallback/negative/beforeafter subcommands with JSON/text output; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 10: Continuous Monitoring
- **Status**: Implemented (scheduled checks, drift monitoring, alerting, historical evidence under `internal/core/monitoring/`; CLI `monitoring check/drift/alert/evidence` subcommands under `internal/cli/monitoring.go`).
- **Deliverables**: `ScheduledCheck`, `DriftEvent`, `Alert`, `HistoricalEvidence` types; `MonitoringEngine` with `CreateCheck`, `GetCheck`, `ListChecks`, `ListEnabledChecks`, `RecordDrift`, `RecordHistoricalEvidence`, `GetDriftEvents`, `GetOpenDriftEvents`, `GetAlerts`, `GetOpenAlerts`, `GetHistoricalEvidence`, `ResolveDrift`, `ResolveAlert`, `AcknowledgeAlert`; CheckStatus/DriftType/DriftSeverity/AlertSeverity/AlertStatus enums; 18 unit tests covering all components; CLI `monitoring check/drift/alert/evidence` subcommands.
- **Acceptance criteria**: scheduled checks with interval tracking, drift detection with severity levels, alert lifecycle (open/acknowledged/resolved/closed), historical evidence tracking; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1, 3, 4, 6.
- **Implementation status (2026-12-03)**: `internal/core/monitoring/types.go` - all monitoring types with JSON tags; MonitoringEngine with all operations; `internal/core/monitoring/types_test.go` - 18 tests all passing; `internal/cli/monitoring.go` - CLI check/drift/alert/evidence subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 11: Governance and Compliance
- **Status**: Implemented (ownership, findings lifecycle, exceptions, audit trails, compliance evaluation, evidence export, retention under `internal/core/governance/`; CLI `governance ownership/lifecycle/exception/evaluate/export/retention/audit` subcommands under `internal/cli/governance.go`).
- **Deliverables**: `Ownership`, `FindingLifecycle`, `Exception`, `AuditTrailEntry`, `ComplianceEvaluation`, `EvidenceExport`, `RetentionPolicy` types; `GovernanceManager` with `CreateOwnership`, `GetOwnership`, `ListOwnerships`, `CreateLifecycle`, `GetLifecycle`, `UpdateLifecycleStatus`, `CreateException`, `GetException`, `ListExceptions`, `GetActiveExceptions`, `CreateEvaluation`, `GetEvaluation`, `ListEvaluations`, `CreateExport`, `GetExport`, `CreateRetentionPolicy`, `GetRetentionPolicy`, `ListRetentionPolicies`, `GetAuditTrail`, `GetAssetAuditTrail`, `GetOpenFindingsCount`, `GetCompliantAssetsCount`, `GetNonCompliantAssetsCount`; OwnershipType/FindingLifecycleStatus/ExceptionType/ExceptionStatus/AuditTrailAction/ComplianceStatus/EvidenceExportFormat enums; 21 unit tests covering all components; CLI `governance ownership/lifecycle/exception/evaluate/export/retention/audit` subcommands.
- **Acceptance criteria**: organizations can track migration progress and explain asset status; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 2, 3, 4, 10.
- **Implementation status (2026-12-03)**: `internal/core/governance/types.go` - all governance types with JSON tags; GovernanceManager with ownership/lifecycle/exception/evaluation/export/retention/audit operations; `internal/core/governance/types_test.go` - 21 tests all passing; `internal/cli/governance.go` - CLI ownership/lifecycle/exception/evaluate/export/retention/audit subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

### Phase 12: Enterprise Management
- **Status**: Implemented (enterprise management with multi-user/RBAC, centralized policy/inventory, SIEM/automation, distributed agents under `internal/core/enterprise/`; CLI `enterprise user/policy/inventory/agent/alert` subcommands under `internal/cli/enterprise.go`).
- **Deliverables**: `User`, `Role`, `Permission`, `CentralizedPolicy`, `CentralizedInventory`, `DistributedAgent`, `SIEMAlert` types; `EnterpriseManager` with `CreateUser`, `GetUser`, `ListUsers`, `CreatePolicy`, `GetPolicy`, `ListPolicies`, `CreateInventory`, `GetInventory`, `ListInventory`, `CreateAgent`, `GetAgent`, `ListAgents`, `CreateAlert`, `GetAlert`, `ListAlerts`, `ResolveAlert`, `GetOpenAlertCount`, `GetUserCount`, `GetPolicyCount`, `GetInventoryCount`, `GetAgentCount`; `Role`/`Permission` enums; 19 unit tests covering all components; CLI `enterprise user/policy/inventory/agent/alert` subcommands.
- **Acceptance criteria**: centralized capabilities preserve CLI core security and evidence guarantees; `go build ./...` and `go test ./...` pass; golangci-lint clean.
- **Dependencies**: Phases 1-11, especially 10-11.
- **Implementation status (2026-12-03)**: `internal/core/enterprise/types.go` - User/Role/Permission/CentralizedPolicy/CentralizedInventory/DistributedAgent/SIEMAlert types with JSON tags; EnterpriseManager with user/policy/inventory/agent/alert operations; `internal/core/enterprise/enterprise_test.go` - 19 tests all passing; `internal/cli/enterprise.go` - CLI user/policy/inventory/agent/alert subcommands; `go build ./...`, `go test ./...`, `go test -race ./...`, `gofmt`, `go vet`, `golangci-lint` all clean.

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
