# rdktls: Master Product Roadmap and Architecture Evolution

## Project identity

- Repository: https://github.com/rsdenck/rdktls
- GitHub owner: rsdenck
- Project: rdktls
- Language: Go
- Primary interface: CLI
- Cryptographic engines: Native Go, OpenSSL and wolfSSL
- Product direction: Post-Quantum Cryptography Lifecycle Platform

## Mission

Evolve rdktls from a TLS diagnostic utility into a complete platform for discovering, assessing, migrating, validating and continuously monitoring post-quantum cryptography across enterprise infrastructure.

The objective is not simply to detect whether a server supports post-quantum cryptography.

The objective is to provide a complete lifecycle for cryptographic modernization:

DISCOVER → INVENTORY → ASSESS → PLAN → MIGRATE → VALIDATE → MONITOR → GOVERN

The platform must help organizations transition from classical cryptography to post-quantum cryptography with measurable evidence, controlled changes, compatibility validation and operational safety.

This is a long-term product roadmap. Implement it incrementally, preserving the existing project functionality and architecture wherever technically appropriate.

---

# 1. IMPORTANT EXECUTION RULES

## 1.1 Repository ownership and GitHub identity

Use exclusively the GitHub account:

`rsdenck`

Before any remote operation:

```bash
gh auth status
gh api user --jq '.login'
```

The authenticated account must be exactly `rsdenck`.

Repository:

`rsdenck/rdktls`

Never use another GitHub identity.

Never overwrite existing work, discard uncommitted changes, force-push or rewrite published history.

## 1.2 Inspect before modifying

Inspect the actual repository before designing changes.

Review:

- Existing source code.
- Current package organization.
- Existing CLI.
- Existing cryptographic engines.
- TLS implementation.
- Tests.
- Build system.
- GitHub Actions.
- Documentation.
- Existing roadmap files.
- Existing architectural decisions.
- Current release state.

Do not assume that proposed modules already exist.

Do not invent implementation status.

Distinguish clearly between:

- Implemented.
- Partially implemented.
- Planned.
- Experimental.
- Blocked by external dependencies.
- Not supported.

## 1.3 Permanent documentation requirement

NEVER use the Unicode character `U+2014` in any `.md` or `.mdx` document.

This is an absolute project requirement.

Use periods, commas, colons, parentheses or standard hyphens instead.

Before completing documentation changes, execute:

```bash
if grep -RIn --include='*.md' --include='*.mdx' 'U+2014' .; then
    echo "ERROR: Forbidden em dash found."
    exit 1
else
    echo "OK: No forbidden em dash found."
fi
```

All documentation must follow this requirement permanently.

## 1.4 Engineering principles

- Go remains the central implementation language.
- Keep the core independent of individual cryptographic engines.
- Prefer modular architecture.
- Use explicit interfaces and capability detection.
- Never claim cryptographic support without evidence.
- Never confuse configuration with actual negotiated behavior.
- Never confuse key exchange with digital signatures.
- Never apply production changes without explicit authorization.
- Never disable certificate validation to make tests pass.
- Never silently weaken cryptographic policies.
- Never introduce unsupported technical claims.
- Prefer incremental changes over unnecessary rewrites.

---

# 2. PRODUCT VISION

Official product positioning:

`rdktls: Post-Quantum Cryptography Lifecycle Platform`

Product capabilities:

1. Cryptographic discovery.
2. Asset inventory.
3. Post-quantum readiness assessment.
4. Cryptographic policy management.
5. Migration planning.
6. Infrastructure remediation.
7. Certificate and PKI modernization.
8. Migration validation.
9. Continuous monitoring.
10. Compliance and governance.

The product must work with different infrastructure vendors and cryptographic backends.

Do not design the system exclusively around Cloudflare, OpenSSL or a single server implementation.

Cloudflare Project Quantum Leap is an important technical reference, but rdktls must remain an independent and vendor-neutral platform.

---

# 3. MASTER ARCHITECTURE

Design the platform around the following logical components.

## 3.1 Core

Responsibilities:

- Common data models.
- Cryptographic capability definitions.
- Engine abstraction.
- Evidence management.
- Policy evaluation.
- Version and compatibility metadata.
- Error handling.
- Audit events.

Suggested packages:

```text
internal/core/
├── crypto/
├── capabilities/
├── evidence/
├── policy/
├── models/
├── compatibility/
└── audit/
```

The core must not depend directly on NGINX, Apache, OpenSSL command-line output or other infrastructure-specific implementations.

## 3.2 Discovery Engine

Discover cryptographic assets and TLS endpoints.

Capabilities:

- DNS discovery.
- Domain inventory.
- Endpoint discovery.
- Authorized network discovery.
- TLS service detection.
- Certificate discovery.
- Infrastructure fingerprinting.
- Cryptographic library detection.
- Backend detection.
- Service relationships.
- Internal and external endpoint classification.

Suggested package:

`internal/discovery/`

Discovery must respect configured scope and authorization.

Never perform uncontrolled network scanning.

## 3.3 Assessment Engine

Evaluate cryptographic readiness.

Assess independently:

- TLS protocol support.
- Cipher suites.
- Key exchange groups.
- Hybrid key exchange.
- Certificate signature algorithms.
- Certificate chain compatibility.
- Client compatibility.
- Server compatibility.
- Engine capabilities.
- Authentication readiness.
- Downgrade exposure.
- Dependency limitations.

Every assessment must have:

- Evidence.
- Timestamp.
- Target.
- Engine.
- Engine version.
- Method.
- Confidence.
- Limitations.
- Result.

Suggested package:

`internal/assessment/`

## 3.4 Migration Engine

Prepare migration plans based on assessment findings.

Capabilities:

- Finding prioritization.
- Dependency analysis.
- Compatibility analysis.
- Remediation planning.
- Proposed configuration changes.
- Migration sequencing.
- Dry-run.
- Rollback planning.
- Migration state tracking.

Suggested package:

`internal/migration/`

The engine must not assume that every detected problem can be automatically fixed.

When external vendors or unsupported clients prevent migration, explain the blocker and provide a practical next step.

## 3.5 Remediation and Configuration Engine

Implement controlled infrastructure changes.

Capabilities:

- Configuration inspection.
- Configuration generation.
- Configuration validation.
- Backup creation.
- Explicit authorization.
- Application of approved changes.
- Rollback.
- Post-change verification.

Suggested package:

`internal/remediation/`

Support infrastructure through independent adapters.

## 3.6 Validation Engine

Prove whether migration objectives have been achieved.

Capabilities:

- Real TLS handshakes.
- Negotiated group identification.
- Certificate validation.
- Signature algorithm identification.
- TLS protocol validation.
- Policy compliance.
- Regression detection.
- Before-and-after comparison.

Suggested package:

`internal/validation/`

A generated configuration is not proof of a successful migration.

Only validated behavior and trustworthy evidence may be reported as successful.

## 3.7 Monitoring Engine

Continuously monitor cryptographic posture.

Capabilities:

- Endpoint monitoring.
- Certificate changes.
- Negotiation changes.
- Classical fallback detection.
- Engine capability changes.
- Expiration monitoring.
- Policy violations.
- Configuration drift.
- Regression alerts.

Suggested package:

`internal/monitoring/`

## 3.8 Governance Engine

Provide organization-wide visibility and policy enforcement.

Capabilities:

- Cryptographic policies.
- Compliance evaluation.
- Audit trails.
- Asset ownership.
- Exceptions.
- Remediation status.
- Risk prioritization.
- Historical posture.
- Exportable evidence.

Suggested package:

`internal/governance/`

---

# 4. CRYPTOGRAPHIC ENGINE ABSTRACTION

Keep a unified engine interface.

Initial backends:

1. Native Go.
2. OpenSSL.
3. wolfSSL.

Future backends must be possible without rewriting the core.

Define capability discovery interfaces.

The platform must identify:

- Installed version.
- Available algorithms.
- Available KEMs.
- Available signature algorithms.
- Supported TLS groups.
- Supported protocols.
- Certificate capabilities.
- Negotiation visibility.
- External dependencies.
- Unsupported functionality.

Do not assume that all engines expose the same information.

If an engine cannot expose a negotiated group reliably, return `Unknown`.

Never infer a successful post-quantum handshake from a list of locally supported algorithms.

Optional engines must not break the native Go installation.

---

# 5. POST-QUANTUM CRYPTOGRAPHY

Implement separate capability models for key exchange, signatures and certificates.

## 5.1 Key encapsulation and hybrid key exchange

Evaluate:

- ML-KEM-512.
- ML-KEM-768.
- ML-KEM-1024.
- X25519MLKEM768.
- SecP256r1MLKEM768.
- SecP384r1MLKEM1024.
- Additional groups supported by the actual backend.

Reference standard:

NIST FIPS 203.

Do not treat an ML-KEM algorithm identifier as proof that a TLS hybrid group is available.

## 5.2 Digital signatures

Evaluate:

- ML-DSA-44.
- ML-DSA-65.
- ML-DSA-87.
- SLH-DSA variants.

References:

- NIST FIPS 204.
- NIST FIPS 205.

Identify the difference between algorithm support, certificate issuance support and actual interoperability.

## 5.3 Certificate infrastructure

Evaluate:

- X.509.
- Public Key Infrastructure.
- Certificate Authorities.
- Certificate chains.
- Trust stores.
- Client compatibility.
- Certificate Transparency.
- Certificate renewal.
- Post-quantum certificate capabilities.
- Merkle Tree Certificates where applicable and interoperable.

MTC support must remain capability-driven and must not be represented as universal browser or CA compatibility.

## 5.4 Authentication readiness

Treat authentication as an independent migration problem.

Evaluate:

- Server authentication.
- Client authentication.
- mTLS.
- Certificate signatures.
- Trust chains.
- Client libraries.
- Identity systems.
- Signature verification compatibility.

A hybrid key exchange does not imply post-quantum certificate authentication.

---

# 6. INFRASTRUCTURE INTEGRATIONS

Create an adapter architecture.

Initial targets:

## Web servers

- NGINX.
- Apache HTTP Server.

## Proxies and gateways

- HAProxy.
- Envoy.

## Container infrastructure

- Kubernetes.
- Ingress controllers.
- Gateway API.
- TLS Secrets.
- Service mesh integrations when supported.

## Cryptographic libraries

- OpenSSL.
- wolfSSL.
- Go crypto/tls.

## Cloud infrastructure

- Cloudflare.
- Additional providers through future adapters.

Each integration must define:

- Detection.
- Version identification.
- Capability inspection.
- Configuration inspection.
- Configuration generation.
- Configuration validation.
- Safe application.
- Rollback.
- Post-change verification.

Implement integrations incrementally.

Do not create placeholder integrations that claim to work without real functionality.

---

# 7. CLOUDFLARE INTEGRATION

Create a dedicated integration for Cloudflare.

The objective is to assess the cryptographic posture of both connection segments:

1. Client to Cloudflare Edge.
2. Cloudflare Edge to Origin.

Never treat a successful browser-to-Edge connection as proof that the origin connection is also post-quantum.

Evaluate:

- Public TLS behavior.
- Origin TLS configuration.
- Certificate characteristics.
- Supported cryptographic features.
- API-accessible configuration.
- Origin reachability and compatibility.
- Relevant authentication capabilities.

Use Cloudflare APIs only through documented and supported endpoints.

Support read-only assessment first.

Any configuration change through an API must require explicit authorization.

Never store Cloudflare API tokens in source code or logs.

---

# 8. CERTIFICATE LIFECYCLE MANAGEMENT

Develop a dedicated certificate subsystem.

Capabilities:

- Certificate inventory.
- Chain inspection.
- Expiration monitoring.
- Issuer identification.
- Signature algorithm identification.
- Public key algorithm identification.
- Trust validation.
- Renewal planning.
- CA integrations.
- Certificate deployment validation.
- Migration readiness.

Do not create a new public CA as an initial requirement.

Prioritize integration with existing certificate authorities and PKI systems.

Distinguish between classical, hybrid and post-quantum certificate capabilities according to actual standards and interoperability.

---

# 9. CRYPTOGRAPHIC POLICY ENGINE

Implement declarative policies.

Example:

```yaml
policy:
  name: enterprise-pqc

  tls:
    minimum_version: TLS1.3

  key_exchange:
    preferred_groups:
      - X25519MLKEM768
    require_hybrid: true
    allow_classical_fallback: false

  authentication:
    require_pqc_signature: false
    allowed_classical:
      - RSA
      - ECDSA

  certificates:
    monitor_expiration: true
    monitor_signature_algorithm: true

  enforcement:
    mode: audit
```

This is a policy example, not a universally deployable configuration.

Support:

- Audit mode.
- Advisory mode.
- Enforcement mode.

Enforcement must validate compatibility before rejecting classical fallback.

Policies must be versioned and auditable.

Policy exceptions must include a reason, owner and expiration where applicable.

---

# 10. CLI ROADMAP

Preserve the existing CLI and its interactive root menu.

Existing commands must remain functional.

Evolve the CLI with the following command groups:

```text
rdktls
├── scan
├── pqc
├── certificate
├── detect
├── server
├── engines
├── inventory
├── assess
├── plan
├── migrate
├── verify
├── monitor
├── policy
├── compliance
├── version
└── help
```

Responsibilities:

| Command | Responsibility |
|---|---|
| scan | Inspect one TLS endpoint |
| pqc | Test post-quantum capabilities |
| certificate | Inspect certificate and trust chain |
| detect | Detect local TLS infrastructure |
| server | Inspect and configure supported servers |
| engines | Inspect cryptographic engines |
| inventory | Discover and manage assets |
| assess | Evaluate cryptographic readiness |
| plan | Generate migration plans |
| migrate | Apply authorized remediations |
| verify | Validate migration outcomes |
| monitor | Monitor changes and regressions |
| policy | Manage cryptographic policies |
| compliance | Evaluate organizational compliance |

The CLI must support automation through flags and structured output.

Preserve human-readable output.

Consider JSON output for automation and integrations.

Do not introduce a mandatory dashboard or TUI.

---

# 11. DATA MODEL AND EVIDENCE

Design a consistent model for:

- Asset.
- Endpoint.
- Certificate.
- Cryptographic engine.
- Capability.
- Assessment.
- Finding.
- Policy.
- Migration plan.
- Migration operation.
- Validation result.
- Monitoring event.
- Audit record.

Evidence must be traceable.

Each finding should explain:

- What was detected.
- Why it matters.
- How it was detected.
- What evidence supports it.
- What is unknown.
- What action is recommended.
- Whether remediation is possible.
- How remediation can be validated.

Do not use arbitrary numerical risk scores without a documented methodology.

Do not expose sensitive key material.

---

# 12. STORAGE AND STATE

Assess storage requirements before selecting an implementation.

The initial implementation may use an embedded database if appropriate.

Evaluate:

- SQLite.
- Migration strategy.
- Schema versioning.
- Data integrity.
- Encryption at rest where necessary.
- Retention.
- Backup and restore.
- Concurrent access.

Keep storage interfaces independent from business logic.

A centralized database or multi-user service is a later-stage capability, not a mandatory dependency for the initial CLI.

---

# 13. SECURITY AND OPERATIONAL SAFETY

All remediation operations must follow:

1. Discovery.
2. Assessment.
3. Proposed change.
4. Dry-run.
5. Explicit authorization.
6. Backup.
7. Configuration validation.
8. Application.
9. Service validation.
10. Rollback if necessary.
11. Evidence recording.

Never automatically weaken security to achieve compatibility.

Never disable certificate validation as a remediation strategy.

Never claim that a service is quantum-safe based on a single successful test.

All network discovery must have an explicit and authorized scope.

Secrets must be protected and excluded from logs, test fixtures and release artifacts.

---

# 14. MASTER DEVELOPMENT ROADMAP

Implement the project through the following phases.

Each phase must have explicit deliverables and acceptance criteria.

## PHASE 0: Existing Project Audit

Objective: Establish the actual state of the repository.

Tasks:

- Inspect existing implementation.
- Review CLI.
- Review engines.
- Review TLS behavior.
- Review tests.
- Review documentation.
- Review CI/CD.
- Identify defects.
- Identify architectural limitations.
- Map implemented and missing capabilities.

Deliverables:

- Repository audit.
- Current feature inventory.
- Technical debt list.
- Dependency map.
- Initial architecture decisions.

Acceptance:

The roadmap must reflect actual repository contents, not assumptions.

## PHASE 1: Cryptographic Core

Objective: Establish the common technical foundation.

Tasks:

- Standardized data models.
- Engine interfaces.
- Capability model.
- Evidence model.
- Error model.
- Version detection.
- Capability normalization.
- Test fixtures.

Acceptance:

All engines expose normalized capability information through common interfaces.

## PHASE 2: Discovery and Inventory

Objective: Identify cryptographic assets.

Tasks:

- Domain inventory.
- Endpoint discovery.
- TLS discovery.
- Certificate discovery.
- Engine detection.
- Local infrastructure discovery.
- Asset persistence.
- Authorized scan scope.

Acceptance:

The tool can maintain a verifiable inventory of known assets.

## PHASE 3: Assessment Engine

Objective: Evaluate readiness.

Tasks:

- TLS assessment.
- Key exchange assessment.
- Hybrid negotiation verification.
- Certificate assessment.
- Signature assessment.
- Client compatibility.
- Server compatibility.
- Downgrade exposure.
- Evidence-based findings.
- Readiness classification.

Acceptance:

The tool independently evaluates encryption and authentication.

## PHASE 4: Policy Engine

Objective: Define cryptographic requirements.

Tasks:

- Policy schema.
- Policy validation.
- Policy versioning.
- Audit mode.
- Advisory mode.
- Enforcement mode.
- Exception handling.
- Policy evaluation.

Acceptance:

A user can define a policy and evaluate known assets against it.

## PHASE 5: Migration Planner

Objective: Convert findings into actionable migration plans.

Tasks:

- Finding prioritization.
- Dependency analysis.
- Compatibility checks.
- Remediation suggestions.
- Migration sequencing.
- Dry-run.
- Rollback planning.
- Plan persistence.

Acceptance:

Every supported finding can produce a technically grounded migration plan or a documented external blocker.

## PHASE 6: Configuration and Remediation

Objective: Apply controlled infrastructure changes.

Initial adapters:

- NGINX.
- Apache.
- OpenSSL.
- wolfSSL.

Tasks:

- Configuration inspection.
- Configuration generation.
- Syntax validation.
- Backups.
- Explicit approval.
- Controlled application.
- Rollback.
- Evidence recording.

Acceptance:

Supported changes can be applied and validated without unsafe automatic modifications.

## PHASE 7: Proxy and Cloud Integrations

Objective: Extend coverage.

Adapters:

- HAProxy.
- Envoy.
- Kubernetes.
- Cloudflare.

Tasks:

- Detection.
- Capability inspection.
- Configuration assessment.
- API integrations.
- Safe remediation.
- Post-change validation.

Acceptance:

Each integration has working tests and documented limitations.

## PHASE 8: Certificate and PKI Modernization

Objective: Address post-quantum authentication.

Tasks:

- Certificate inventory.
- ML-DSA capability detection.
- SLH-DSA capability detection.
- CA compatibility.
- Trust chain compatibility.
- mTLS assessment.
- Renewal planning.
- MTC investigation and support where interoperable.

Acceptance:

The system independently assesses certificate and authentication readiness.

## PHASE 9: Validation and Interoperability

Objective: Prove that migration works in real environments.

Tasks:

- Local test servers.
- Engine interoperability.
- Hybrid key exchange tests.
- Classical fallback tests.
- Certificate verification.
- Signature compatibility.
- Negative tests.
- Failure handling.
- Before-and-after comparison.

Acceptance:

The system can prove actual negotiated behavior and identify unsupported cases.

## PHASE 10: Continuous Monitoring

Objective: Prevent cryptographic regressions.

Tasks:

- Scheduled endpoint checks.
- Certificate monitoring.
- Negotiation monitoring.
- Policy drift.
- Classical fallback detection.
- Engine updates.
- Alerting integrations.
- Historical evidence.

Acceptance:

The tool can identify when an asset stops complying with its policy.

## PHASE 11: Governance and Compliance

Objective: Provide organizational visibility.

Tasks:

- Asset ownership.
- Findings lifecycle.
- Exceptions.
- Audit trails.
- Compliance evaluation.
- Risk prioritization.
- Evidence export.
- Retention.

Acceptance:

Organizations can track migration progress and explain the status of their cryptographic assets.

## PHASE 12: Enterprise Management

Objective: Expand into centralized management.

Evaluate:

- API.
- Multi-user operation.
- RBAC.
- Centralized policy management.
- Multiple environments.
- Centralized asset inventory.
- SIEM integrations.
- External automation.
- Distributed monitoring agents.

Acceptance:

Centralized functionality must preserve the security and evidence guarantees of the CLI core.

---

# 15. TESTING AND CI/CD

Maintain automated quality gates.

Required checks:

```bash
gofmt -w .
go vet ./...
go test ./...
go test -race ./...
go build ./...
go mod verify
```

Add:

- Unit tests.
- Integration tests.
- Engine-specific tests.
- TLS handshake tests.
- PQC capability tests.
- Parser tests.
- Configuration validation tests.
- Migration tests.
- Rollback tests.
- Security tests.

Tests must not depend exclusively on public Internet services.

Use deterministic local test servers and controlled fixtures.

CI must validate documentation, including the permanent prohibition of the Unicode em dash.

Do not publish a release with failing mandatory checks.

---

# 16. DOCUMENTATION DELIVERABLES

Create or update the following documentation:

```text
README.md
ROADMAP.md
ARCHITECTURE.md
CONTRIBUTING.md
SECURITY.md
CHANGELOG.md

docs/
├── architecture/
├── engines/
├── cryptography/
├── discovery/
├── assessment/
├── migration/
├── integrations/
├── certificates/
├── monitoring/
├── policies/
├── testing/
└── operations/
```

Use the official project logo in README.md if the actual image asset is available.

Do not use temporary browser blob URLs.

Do not invent an asset path.

The roadmap must include:

- Product vision.
- Architecture.
- Development phases.
- Dependencies between phases.
- Acceptance criteria.
- Known limitations.
- External standards and dependencies.
- Implementation status.
- Future milestones.

Every documentation file must follow the no-em-dash requirement.

---

# 17. IMPLEMENTATION PRIORITY

Do not implement all phases simultaneously.

Use dependency-aware development.

Initial priority:

1. Phase 0: Audit.
2. Phase 1: Cryptographic Core.
3. Phase 2: Discovery and Inventory.
4. Phase 3: Assessment.
5. Phase 4: Policy.
6. Phase 5: Migration Planner.

These phases establish the foundation for the remaining platform.

Do not start enterprise dashboards, centralized management or broad integrations before the core evidence and assessment models are reliable.

After each phase:

- Implement.
- Test.
- Validate.
- Update documentation.
- Update roadmap status.
- Review architecture decisions.
- Commit only reviewed and related changes.

Do not mark a phase complete based on placeholder code or documentation alone.

---

# 18. OPENCode EXECUTION MODEL

Use the roadmap as the long-term source of truth.

For every development task:

1. Read ROADMAP.md.
2. Read ARCHITECTURE.md.
3. Inspect the relevant source code.
4. Identify the applicable phase.
5. Check dependencies and acceptance criteria.
6. Implement the smallest complete and testable increment.
7. Add or update tests.
8. Run quality checks.
9. Update documentation.
10. Update implementation status in ROADMAP.md.

When a task requires an external dependency or unsupported capability:

- Explain the limitation.
- Document the blocker.
- Do not create fake functionality.
- Do not mark the feature as complete.

If an architectural decision changes, update ARCHITECTURE.md and record the reason.

Do not silently change the product direction.

---

# 19. FIRST EXECUTION TASK

For this initial task, do not attempt to implement the entire platform.

Perform the following:

1. Audit the complete existing repository.
2. Compare the current implementation with this master roadmap.
3. Identify existing functionality and gaps.
4. Map dependencies between modules.
5. Create or update ROADMAP.md.
6. Create or update ARCHITECTURE.md.
7. Update README.md only where necessary to reflect the verified product direction.
8. Preserve existing working functionality.
9. Add no fake or placeholder implementations.
10. Validate all documentation.
11. Verify that no Markdown document contains the forbidden character `U+2014`.
12. Present a prioritized implementation plan for Phase 1.

Do not create a release as part of this initial task.

Do not publish unreviewed changes.

---

# 20. DEFINITION OF DONE

The initial roadmap task is complete when:

- The repository has been audited.
- ROADMAP.md exists and reflects the real project.
- ARCHITECTURE.md describes the target architecture.
- Existing functionality is correctly classified.
- All development phases have acceptance criteria.
- Dependencies between phases are documented.
- Known technical limitations are recorded.
- README.md is consistent with the verified product direction.
- No Markdown document contains the forbidden em dash character.
- The roadmap is actionable by future OpenCode sessions.

Final objective:

Build rdktls into a vendor-neutral, Go-based Post-Quantum Cryptography Lifecycle Platform capable of discovering cryptographic assets, assessing readiness, planning migrations, applying authorized changes, validating real cryptographic behavior and continuously monitoring infrastructure posture.

The product must prioritize technical correctness, interoperability, operational safety and verifiable evidence over feature count.
