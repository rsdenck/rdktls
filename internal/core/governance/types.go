// Package governance implements Phase 11: Governance and Compliance for rdktls.
// It provides ownership tracking, findings lifecycle management, exceptions,
// audit trails, compliance evaluation, evidence export, and retention policies.
package governance

import (
	"fmt"
	"time"
)

// OwnershipType represents the type of ownership.
type OwnershipType string

const (
	// OwnershipTypeIndividual means an individual owns the asset.
	OwnershipTypeIndividual OwnershipType = "individual"
	// OwnershipTypeTeam means a team owns the asset.
	OwnershipTypeTeam OwnershipType = "team"
	// OwnershipTypeDepartment means a department owns the asset.
	OwnershipTypeDepartment OwnershipType = "department"
	// OwnershipTypeOrganization means the organization owns the asset.
	OwnershipTypeOrganization OwnershipType = "organization"
)

// Ownership represents ownership information for an asset.
type Ownership struct {
	// ID is a unique identifier for the ownership record.
	ID string `json:"id"`
	// AssetID identifies the asset.
	AssetID string `json:"assetId"`
	// Owner is the owner name or identifier.
	Owner string `json:"owner"`
	// OwnerType is the type of owner.
	OwnerType OwnershipType `json:"ownerType"`
	// Contact is the contact information.
	Contact string `json:"contact,omitempty"`
	// Responsibility is the responsibility description.
	Responsibility string `json:"responsibility,omitempty"`
	// AssignedAt is when ownership was assigned (RFC3339).
	AssignedAt string `json:"assignedAt,omitempty"`
	// ReviewedAt is when ownership was last reviewed (RFC3339).
	ReviewedAt string `json:"reviewedAt,omitempty"`
}

// NewOwnership creates a new Ownership record.
func NewOwnership(id, assetID, owner string, ownerType OwnershipType) *Ownership {
	now := time.Now().UTC().Format(time.RFC3339)
	return &Ownership{
		ID:         id,
		AssetID:    assetID,
		Owner:      owner,
		OwnerType:  ownerType,
		AssignedAt: now,
		ReviewedAt: now,
	}
}

// FindingLifecycleStatus represents the status of a finding in its lifecycle.
type FindingLifecycleStatus string

const (
	// FindingLifecycleStatusNew means the finding is new and unreviewed.
	FindingLifecycleStatusNew FindingLifecycleStatus = "new"
	// FindingLifecycleStatusReviewed means the finding has been reviewed.
	FindingLifecycleStatusReviewed FindingLifecycleStatus = "reviewed"
	// FindingLifecycleStatusAcknowledged means the finding has been acknowledged.
	FindingLifecycleStatusAcknowledged FindingLifecycleStatus = "acknowledged"
	// FindingLifecycleStatusInProgress means remediation is in progress.
	FindingLifecycleStatusInProgress FindingLifecycleStatus = "in_progress"
	// FindingLifecycleStatusResolved means the finding has been resolved.
	FindingLifecycleStatusResolved FindingLifecycleStatus = "resolved"
	// FindingLifecycleStatusClosed means the finding has been closed.
	FindingLifecycleStatusClosed FindingLifecycleStatus = "closed"
	// FindingLifecycleStatusReopened means the finding has been reopened.
	FindingLifecycleStatusReopened FindingLifecycleStatus = "reopened"
	// FindingLifecycleStatusFalsePositive means the finding was a false positive.
	FindingLifecycleStatusFalsePositive FindingLifecycleStatus = "false_positive"
)

// FindingLifecycle represents the lifecycle state of a finding.
type FindingLifecycle struct {
	// ID is a unique identifier for the lifecycle record.
	ID string `json:"id"`
	// FindingID identifies the finding.
	FindingID string `json:"findingId"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId"`
	// Status is the current lifecycle status.
	Status FindingLifecycleStatus `json:"status"`
	// Owner is who owns the finding resolution.
	Owner string `json:"owner,omitempty"`
	// AssignedAt is when the finding was assigned (RFC3339).
	AssignedAt string `json:"assignedAt,omitempty"`
	// UpdatedAt is when the lifecycle was last updated (RFC3339).
	UpdatedAt string `json:"updated_at,omitempty"`
	// ResolvedAt is when the finding was resolved (RFC3339).
	ResolvedAt string `json:"resolvedAt,omitempty"`
	// ClosedAt is when the finding was closed (RFC3339).
	ClosedAt string `json:"closedAt,omitempty"`
	// Notes are lifecycle notes.
	Notes []string `json:"notes,omitempty"`
}

// NewFindingLifecycle creates a new FindingLifecycle record.
func NewFindingLifecycle(id, findingID, assetID string, status FindingLifecycleStatus) *FindingLifecycle {
	now := time.Now().UTC().Format(time.RFC3339)
	return &FindingLifecycle{
		ID:         id,
		FindingID:  findingID,
		AssetID:    assetID,
		Status:     status,
		AssignedAt: now,
		UpdatedAt:  now,
		Notes:      []string{},
	}
}

// ExceptionType represents the type of exception.
type ExceptionType string

const (
	// ExceptionTypeTemporary means a temporary exception.
	ExceptionTypeTemporary ExceptionType = "temporary"
	// ExceptionTypePermanent means a permanent exception.
	ExceptionTypePermanent ExceptionType = "permanent"
	// ExceptionTypeConditional means a conditional exception.
	ExceptionTypeConditional ExceptionType = "conditional"
)

// Exception represents an exception to a policy or rule.
type Exception struct {
	// ID is a unique identifier for the exception.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId"`
	// RuleID identifies the rule being excepted.
	RuleID string `json:"ruleId"`
	// Type is the type of exception.
	Type ExceptionType `json:"type"`
	// Reason is the reason for the exception.
	Reason string `json:"reason"`
	// ApprovedBy is who approved the exception.
	ApprovedBy string `json:"approvedBy,omitempty"`
	// ApprovedAt is when the exception was approved (RFC3339).
	ApprovedAt string `json:"approvedAt,omitempty"`
	// ExpiresAt is when the exception expires (RFC3339).
	ExpiresAt string `json:"expiresAt,omitempty"`
	// ReviewedAt is when the exception was last reviewed (RFC3339).
	ReviewedAt string `json:"reviewedAt,omitempty"`
	// Status is the current status of the exception.
	Status ExceptionStatus `json:"status"`
}

// ExceptionStatus represents the status of an exception.
type ExceptionStatus string

const (
	// ExceptionStatusActive means the exception is active.
	ExceptionStatusActive ExceptionStatus = "active"
	// ExceptionStatusExpired means the exception has expired.
	ExceptionStatusExpired ExceptionStatus = "expired"
	// ExceptionStatusRevoked means the exception has been revoked.
	ExceptionStatusRevoked ExceptionStatus = "revoked"
	// ExceptionStatusPending means the exception is pending approval.
	ExceptionStatusPending ExceptionStatus = "pending"
)

// NewException creates a new Exception record.
func NewException(id, assetID, ruleID string, exceptionType ExceptionType, reason, approvedBy string) *Exception {
	now := time.Now().UTC().Format(time.RFC3339)
	return &Exception{
		ID:         id,
		AssetID:    assetID,
		RuleID:     ruleID,
		Type:       exceptionType,
		Reason:     reason,
		ApprovedBy: approvedBy,
		ApprovedAt: now,
		Status:     ExceptionStatusActive,
	}
}

// IsExpired returns whether the exception has expired.
func (e *Exception) IsExpired() bool {
	if e.ExpiresAt == "" {
		return false
	}
	expiresAt, err := time.Parse(time.RFC3339, e.ExpiresAt)
	if err != nil {
		return false
	}
	return time.Now().UTC().After(expiresAt)
}

// AuditTrailAction represents the type of audit trail action.
type AuditTrailAction string

const (
	// AuditTrailActionCreate means an asset or record was created.
	AuditTrailActionCreate AuditTrailAction = "create"
	// AuditTrailActionUpdate means an asset or record was updated.
	AuditTrailActionUpdate AuditTrailAction = "update"
	// AuditTrailActionDelete means an asset or record was deleted.
	AuditTrailActionDelete AuditTrailAction = "delete"
	// AuditTrailActionAccess means an asset or record was accessed.
	AuditTrailActionAccess AuditTrailAction = "access"
	// AuditTrailActionChange means a configuration or policy was changed.
	AuditTrailActionChange AuditTrailAction = "change"
	// AuditTrailActionException means an exception was granted or revoked.
	AuditTrailActionException AuditTrailAction = "exception"
)

// AuditTrailEntry represents an entry in the audit trail.
type AuditTrailEntry struct {
	// ID is a unique identifier for the audit entry.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId,omitempty"`
	// Action is the type of action performed.
	Action AuditTrailAction `json:"action"`
	// Actor is who performed the action.
	Actor string `json:"actor,omitempty"`
	// Description describes what happened.
	Description string `json:"description"`
	// Timestamp is when the action occurred (RFC3339).
	Timestamp string `json:"timestamp"`
	// Details contains additional details.
	Details map[string]interface{} `json:"evidence,omitempty"`
}

// NewAuditTrailEntry creates a new AuditTrailEntry.
func NewAuditTrailEntry(id, assetID string, action AuditTrailAction, actor, description string) *AuditTrailEntry {
	return &AuditTrailEntry{
		ID:          id,
		AssetID:     assetID,
		Action:      action,
		Actor:       actor,
		Description: description,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		Details:     map[string]interface{}{},
	}
}

// ComplianceStatus represents the compliance status of an asset.
type ComplianceStatus string

const (
	// ComplianceStatusCompliant means the asset is compliant.
	ComplianceStatusCompliant ComplianceStatus = "compliant"
	// ComplianceStatusNonCompliant means the asset is non-compliant.
	ComplianceStatusNonCompliant ComplianceStatus = "non_compliant"
	// ComplianceStatusPartiallyCompliant means the asset is partially compliant.
	ComplianceStatusPartiallyCompliant ComplianceStatus = "partially_compliant"
	// ComplianceStatusUnknown means the compliance status is unknown.
	ComplianceStatusUnknown ComplianceStatus = "unknown"
)

// ComplianceEvaluation represents a compliance evaluation result.
type ComplianceEvaluation struct {
	// ID is a unique identifier for the evaluation.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId"`
	// PolicyID identifies the policy being evaluated.
	PolicyID string `json:"policyId"`
	// Status is the compliance status.
	Status ComplianceStatus `json:"status"`
	// Score is the compliance score (0-100).
	Score int `json:"score,omitempty"`
	// Details contains evaluation details.
	Details map[string]interface{} `json:"details,omitempty"`
	// EvaluatedAt is when the evaluation was performed (RFC3339).
	EvaluatedAt string `json:"evaluatedAt,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewComplianceEvaluation creates a new ComplianceEvaluation.
func NewComplianceEvaluation(id, assetID, policyID string, status ComplianceStatus, score int) *ComplianceEvaluation {
	return &ComplianceEvaluation{
		ID:          id,
		AssetID:     assetID,
		PolicyID:    policyID,
		Status:      status,
		Score:       score,
		EvaluatedAt: time.Now().UTC().Format(time.RFC3339),
		Details:     map[string]interface{}{},
		Evidence:    map[string]interface{}{},
	}
}

// EvidenceExportFormat represents the format for evidence export.
type EvidenceExportFormat string

const (
	// EvidenceExportFormatJSON means JSON format.
	EvidenceExportFormatJSON EvidenceExportFormat = "json"
	// EvidenceExportFormatCSV means CSV format.
	EvidenceExportFormatCSV EvidenceExportFormat = "csv"
	// EvidenceExportFormatPDF means PDF format.
	EvidenceExportFormatPDF EvidenceExportFormat = "pdf"
)

// EvidenceExport represents an evidence export request or result.
type EvidenceExport struct {
	// ID is a unique identifier for the export.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId,omitempty"`
	// Format is the export format.
	Format EvidenceExportFormat `json:"format"`
	// Status is the export status.
	Status EvidenceExportStatus `json:"status"`
	// CreatedAt is when the export was created (RFC3339).
	CreatedAt string `json:"createdAt,omitempty"`
	// CompletedAt is when the export was completed (RFC3339).
	CompletedAt string `json:"completed_at,omitempty"`
	// DownloadURL is the URL to download the export.
	DownloadURL string `json:"downloadUrl,omitempty"`
}

// EvidenceExportStatus represents the status of an evidence export.
type EvidenceExportStatus string

const (
	// EvidenceExportStatusPending means the export is pending.
	EvidenceExportStatusPending EvidenceExportStatus = "pending"
	// EvidenceExportStatusCompleted means the export is completed.
	EvidenceExportStatusCompleted EvidenceExportStatus = "completed"
	// EvidenceExportStatusFailed means the export failed.
	EvidenceExportStatusFailed EvidenceExportStatus = "failed"
)

// NewEvidenceExport creates a new EvidenceExport.
func NewEvidenceExport(id, assetID string, format EvidenceExportFormat) *EvidenceExport {
	return &EvidenceExport{
		ID:        id,
		AssetID:   assetID,
		Format:    format,
		Status:    EvidenceExportStatusPending,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
}

// RetentionPolicy represents a data retention policy.
type RetentionPolicy struct {
	// ID is a unique identifier for the retention policy.
	ID string `json:"id"`
	// Name is a human-readable policy name.
	Name string `json:"name"`
	// Description describes the policy.
	Description string `json:"description,omitempty"`
	// DataType is the type of data covered by the policy.
	DataType string `json:"dataType"`
	// RetentionPeriod is the retention period (e.g., "1y", "6m", "30d").
	RetentionPeriod string `json:"retentionPeriod"`
	// Enabled indicates whether the policy is enabled.
	Enabled bool `json:"enabled"`
	// CreatedAt is when the policy was created (RFC3339).
	CreatedAt string `json:"createdAt,omitempty"`
}

// NewRetentionPolicy creates a new RetentionPolicy.
func NewRetentionPolicy(id, name, dataType, retentionPeriod string) *RetentionPolicy {
	return &RetentionPolicy{
		ID:              id,
		Name:            name,
		Description:     "",
		DataType:        dataType,
		RetentionPeriod: retentionPeriod,
		Enabled:         true,
		CreatedAt:       time.Now().UTC().Format(time.RFC3339),
	}
}

// GovernanceManager manages governance and compliance operations.
type GovernanceManager struct {
	ownerships  map[string]*Ownership
	lifecycles  map[string]*FindingLifecycle
	exceptions  map[string]*Exception
	auditTrail  []*AuditTrailEntry
	evaluations map[string]*ComplianceEvaluation
	exports     map[string]*EvidenceExport
	retentions  map[string]*RetentionPolicy
	nextID      int
}

// NewGovernanceManager creates a new GovernanceManager.
func NewGovernanceManager() *GovernanceManager {
	return &GovernanceManager{
		ownerships:  make(map[string]*Ownership),
		lifecycles:  make(map[string]*FindingLifecycle),
		exceptions:  make(map[string]*Exception),
		auditTrail:  []*AuditTrailEntry{},
		evaluations: make(map[string]*ComplianceEvaluation),
		exports:     make(map[string]*EvidenceExport),
		retentions:  make(map[string]*RetentionPolicy),
		nextID:      0,
	}
}

// nextID generates a unique ID.
func (m *GovernanceManager) generateID() string {
	m.nextID++
	return fmt.Sprintf("gov-%d", m.nextID)
}

// CreateOwnership creates a new ownership record.
func (m *GovernanceManager) CreateOwnership(assetID, owner string, ownerType OwnershipType) *Ownership {
	id := m.generateID()
	ownership := NewOwnership(id, assetID, owner, ownerType)
	m.ownerships[id] = ownership
	m.addAuditTrail(assetID, string(AuditTrailActionCreate), "system", fmt.Sprintf("Ownership assigned to %s", owner))
	return ownership
}

// GetOwnership returns an ownership by ID.
func (m *GovernanceManager) GetOwnership(id string) (*Ownership, bool) {
	o, ok := m.ownerships[id]
	return o, ok
}

// ListOwnerships returns all ownerships.
func (m *GovernanceManager) ListOwnerships() []*Ownership {
	ownerships := make([]*Ownership, 0, len(m.ownerships))
	for _, o := range m.ownerships {
		ownerships = append(ownerships, o)
	}
	return ownerships
}

// CreateLifecycle creates a new finding lifecycle record.
func (m *GovernanceManager) CreateLifecycle(findingID, assetID string, status FindingLifecycleStatus) *FindingLifecycle {
	id := m.generateID()
	lifecycle := NewFindingLifecycle(id, findingID, assetID, status)
	m.lifecycles[id] = lifecycle
	m.addAuditTrail(assetID, string(AuditTrailActionCreate), "system", fmt.Sprintf("Finding lifecycle created: %s", status))
	return lifecycle
}

// GetLifecycle returns a lifecycle by ID.
func (m *GovernanceManager) GetLifecycle(id string) (*FindingLifecycle, bool) {
	l, ok := m.lifecycles[id]
	return l, ok
}

// UpdateLifecycleStatus updates the status of a finding lifecycle.
func (m *GovernanceManager) UpdateLifecycleStatus(id string, status FindingLifecycleStatus, notes ...string) error {
	l, ok := m.lifecycles[id]
	if !ok {
		return fmt.Errorf("lifecycle %s not found", id)
	}
	l.Status = status
	l.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if status == FindingLifecycleStatusResolved {
		l.ResolvedAt = l.UpdatedAt
	}
	if status == FindingLifecycleStatusClosed {
		l.ClosedAt = l.UpdatedAt
	}
	if len(notes) > 0 {
		l.Notes = append(l.Notes, notes...)
	}
	m.addAuditTrail(l.AssetID, string(AuditTrailActionUpdate), "system", fmt.Sprintf("Finding lifecycle status changed to %s", status))
	return nil
}

// CreateException creates a new exception.
func (m *GovernanceManager) CreateException(assetID, ruleID string, exceptionType ExceptionType, reason, approvedBy string) *Exception {
	id := m.generateID()
	exception := NewException(id, assetID, ruleID, exceptionType, reason, approvedBy)
	m.exceptions[id] = exception
	m.addAuditTrail(assetID, string(AuditTrailActionException), approvedBy, fmt.Sprintf("Exception granted: %s", reason))
	return exception
}

// GetException returns an exception by ID.
func (m *GovernanceManager) GetException(id string) (*Exception, bool) {
	e, ok := m.exceptions[id]
	return e, ok
}

// ListExceptions returns all exceptions.
func (m *GovernanceManager) ListExceptions() []*Exception {
	exceptions := make([]*Exception, 0, len(m.exceptions))
	for _, e := range m.exceptions {
		exceptions = append(exceptions, e)
	}
	return exceptions
}

// GetActiveExceptions returns all active exceptions.
func (m *GovernanceManager) GetActiveExceptions() []*Exception {
	var exceptions []*Exception
	for _, e := range m.exceptions {
		if e.Status == ExceptionStatusActive && !e.IsExpired() {
			exceptions = append(exceptions, e)
		}
	}
	return exceptions
}

// CreateEvaluation creates a new compliance evaluation.
func (m *GovernanceManager) CreateEvaluation(assetID, policyID string, status ComplianceStatus, score int) *ComplianceEvaluation {
	id := m.generateID()
	evaluation := NewComplianceEvaluation(id, assetID, policyID, status, score)
	m.evaluations[id] = evaluation
	m.addAuditTrail(assetID, string(AuditTrailActionChange), "system", fmt.Sprintf("Compliance evaluation: %s (score: %d)", status, score))
	return evaluation
}

// GetEvaluation returns an evaluation by ID.
func (m *GovernanceManager) GetEvaluation(id string) (*ComplianceEvaluation, bool) {
	e, ok := m.evaluations[id]
	return e, ok
}

// ListEvaluations returns all evaluations.
func (m *GovernanceManager) ListEvaluations() []*ComplianceEvaluation {
	evaluations := make([]*ComplianceEvaluation, 0, len(m.evaluations))
	for _, e := range m.evaluations {
		evaluations = append(evaluations, e)
	}
	return evaluations
}

// CreateExport creates a new evidence export.
func (m *GovernanceManager) CreateExport(assetID string, format EvidenceExportFormat) *EvidenceExport {
	id := m.generateID()
	export := NewEvidenceExport(id, assetID, format)
	m.exports[id] = export
	return export
}

// GetExport returns an export by ID.
func (m *GovernanceManager) GetExport(id string) (*EvidenceExport, bool) {
	e, ok := m.exports[id]
	return e, ok
}

// CreateRetentionPolicy creates a new retention policy.
func (m *GovernanceManager) CreateRetentionPolicy(name, dataType, retentionPeriod string) *RetentionPolicy {
	id := m.generateID()
	policy := NewRetentionPolicy(id, name, dataType, retentionPeriod)
	m.retentions[id] = policy
	return policy
}

// GetRetentionPolicy returns a retention policy by ID.
func (m *GovernanceManager) GetRetentionPolicy(id string) (*RetentionPolicy, bool) {
	p, ok := m.retentions[id]
	return p, ok
}

// ListRetentionPolicies returns all retention policies.
func (m *GovernanceManager) ListRetentionPolicies() []*RetentionPolicy {
	policies := make([]*RetentionPolicy, 0, len(m.retentions))
	for _, p := range m.retentions {
		policies = append(policies, p)
	}
	return policies
}

// AddAuditTrail adds an entry to the audit trail.
func (m *GovernanceManager) addAuditTrail(assetID, action, actor, description string) {
	id := m.generateID()
	entry := NewAuditTrailEntry(id, assetID, AuditTrailAction(action), actor, description)
	m.auditTrail = append(m.auditTrail, entry)
}

// GetAuditTrail returns all audit trail entries.
func (m *GovernanceManager) GetAuditTrail() []*AuditTrailEntry {
	return m.auditTrail
}

// GetAssetAuditTrail returns audit trail entries for a specific asset.
func (m *GovernanceManager) GetAssetAuditTrail(assetID string) []*AuditTrailEntry {
	var entries []*AuditTrailEntry
	for _, entry := range m.auditTrail {
		if entry.AssetID == assetID {
			entries = append(entries, entry)
		}
	}
	return entries
}

// GetOpenFindingsCount returns the number of open findings.
func (m *GovernanceManager) GetOpenFindingsCount() int {
	count := 0
	for _, l := range m.lifecycles {
		if l.Status != FindingLifecycleStatusResolved && l.Status != FindingLifecycleStatusClosed && l.Status != FindingLifecycleStatusFalsePositive {
			count++
		}
	}
	return count
}

// GetCompliantAssetsCount returns the number of compliant assets.
func (m *GovernanceManager) GetCompliantAssetsCount() int {
	count := 0
	for _, e := range m.evaluations {
		if e.Status == ComplianceStatusCompliant {
			count++
		}
	}
	return count
}

// GetNonCompliantAssetsCount returns the number of non-compliant assets.
func (m *GovernanceManager) GetNonCompliantAssetsCount() int {
	count := 0
	for _, e := range m.evaluations {
		if e.Status == ComplianceStatusNonCompliant {
			count++
		}
	}
	return count
}
