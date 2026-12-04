// Package remediation implements the Phase 6 Configuration and Remediation
// engine for rdktls. It provides safe configuration backup, apply, rollback,
// and verification for TLS/web server configurations with explicit authorization.
package remediation

import (
	"fmt"
	"time"
)

// OperationType represents the type of remediation operation.
type OperationType string

const (
	// OperationTypeInspect means read-only inspection of configuration.
	OperationTypeInspect OperationType = "inspect"
	// OperationTypeGenerate means generate a managed configuration snippet.
	OperationTypeGenerate OperationType = "generate"
	// OperationTypeValidate means validate a configuration without applying.
	OperationTypeValidate OperationType = "validate"
	// OperationTypeApply means apply a configuration change.
	OperationTypeApply OperationType = "apply"
	// OperationTypeRollback means roll back a previous configuration change.
	OperationTypeRollback OperationType = "rollback"
	// OperationTypeVerify means verify that a configuration is correct.
	OperationTypeVerify OperationType = "verify"
)

// OperationStatus represents the current state of a remediation operation.
type OperationStatus string

const (
	// OperationStatusPending means the operation has not yet been executed.
	OperationStatusPending OperationStatus = "pending"
	// OperationStatusAuthorized means the operation has been authorized to proceed.
	OperationStatusAuthorized OperationStatus = "authorized"
	// OperationStatusInProgress means the operation is currently being executed.
	OperationStatusInProgress OperationStatus = "in_progress"
	// OperationStatusCompleted means the operation completed successfully.
	OperationStatusCompleted OperationStatus = "completed"
	// OperationStatusFailed means the operation failed during execution.
	OperationStatusFailed OperationStatus = "failed"
	// OperationStatusRolledBack means the operation was rolled back.
	OperationStatusRolledBack OperationStatus = "rolled_back"
	// OperationStatusCancelled means the operation was cancelled before completion.
	OperationStatusCancelled OperationStatus = "cancelled"
)

// ServerType represents the type of web server being configured.
type ServerType string

const (
	// ServerTypeNginx represents NGINX web server.
	ServerTypeNginx ServerType = "nginx"
	// ServerTypeApache represents Apache HTTP Server.
	ServerTypeApache ServerType = "apache"
	// ServerTypeOpenSSL represents OpenSSL configuration.
	ServerTypeOpenSSL ServerType = "openssl"
	// ServerTypeWolfSSL represents wolfSSL configuration.
	ServerTypeWolfSSL ServerType = "wolfssl"
)

// Backup represents a configuration backup taken before applying changes.
type Backup struct {
	// ID is a unique identifier for the backup.
	ID string `json:"id"`
	// ServerType is the type of server backed up.
	ServerType ServerType `json:"serverType"`
	// ConfigPath is the path to the original configuration file.
	ConfigPath string `json:"configPath"`
	// ConfigContent is the original configuration content.
	ConfigContent string `json:"configContent,omitempty"`
	// CreatedAt is when the backup was created (RFC3339).
	CreatedAt string `json:"createdAt"`
	// Checksum is a hash of the original config for integrity verification.
	Checksum string `json:"checksum,omitempty"`
}

// NewBackup creates a new Backup.
func NewBackup(id, serverType, configPath, configContent, checksum string) *Backup {
	return &Backup{
		ID:            id,
		ServerType:    ServerType(serverType),
		ConfigPath:    configPath,
		ConfigContent: configContent,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		Checksum:      checksum,
	}
}

// RemediationStep represents a single step in a remediation operation.
type RemediationStep struct {
	// ID is a unique identifier for the step.
	ID string `json:"id"`
	// Operation is the type of operation being performed.
	Operation OperationType `json:"operation"`
	// ServerType is the type of server being configured.
	ServerType ServerType `json:"serverType"`
	// Description describes what the step does.
	Description string `json:"description"`
	// Status is the current state of the step.
	Status OperationStatus `json:"status"`
	// TargetPath is the path to the configuration file being modified.
	TargetPath string `json:"targetPath,omitempty"`
	// BackupID references the backup taken before this step.
	BackupID string `json:"backupID,omitempty"`
	// Snippet is the managed configuration snippet to apply.
	Snippet string `json:"snippet,omitempty"`
	// ValidationResult contains the result of validating the configuration.
	ValidationResult string `json:"validationResult,omitempty"`
	// Error is the error if the step failed.
	Error string `json:"error,omitempty"`
	// StartedAt is when the step started (RFC3339).
	StartedAt string `json:"startedAt,omitempty"`
	// CompletedAt is when the step completed (RFC3339).
	CompletedAt string `json:"completedAt,omitempty"`
}

// NewRemediationStep creates a new RemediationStep.
func NewRemediationStep(id, operation, serverType, description string) *RemediationStep {
	return &RemediationStep{
		ID:          id,
		Operation:   OperationType(operation),
		ServerType:  ServerType(serverType),
		Description: description,
		Status:      OperationStatusPending,
	}
}

// RemediationPlan represents a complete remediation plan.
type RemediationPlan struct {
	// ID is a unique identifier for the plan.
	ID string `json:"id"`
	// Name is a human-readable plan name.
	Name string `json:"name"`
	// Description describes the plan purpose.
	Description string `json:"description"`
	// ServerType is the type of server being configured.
	ServerType ServerType `json:"serverType"`
	// Status is the current state of the plan.
	Status OperationStatus `json:"status"`
	// Steps are the ordered actions in the plan.
	Steps []*RemediationStep `json:"steps"`
	// Backup is the backup taken before applying changes.
	Backup *Backup `json:"backup,omitempty"`
	// Authorized indicates whether explicit authorization has been given.
	Authorized bool `json:"authorized"`
	// AuthorizationToken is the token used to authorize the plan.
	AuthorizationToken string `json:"authorizationToken,omitempty"`
	// CreatedAt is when the plan was created (RFC3339).
	CreatedAt string `json:"createdAt"`
	// UpdatedAt is when the plan was last modified (RFC3339).
	UpdatedAt string `json:"updated_at"`
	// CompletedAt is when the plan was completed (RFC3339).
	CompletedAt string `json:"completedAt,omitempty"`
}

// NewRemediationPlan creates a new RemediationPlan.
func NewRemediationPlan(id, name, description, serverType string) *RemediationPlan {
	now := time.Now().UTC().Format(time.RFC3339)
	return &RemediationPlan{
		ID:          id,
		Name:        name,
		Description: description,
		ServerType:  ServerType(serverType),
		Status:      OperationStatusPending,
		Steps:       []*RemediationStep{},
		CreatedAt:   now,
		UpdatedAt:   now,
	}
}

// AddStep adds a step to the plan.
func (p *RemediationPlan) AddStep(step *RemediationStep) {
	p.Steps = append(p.Steps, step)
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// IsComplete returns whether all steps in the plan are completed.
func (p *RemediationPlan) IsComplete() bool {
	if len(p.Steps) == 0 {
		return false
	}
	for _, step := range p.Steps {
		if step.Status != OperationStatusCompleted && step.Status != OperationStatusCancelled {
			return false
		}
	}
	return true
}

// Authorize marks the plan as authorized with the given token.
func (p *RemediationPlan) Authorize(token string) error {
	if p.Status != OperationStatusPending {
		return fmt.Errorf("cannot authorize plan in status %s", p.Status)
	}
	p.Authorized = true
	p.AuthorizationToken = token
	p.Status = OperationStatusAuthorized
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// CanApply checks if the plan can be applied (authorized and pending steps exist).
func (p *RemediationPlan) CanApply() bool {
	return p.Authorized && p.Status == OperationStatusAuthorized
}

// Progress returns the percentage of steps completed.
func (p *RemediationPlan) Progress() float64 {
	if len(p.Steps) == 0 {
		return 0
	}
	completed := 0
	for _, step := range p.Steps {
		if step.Status == OperationStatusCompleted {
			completed++
		}
	}
	return float64(completed) / float64(len(p.Steps)) * 100
}

// ManagedSnippet represents a configuration snippet ready to be applied.
type ManagedSnippet struct {
	// ServerType is the type of server this snippet is for.
	ServerType ServerType `json:"serverType"`
	// Content is the configuration snippet content.
	Content string `json:"content"`
	// Description describes what the snippet does.
	Description string `json:"description,omitempty"`
	// GeneratedAt is when the snippet was generated (RFC3339).
	GeneratedAt string `json:"generatedAt"`
	// ValidationWarnings lists any warnings from validation.
	ValidationWarnings []string `json:"validationWarnings,omitempty"`
}

// NewManagedSnippet creates a new ManagedSnippet.
func NewManagedSnippet(serverType ServerType, content, description string, warnings ...string) *ManagedSnippet {
	return &ManagedSnippet{
		ServerType:         serverType,
		Content:            content,
		Description:        description,
		GeneratedAt:        time.Now().UTC().Format(time.RFC3339),
		ValidationWarnings: warnings,
	}
}

// DryRunResult represents the result of a dry-run operation.
type DryRunResult struct {
	// WouldApply indicates whether the operation would apply changes.
	WouldApply bool `json:"wouldApply"`
	// Changes describes what changes would be made.
	Changes []string `json:"changes,omitempty"`
	// Warnings lists any warnings.
	Warnings []string `json:"warnings,omitempty"`
	// Snippet is the snippet that would be applied.
	Snippet string `json:"snippet,omitempty"`
}

// NewDryRunResult creates a new DryRunResult.
func NewDryRunResult(wouldApply bool, changes, warnings []string, snippet string) *DryRunResult {
	return &DryRunResult{
		WouldApply: wouldApply,
		Changes:    changes,
		Warnings:   warnings,
		Snippet:    snippet,
	}
}
