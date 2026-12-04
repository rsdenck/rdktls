// Package migration implements the Phase 5 Migration Planner for rdktls.
// It provides finding prioritization, dependency/compatibility analysis,
// remediation suggestions, sequencing, dry-run, rollback planning, and plan
// persistence for migrating TLS/PQC/certificate configurations.
package migration

import (
	"time"
)

// PlanStatus represents the current state of a migration plan.
type PlanStatus string

const (
	// PlanStatusDraft means the plan is being created and not yet submitted.
	PlanStatusDraft PlanStatus = "draft"
	// PlanStatusSubmitted means the plan has been submitted for review.
	PlanStatusSubmitted PlanStatus = "submitted"
	// PlanStatusApproved means the plan has been approved for execution.
	PlanStatusApproved PlanStatus = "approved"
	// PlanStatusInProgress means the plan is currently being executed.
	PlanStatusInProgress PlanStatus = "in_progress"
	// PlanStatusCompleted means the plan has been fully executed.
	PlanStatusCompleted PlanStatus = "completed"
	// PlanStatusFailed means the plan execution failed.
	PlanStatusFailed PlanStatus = "failed"
	// PlanStatusRolledBack means the plan was rolled back.
	PlanStatusRolledBack PlanStatus = "rolled_back"
	// PlanStatusCancelled means the plan was cancelled before completion.
	PlanStatusCancelled PlanStatus = "cancelled"
)

// StepStatus represents the current state of a migration step.
type StepStatus string

const (
	// StepStatusPending means the step has not yet been executed.
	StepStatusPending StepStatus = "pending"
	// StepStatusApproved means the step has been approved for execution.
	StepStatusApproved StepStatus = "approved"
	// StepStatusInProgress means the step is currently being executed.
	StepStatusInProgress StepStatus = "in_progress"
	// StepStatusCompleted means the step has been completed.
	StepStatusCompleted StepStatus = "completed"
	// StepStatusFailed means the step failed during execution.
	StepStatusFailed StepStatus = "failed"
	// StepStatusSkipped means the step was skipped.
	StepStatusSkipped StepStatus = "skipped"
	// StepStatusRolledBack means the step was rolled back.
	StepStatusRolledBack StepStatus = "rolled_back"
	// StepStatusBlocked means the step is blocked by a dependency.
	StepStatusBlocked StepStatus = "blocked"
)

// Priority represents the priority level of a finding or step.
type Priority string

const (
	// PriorityCritical means immediate action is required.
	PriorityCritical Priority = "critical"
	// PriorityHigh means action should be taken soon.
	PriorityHigh Priority = "high"
	// PriorityMedium means action should be planned.
	PriorityMedium Priority = "medium"
	// PriorityLow means action is optional.
	PriorityLow Priority = "low"
)

// Finding represents a migration-relevant finding from assessment.
type Finding struct {
	// ID is a unique identifier for the finding.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId"`
	// Type is the category of the finding.
	Type string `json:"type"`
	// Description describes the finding.
	Description string `json:"description"`
	// Priority is the priority level for addressing this finding.
	Priority Priority `json:"priority"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
	// Recommendation provides remediation guidance.
	Recommendation string `json:"recommendation,omitempty"`
	// Blockers lists known blockers for remediation.
	Blockers []string `json:"blockers,omitempty"`
	// DetectedAt is when the finding was detected (RFC3339).
	DetectedAt string `json:"detectedAt,omitempty"`
}

// Step represents a single action in a migration plan.
type Step struct {
	// ID is a unique identifier for the step.
	ID string `json:"id"`
	// Name is a human-readable step name.
	Name string `json:"name"`
	// Description describes what the step does.
	Description string `json:"description"`
	// AssetID identifies the target asset.
	AssetID string `json:"assetId"`
	// FindingIDs references the findings this step addresses.
	FindingIDs []string `json:"findingIds,omitempty"`
	// Dependencies lists step IDs that must complete before this step.
	Dependencies []string `json:"dependencies,omitempty"`
	// Status is the current state of the step.
	Status StepStatus `json:"status"`
	// Priority is the priority level of the step.
	Priority Priority `json:"priority"`
	// Command is the command to execute (for dry-run display).
	Command string `json:"command,omitempty"`
	// RollbackCommand is the command to roll back this step.
	RollbackCommand string `json:"rollbackCommand,omitempty"`
	// EstimatedDuration is the estimated time to complete (e.g., "5m").
	EstimatedDuration string `json:"estimatedDuration,omitempty"`
	// StartedAt is when the step started (RFC3339).
	StartedAt string `json:"startedAt,omitempty"`
	// CompletedAt is when the step completed (RFC3339).
	CompletedAt string `json:"completedAt,omitempty"`
	// Output is the output from step execution.
	Output string `json:"output,omitempty"`
	// Error is the error if the step failed.
	Error string `json:"error,omitempty"`
}

// Plan represents a complete migration plan.
type Plan struct {
	// ID is a unique identifier for the plan.
	ID string `json:"id"`
	// Name is a human-readable plan name.
	Name string `json:"name"`
	// Description describes the plan purpose.
	Description string `json:"description"`
	// Status is the current state of the plan.
	Status PlanStatus `json:"status"`
	// Steps are the ordered actions in the plan.
	Steps []Step `json:"steps"`
	// Findings are the findings this plan addresses.
	Findings []Finding `json:"findings"`
	// CreatedAt is when the plan was created (RFC3339).
	CreatedAt string `json:"created_at"`
	// UpdatedAt is when the plan was last modified (RFC3339).
	UpdatedAt string `json:"updated_at"`
	// ApprovedAt is when the plan was approved (RFC3339).
	ApprovedAt string `json:"approvedAt,omitempty"`
	// CompletedAt is when the plan was completed (RFC3339).
	CompletedAt string `json:"completedAt,omitempty"`
	// RollbackAt is when the plan was rolled back (RFC3339).
	RollbackAt string `json:"rollbackAt,omitempty"`
}

// NewPlan creates a new Plan with default timestamps.
func NewPlan(id, name, description string) *Plan {
	now := time.Now().UTC().Format(time.RFC3339)
	return &Plan{
		ID:          id,
		Name:        name,
		Description: description,
		Status:      PlanStatusDraft,
		Steps:       []Step{},
		Findings:    []Finding{},
		CreatedAt:   now,
		UpdatedAt:   now,
	}
}

// NewStep creates a new Step.
func NewStep(id, name, description, assetID string, priority Priority) Step {
	return Step{
		ID:           id,
		Name:         name,
		Description:  description,
		AssetID:      assetID,
		Status:       StepStatusPending,
		Priority:     priority,
		Dependencies: []string{},
		FindingIDs:   []string{},
	}
}

// NewFinding creates a new Finding.
func NewFinding(id, assetID, findingType, description string, priority Priority) Finding {
	return Finding{
		ID:          id,
		AssetID:     assetID,
		Type:        findingType,
		Description: description,
		Priority:    priority,
		Evidence:    map[string]interface{}{},
		Blockers:    []string{},
		DetectedAt:  time.Now().UTC().Format(time.RFC3339),
	}
}

// IsComplete returns whether all steps in the plan are completed.
func (p *Plan) IsComplete() bool {
	if len(p.Steps) == 0 {
		return false
	}
	for _, step := range p.Steps {
		if step.Status != StepStatusCompleted && step.Status != StepStatusSkipped {
			return false
		}
	}
	return true
}

// PendingSteps returns the steps that are pending or blocked.
func (p *Plan) PendingSteps() []Step {
	var pending []Step
	for _, step := range p.Steps {
		if step.Status == StepStatusPending || step.Status == StepStatusBlocked {
			pending = append(pending, step)
		}
	}
	return pending
}

// CompletedSteps returns the steps that are completed.
func (p *Plan) CompletedSteps() []Step {
	var completed []Step
	for _, step := range p.Steps {
		if step.Status == StepStatusCompleted {
			completed = append(completed, step)
		}
	}
	return completed
}

// FailedSteps returns the steps that have failed.
func (p *Plan) FailedSteps() []Step {
	var failed []Step
	for _, step := range p.Steps {
		if step.Status == StepStatusFailed {
			failed = append(failed, step)
		}
	}
	return failed
}

// CanExecuteStep checks if a step can be executed (all dependencies completed).
func (p *Plan) CanExecuteStep(stepID string) bool {
	stepMap := make(map[string]Step)
	for _, s := range p.Steps {
		stepMap[s.ID] = s
	}
	step, ok := stepMap[stepID]
	if !ok {
		return false
	}
	for _, depID := range step.Dependencies {
		dep, ok := stepMap[depID]
		if !ok {
			return false
		}
		if dep.Status != StepStatusCompleted {
			return false
		}
	}
	return true
}

// NextExecutableSteps returns the steps that can be executed next.
func (p *Plan) NextExecutableSteps() []Step {
	var next []Step
	for _, step := range p.Steps {
		if step.Status == StepStatusPending && p.CanExecuteStep(step.ID) {
			next = append(next, step)
		}
	}
	return next
}

// PrioritizeFindings sorts findings by priority (critical first).
func PrioritizeFindings(findings []Finding) []Finding {
	priorityOrder := map[Priority]int{
		PriorityCritical: 0,
		PriorityHigh:     1,
		PriorityMedium:   2,
		PriorityLow:      3,
	}
	result := make([]Finding, len(findings))
	copy(result, findings)
	for i := 0; i < len(result); i++ {
		for j := i + 1; j < len(result); j++ {
			pi, ok1 := priorityOrder[result[i].Priority]
			pj, ok2 := priorityOrder[result[j].Priority]
			if !ok1 {
				pi = 99
			}
			if !ok2 {
				pj = 99
			}
			if pi > pj || (pi == pj && result[i].ID > result[j].ID) {
				result[i], result[j] = result[j], result[i]
			}
		}
	}
	return result
}

// PlanProgress returns the percentage of steps completed.
func (p *Plan) PlanProgress() float64 {
	if len(p.Steps) == 0 {
		return 0
	}
	completed := 0
	for _, step := range p.Steps {
		if step.Status == StepStatusCompleted || step.Status == StepStatusSkipped {
			completed++
		}
	}
	return float64(completed) / float64(len(p.Steps)) * 100
}

// CanRollbackStep checks if a step can be rolled back (must be completed and have a rollback command).
func (p *Plan) CanRollbackStep(stepID string) bool {
	stepMap := make(map[string]Step)
	for _, s := range p.Steps {
		stepMap[s.ID] = s
	}
	step, ok := stepMap[stepID]
	if !ok {
		return false
	}
	return step.Status == StepStatusCompleted && step.RollbackCommand != ""
}
