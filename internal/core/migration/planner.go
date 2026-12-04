// Package migration provides the migration planner for Phase 5 Migration Planner.
package migration

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Planner builds migration plans from findings and policy evaluations.
type Planner struct {
	nextID int
}

// NewPlanner creates a new Planner.
func NewPlanner() *Planner {
	return &Planner{}
}

func (pl *Planner) nextPlanID() string {
	pl.nextID++
	return fmt.Sprintf("plan-%d", pl.nextID)
}

func (pl *Planner) nextStepID() string {
	pl.nextID++
	return fmt.Sprintf("step-%d", pl.nextID)
}

// CreatePlan creates a new migration plan from findings and policy result.
func (pl *Planner) CreatePlan(name, description string, findings []Finding, policyViolations []string) *Plan {
	plan := NewPlan(pl.nextPlanID(), name, description)
	plan.Findings = append(plan.Findings, findings...)

	prioritized := PrioritizeFindings(findings)

	for i, finding := range prioritized {
		stepID := pl.nextStepID()
		command := buildRemediationCommand(finding)
		rollbackCommand := buildRollbackCommand(finding)

		step := NewStep(stepID, finding.Description, finding.Description, finding.AssetID, finding.Priority)
		step.FindingIDs = []string{finding.ID}
		step.Command = command
		step.RollbackCommand = rollbackCommand
		step.Status = StepStatusPending

		_ = i
		plan.Steps = append(plan.Steps, step)
	}

	for i := range policyViolations {
		stepID := pl.nextStepID()
		step := NewStep(stepID, "Resolve policy violation: "+policyViolations[i], policyViolations[i], "", PriorityHigh)
		step.Command = "rdktls policy evaluate --mode advisory"
		step.Status = StepStatusPending
		plan.Steps = append(plan.Steps, step)
	}

	sort.Slice(plan.Steps, func(i, j int) bool {
		pi := priorityRank(plan.Steps[i].Priority)
		pj := priorityRank(plan.Steps[j].Priority)
		if pi != pj {
			return pi < pj
		}
		return plan.Steps[i].ID < plan.Steps[j].ID
	})

	return plan
}

func priorityRank(p Priority) int {
	switch p {
	case PriorityCritical:
		return 0
	case PriorityHigh:
		return 1
	case PriorityMedium:
		return 2
	case PriorityLow:
		return 3
	default:
		return 99
	}
}

func buildRemediationCommand(finding Finding) string {
	switch finding.Type {
	case "tls_version":
		return fmt.Sprintf("rdktls scan --domain %s --engine native", finding.AssetID)
	case "pqc_support":
		return fmt.Sprintf("rdktls pqc --domain %s --group X25519MLKEM768 --engine native", finding.AssetID)
	case "certificate":
		return fmt.Sprintf("rdktls certificate --domain %s --engine native", finding.AssetID)
	default:
		return fmt.Sprintf("rdktls scan --domain %s --engine native", finding.AssetID)
	}
}

func buildRollbackCommand(finding Finding) string {
	return fmt.Sprintf("rdktls scan --domain %s --engine native", finding.AssetID)
}

// DryRun simulates executing the plan without making changes.
func (pl *Planner) DryRun(plan *Plan) ([]Step, error) {
	if plan == nil {
		return nil, fmt.Errorf("plan is nil")
	}

	var simulated []Step
	for _, step := range plan.Steps {
		simulatedStep := step
		simulatedStep.Status = StepStatusApproved
		simulatedStep.Output = fmt.Sprintf("[dry-run] would execute: %s", step.Command)
		simulated = append(simulated, simulatedStep)
	}
	return simulated, nil
}

// ApprovePlan marks the plan as approved.
func (pl *Planner) ApprovePlan(plan *Plan) error {
	if plan == nil {
		return fmt.Errorf("plan is nil")
	}
	if plan.Status != PlanStatusDraft && plan.Status != PlanStatusSubmitted {
		return fmt.Errorf("cannot approve plan in status %s", plan.Status)
	}
	plan.Status = PlanStatusApproved
	now := time.Now().UTC().Format(time.RFC3339)
	plan.ApprovedAt = now
	plan.UpdatedAt = now
	return nil
}

// ExecuteStep marks a step as in-progress or completed.
func (pl *Planner) ExecuteStep(plan *Plan, stepID string, output string, err error) error {
	if plan == nil {
		return fmt.Errorf("plan is nil")
	}
	for i, step := range plan.Steps {
		if step.ID == stepID {
			if step.Status != StepStatusPending && step.Status != StepStatusApproved && step.Status != StepStatusInProgress {
				return fmt.Errorf("cannot execute step %s in status %s", stepID, step.Status)
			}
			if err != nil {
				plan.Steps[i].Status = StepStatusFailed
				plan.Steps[i].Error = err.Error()
			} else {
				plan.Steps[i].Status = StepStatusCompleted
				plan.Steps[i].Output = output
			}
			now := time.Now().UTC().Format(time.RFC3339)
			if plan.Steps[i].StartedAt == "" {
				plan.Steps[i].StartedAt = now
			}
			plan.Steps[i].CompletedAt = now
			plan.UpdatedAt = now
			return nil
		}
	}
	return fmt.Errorf("step %s not found in plan", stepID)
}

// RollbackStep rolls back a completed step.
func (pl *Planner) RollbackStep(plan *Plan, stepID string) error {
	if plan == nil {
		return fmt.Errorf("plan is nil")
	}
	for i, step := range plan.Steps {
		if step.ID == stepID {
			if !plan.CanRollbackStep(stepID) {
				return fmt.Errorf("cannot rollback step %s: not completed or no rollback command", stepID)
			}
			plan.Steps[i].Status = StepStatusRolledBack
			plan.Steps[i].Output = fmt.Sprintf("[rolled-back] %s", step.RollbackCommand)
			now := time.Now().UTC().Format(time.RFC3339)
			plan.Steps[i].CompletedAt = now
			plan.UpdatedAt = now
			return nil
		}
	}
	return fmt.Errorf("step %s not found in plan", stepID)
}

// CompletePlan marks the plan as completed if all steps are done.
func (pl *Planner) CompletePlan(plan *Plan) error {
	if plan == nil {
		return fmt.Errorf("plan is nil")
	}
	if !plan.IsComplete() {
		return fmt.Errorf("cannot complete plan: not all steps are completed")
	}
	plan.Status = PlanStatusCompleted
	now := time.Now().UTC().Format(time.RFC3339)
	plan.CompletedAt = now
	plan.UpdatedAt = now
	return nil
}

// RollbackPlan rolls back the entire plan.
func (pl *Planner) RollbackPlan(plan *Plan) error {
	if plan == nil {
		return fmt.Errorf("plan is nil")
	}
	if plan.Status != PlanStatusInProgress && plan.Status != PlanStatusFailed {
		return fmt.Errorf("cannot rollback plan in status %s", plan.Status)
	}
	plan.Status = PlanStatusRolledBack
	now := time.Now().UTC().Format(time.RFC3339)
	plan.RollbackAt = now
	plan.UpdatedAt = now
	return nil
}

// StringSummary returns a human-readable summary of the plan.
func (p *Plan) StringSummary() string {
	var sb strings.Builder
	progressPct := p.PlanProgress()
	sb.WriteString(fmt.Sprintf("Migration Plan: %s\n", p.Name))
	sb.WriteString(fmt.Sprintf("  ID:          %s\n", p.ID))
	sb.WriteString(fmt.Sprintf("  Status:      %s\n", p.Status))
	sb.WriteString(fmt.Sprintf("  Progress:    %.1f%%\n", progressPct))
	sb.WriteString(fmt.Sprintf("  Steps:       %d (%d completed, %d pending, %d failed)\n",
		len(p.Steps), len(p.CompletedSteps()), len(p.PendingSteps()), len(p.FailedSteps())))
	sb.WriteString(fmt.Sprintf("  Findings:    %d\n", len(p.Findings)))
	sb.WriteString("\n  Steps:\n")
	for _, step := range p.Steps {
		sb.WriteString(fmt.Sprintf("    [%s] %s - %s (priority: %s)\n",
			step.Status, step.ID, step.Name, step.Priority))
		if step.Error != "" {
			sb.WriteString(fmt.Sprintf("      Error: %s\n", step.Error))
		}
	}
	return sb.String()
}
