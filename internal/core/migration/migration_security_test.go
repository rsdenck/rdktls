package migration

import (
	"testing"
)

// Mock types for testing since we're in the migration package
const (
	AuditMode = "audit"
)

func TestCreatePlanWithPolicy(t *testing.T) {
	plan := NewPlan("plan-1", "Migration plan", "Migrate to TLS 1.3")
	if plan.ID != "plan-1" {
		t.Fatalf("expected plan ID 'plan-1', got '%s'", plan.ID)
	}
	if plan.Name != "Migration plan" {
		t.Fatalf("expected plan name 'Migration plan', got '%s'", plan.Name)
	}
	if plan.Description != "Migrate to TLS 1.3" {
		t.Fatalf("expected description 'Migrate to TLS 1.3', got '%s'", plan.Description)
	}
}

func TestCreatePlanEmpty(t *testing.T) {
	plan := NewPlan("", "", "")
	if plan.ID != "" {
		t.Fatalf("expected empty plan ID, got '%s'", plan.ID)
	}
}

func TestNewStepFull(t *testing.T) {
	step := NewStep("step-1", "First step", "Description", "asset-1", PriorityHigh)
	if step.ID != "step-1" {
		t.Fatalf("expected step ID 'step-1', got '%s'", step.ID)
	}
	if step.Name != "First step" {
		t.Fatalf("expected step name 'First step', got '%s'", step.Name)
	}
	if step.Description != "Description" {
		t.Fatalf("expected step description 'Description', got '%s'", step.Description)
	}
	if step.AssetID != "asset-1" {
		t.Fatalf("expected asset ID 'asset-1', got '%s'", step.AssetID)
	}
	if step.Status != StepStatusPending {
		t.Fatalf("expected status 'pending', got '%s'", step.Status)
	}
	if step.Priority != PriorityHigh {
		t.Fatalf("expected priority 'high', got '%s'", step.Priority)
	}
}

func TestNewFindingFull(t *testing.T) {
	finding := NewFinding("finding-1", "asset-1", "type-1", "Description", PriorityHigh)
	if finding.ID != "finding-1" {
		t.Fatalf("expected finding ID 'finding-1', got '%s'", finding.ID)
	}
	if finding.AssetID != "asset-1" {
		t.Fatalf("expected asset ID 'asset-1', got '%s'", finding.AssetID)
	}
	if finding.Type != "type-1" {
		t.Fatalf("expected finding type 'type-1', got '%s'", finding.Type)
	}
	if finding.Description != "Description" {
		t.Fatalf("expected finding description 'Description', got '%s'", finding.Description)
	}
	if finding.Priority != PriorityHigh {
		t.Fatalf("expected priority 'high', got '%s'", finding.Priority)
	}
}

func TestPlanIsCompleteEmpty(t *testing.T) {
	plan := NewPlan("plan-1", "Test", "Description")
	if plan.IsComplete() {
		t.Error("expected plan to be incomplete initially")
	}
}

func TestPlanPendingStepsEmpty(t *testing.T) {
	plan := NewPlan("plan-1", "Test", "Description")
	pending := plan.PendingSteps()
	if len(pending) != 0 {
		t.Fatalf("expected 0 pending steps, got %d", len(pending))
	}
}

func TestPlanAddStep(t *testing.T) {
	plan := NewPlan("plan-1", "Test", "Description")
	step := NewStep("step-1", "First step", "Description", "asset-1", PriorityHigh)
	plan.Steps = append(plan.Steps, step)

	if len(plan.Steps) != 1 {
		t.Fatalf("expected 1 step, got %d", len(plan.Steps))
	}
	if plan.Steps[0].ID != "step-1" {
		t.Fatalf("expected step ID 'step-1', got '%s'", plan.Steps[0].ID)
	}
}

func TestPlanFindingLifecycle(t *testing.T) {
	plan := NewPlan("plan-1", "Test", "Description")

	// Create finding
	finding := NewFinding("finding-1", "asset-1", "certificate", "Cert expired", PriorityHigh)

	// Add step with finding
	step := NewStep("step-1", "First step", "Replace certificate", "asset-1", PriorityHigh)
	step.FindingIDs = []string{finding.ID}
	plan.Steps = append(plan.Steps, step)

	if len(plan.Steps) != 1 {
		t.Fatalf("expected 1 step, got %d", len(plan.Steps))
	}
	if len(plan.Steps[0].FindingIDs) != 1 {
		t.Fatalf("expected 1 finding ID, got %d", len(plan.Steps[0].FindingIDs))
	}
	if plan.Steps[0].FindingIDs[0] != "finding-1" {
		t.Fatalf("expected finding 'finding-1', got '%s'", plan.Steps[0].FindingIDs[0])
	}
}

func TestPlanPrioritySorting(t *testing.T) {
	findings := []Finding{
		NewFinding("f-3", "a", "type", "desc", PriorityLow),
		NewFinding("f-1", "a", "type", "desc", PriorityCritical),
		NewFinding("f-2", "a", "type", "desc", PriorityHigh),
	}

	sorted := PrioritizeFindings(findings)

	if sorted[0].Priority != PriorityCritical {
		t.Fatalf("expected first sorted finding to be critical, got '%s'", sorted[0].Priority)
	}
	if sorted[1].Priority != PriorityHigh {
		t.Fatalf("expected second sorted finding to be high, got '%s'", sorted[1].Priority)
	}
	if sorted[2].Priority != PriorityLow {
		t.Fatalf("expected third sorted finding to be low, got '%s'", sorted[2].Priority)
	}
}
