package migration

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestNewPlan(t *testing.T) {
	p := NewPlan("plan-1", "TLS Migration", "Migrate to TLS 1.3 with PQC")
	if p.ID != "plan-1" {
		t.Fatalf("expected ID 'plan-1', got %q", p.ID)
	}
	if p.Name != "TLS Migration" {
		t.Fatalf("expected name 'TLS Migration', got %q", p.Name)
	}
	if p.Status != PlanStatusDraft {
		t.Fatalf("expected status 'draft', got %q", p.Status)
	}
	if len(p.Steps) != 0 {
		t.Fatalf("expected no steps, got %d", len(p.Steps))
	}
	if p.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
	if p.UpdatedAt == "" {
		t.Fatal("expected UpdatedAt to be set")
	}
}

func TestNewStep(t *testing.T) {
	s := NewStep("step-1", "Upgrade TLS", "Upgrade to TLS 1.3", "asset-1", PriorityHigh)
	if s.ID != "step-1" {
		t.Fatalf("expected ID 'step-1', got %q", s.ID)
	}
	if s.Name != "Upgrade TLS" {
		t.Fatalf("expected name 'Upgrade TLS', got %q", s.Name)
	}
	if s.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", s.AssetID)
	}
	if s.Status != StepStatusPending {
		t.Fatalf("expected status 'pending', got %q", s.Status)
	}
	if s.Priority != PriorityHigh {
		t.Fatalf("expected priority 'high', got %q", s.Priority)
	}
	if s.Dependencies == nil {
		t.Fatal("expected Dependencies to be initialized")
	}
}

func TestNewFinding(t *testing.T) {
	f := NewFinding("finding-1", "asset-1", "tls_version", "TLS 1.0 detected", PriorityCritical)
	if f.ID != "finding-1" {
		t.Fatalf("expected ID 'finding-1', got %q", f.ID)
	}
	if f.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", f.AssetID)
	}
	if f.Type != "tls_version" {
		t.Fatalf("expected type 'tls_version', got %q", f.Type)
	}
	if f.Priority != PriorityCritical {
		t.Fatalf("expected priority 'critical', got %q", f.Priority)
	}
	if f.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
	if f.Blockers == nil {
		t.Fatal("expected Blockers to be initialized")
	}
	if f.DetectedAt == "" {
		t.Fatal("expected DetectedAt to be set")
	}
}

func TestPlanIsComplete(t *testing.T) {
	// Empty plan is not complete.
	p := NewPlan("plan-1", "Test", "Test")
	if p.IsComplete() {
		t.Fatal("empty plan should not be complete")
	}

	// Plan with pending step is not complete.
	p.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
	}
	if p.IsComplete() {
		t.Fatal("plan with pending step should not be complete")
	}

	// Plan with completed step is complete.
	p.Steps[0].Status = StepStatusCompleted
	if !p.IsComplete() {
		t.Fatal("plan with completed step should be complete")
	}

	// Plan with skipped step is complete.
	p2 := NewPlan("plan-2", "Test", "Test")
	p2.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
	}
	p2.Steps[0].Status = StepStatusSkipped
	if !p2.IsComplete() {
		t.Fatal("plan with skipped step should be complete")
	}
}

func TestPlanPendingAndCompletedSteps(t *testing.T) {
	p := NewPlan("plan-1", "Test", "Test")
	p.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
		NewStep("s2", "Step 2", "Desc", "a2", PriorityCritical),
		NewStep("s3", "Step 3", "Desc", "a3", PriorityMedium),
	}
	p.Steps[0].Status = StepStatusCompleted
	p.Steps[1].Status = StepStatusFailed
	p.Steps[2].Status = StepStatusPending

	pending := p.PendingSteps()
	if len(pending) != 1 {
		t.Fatalf("expected 1 pending step, got %d", len(pending))
	}
	if pending[0].ID != "s3" {
		t.Fatalf("expected pending step 's3', got %q", pending[0].ID)
	}

	completed := p.CompletedSteps()
	if len(completed) != 1 {
		t.Fatalf("expected 1 completed step, got %d", len(completed))
	}
	if completed[0].ID != "s1" {
		t.Fatalf("expected completed step 's1', got %q", completed[0].ID)
	}

	failed := p.FailedSteps()
	if len(failed) != 1 {
		t.Fatalf("expected 1 failed step, got %d", len(failed))
	}
	if failed[0].ID != "s2" {
		t.Fatalf("expected failed step 's2', got %q", failed[0].ID)
	}
}

func TestPlanCanExecuteStep(t *testing.T) {
	p := NewPlan("plan-1", "Test", "Test")
	p.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
		NewStep("s2", "Step 2", "Desc", "a2", PriorityCritical),
	}
	p.Steps[1].Dependencies = []string{"s1"}

	// s2 depends on s1 which is pending, so s2 cannot execute.
	if p.CanExecuteStep("s2") {
		t.Fatal("s2 should not be executable while s1 is pending")
	}

	// s1 has no dependencies, so it can execute.
	if !p.CanExecuteStep("s1") {
		t.Fatal("s1 should be executable")
	}

	// Complete s1.
	p.Steps[0].Status = StepStatusCompleted
	if !p.CanExecuteStep("s2") {
		t.Fatal("s2 should be executable after s1 completes")
	}

	// Non-existent step.
	if p.CanExecuteStep("s99") {
		t.Fatal("non-existent step should not be executable")
	}
}

func TestPlanNextExecutableSteps(t *testing.T) {
	p := NewPlan("plan-1", "Test", "Test")
	p.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
		NewStep("s2", "Step 2", "Desc", "a2", PriorityCritical),
		NewStep("s3", "Step 3", "Desc", "a3", PriorityMedium),
	}
	p.Steps[1].Dependencies = []string{"s1"}
	p.Steps[2].Dependencies = []string{"s2"}

	next := p.NextExecutableSteps()
	if len(next) != 1 {
		t.Fatalf("expected 1 executable step, got %d", len(next))
	}
	if next[0].ID != "s1" {
		t.Fatalf("expected 's1' as next executable, got %q", next[0].ID)
	}

	// Complete s1.
	p.Steps[0].Status = StepStatusCompleted
	next = p.NextExecutableSteps()
	if len(next) != 1 {
		t.Fatalf("expected 1 executable step after s1, got %d", len(next))
	}
	if next[0].ID != "s2" {
		t.Fatalf("expected 's2' as next executable, got %q", next[0].ID)
	}
}

func TestPlanProgress(t *testing.T) {
	p := NewPlan("plan-1", "Test", "Test")
	if p.PlanProgress() != 0 {
		t.Fatal("empty plan should have 0% progress")
	}

	p.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
		NewStep("s2", "Step 2", "Desc", "a2", PriorityCritical),
	}
	if p.PlanProgress() != 0 {
		t.Fatal("plan with no completed steps should have 0% progress")
	}

	p.Steps[0].Status = StepStatusCompleted
	if p.PlanProgress() != 50 {
		t.Fatalf("expected 50%% progress, got %.1f%%", p.PlanProgress())
	}

	p.Steps[1].Status = StepStatusCompleted
	if p.PlanProgress() != 100 {
		t.Fatalf("expected 100%% progress, got %.1f%%", p.PlanProgress())
	}
}

func TestCanRollbackStep(t *testing.T) {
	p := NewPlan("plan-1", "Test", "Test")
	p.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
		NewStep("s2", "Step 2", "Desc", "a2", PriorityCritical),
	}
	p.Steps[0].RollbackCommand = "rollback s1"
	p.Steps[1].RollbackCommand = ""

	// s1 is pending, cannot rollback.
	if p.CanRollbackStep("s1") {
		t.Fatal("pending step cannot be rolled back")
	}

	// Complete s1.
	p.Steps[0].Status = StepStatusCompleted
	if !p.CanRollbackStep("s1") {
		t.Fatal("completed step with rollback command can be rolled back")
	}

	// s2 has no rollback command.
	p.Steps[1].Status = StepStatusCompleted
	if p.CanRollbackStep("s2") {
		t.Fatal("completed step without rollback command cannot be rolled back")
	}

	// Non-existent step.
	if p.CanRollbackStep("s99") {
		t.Fatal("non-existent step cannot be rolled back")
	}
}

func TestPrioritizeFindings(t *testing.T) {
	findings := []Finding{
		NewFinding("f1", "a1", "type1", "low priority", PriorityLow),
		NewFinding("f2", "a1", "type2", "critical priority", PriorityCritical),
		NewFinding("f3", "a1", "type3", "high priority", PriorityHigh),
		NewFinding("f4", "a1", "type4", "medium priority", PriorityMedium),
	}

	result := PrioritizeFindings(findings)
	if len(result) != 4 {
		t.Fatalf("expected 4 findings, got %d", len(result))
	}
	if result[0].ID != "f2" {
		t.Fatalf("expected first finding to be critical (f2), got %q", result[0].ID)
	}
	if result[1].ID != "f3" {
		t.Fatalf("expected second finding to be high (f3), got %q", result[1].ID)
	}
	if result[2].ID != "f4" {
		t.Fatalf("expected third finding to be medium (f4), got %q", result[2].ID)
	}
	if result[3].ID != "f1" {
		t.Fatalf("expected fourth finding to be low (f1), got %q", result[3].ID)
	}
}

func TestPlannerCreatePlan(t *testing.T) {
	pl := NewPlanner()
	findings := []Finding{
		NewFinding("f1", "asset-1", "tls_version", "TLS 1.0 detected", PriorityCritical),
		NewFinding("f2", "asset-2", "pqc_support", "No PQC support", PriorityHigh),
	}
	plan := pl.CreatePlan("TLS Migration", "Migrate to TLS 1.3 with PQC", findings, nil)

	if plan.ID == "" {
		t.Fatal("expected plan ID to be generated")
	}
	if plan.Name != "TLS Migration" {
		t.Fatalf("expected plan name 'TLS Migration', got %q", plan.Name)
	}
	if plan.Status != PlanStatusDraft {
		t.Fatalf("expected status 'draft', got %q", plan.Status)
	}
	if len(plan.Steps) != 2 {
		t.Fatalf("expected 2 steps, got %d", len(plan.Steps))
	}
	if len(plan.Findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(plan.Findings))
	}
}

func TestPlannerApproveAndComplete(t *testing.T) {
	pl := NewPlanner()
	plan := pl.CreatePlan("Test Plan", "Test", nil, nil)

	// Approve draft plan.
	if err := pl.ApprovePlan(plan); err != nil {
		t.Fatal(err)
	}
	if plan.Status != PlanStatusApproved {
		t.Fatalf("expected status 'approved', got %q", plan.Status)
	}
	if plan.ApprovedAt == "" {
		t.Fatal("expected ApprovedAt to be set")
	}

	// Add and execute a step.
	plan.Steps = append(plan.Steps, NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh))
	if err := pl.ExecuteStep(plan, "s1", "output", nil); err != nil {
		t.Fatal(err)
	}
	if plan.Steps[0].Status != StepStatusCompleted {
		t.Fatalf("expected step completed, got %q", plan.Steps[0].Status)
	}

	// Complete plan.
	if err := pl.CompletePlan(plan); err != nil {
		t.Fatal(err)
	}
	if plan.Status != PlanStatusCompleted {
		t.Fatalf("expected status 'completed', got %q", plan.Status)
	}
	if plan.CompletedAt == "" {
		t.Fatal("expected CompletedAt to be set")
	}
}

func TestPlannerExecuteStepError(t *testing.T) {
	pl := NewPlanner()
	plan := pl.CreatePlan("Test Plan", "Test", nil, nil)
	plan.Steps = append(plan.Steps, NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh))

	if err := pl.ExecuteStep(plan, "s1", "", fmt.Errorf("something failed")); err != nil {
		t.Fatal(err)
	}
	if plan.Steps[0].Status != StepStatusFailed {
		t.Fatalf("expected step failed, got %q", plan.Steps[0].Status)
	}
	if plan.Steps[0].Error != "something failed" {
		t.Fatalf("expected error 'something failed', got %q", plan.Steps[0].Error)
	}
}

func TestPlannerRollbackStep(t *testing.T) {
	pl := NewPlanner()
	plan := pl.CreatePlan("Test Plan", "Test", nil, nil)
	plan.Steps = append(plan.Steps, NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh))
	plan.Steps[0].RollbackCommand = "rollback-command"
	plan.Steps[0].Status = StepStatusCompleted

	if err := pl.RollbackStep(plan, "s1"); err != nil {
		t.Fatal(err)
	}
	if plan.Steps[0].Status != StepStatusRolledBack {
		t.Fatalf("expected step rolled back, got %q", plan.Steps[0].Status)
	}
}

func TestPlannerRollbackPlan(t *testing.T) {
	pl := NewPlanner()
	plan := pl.CreatePlan("Test Plan", "Test", nil, nil)
	plan.Status = PlanStatusInProgress

	if err := pl.RollbackPlan(plan); err != nil {
		t.Fatal(err)
	}
	if plan.Status != PlanStatusRolledBack {
		t.Fatalf("expected status 'rolled_back', got %q", plan.Status)
	}
	if plan.RollbackAt == "" {
		t.Fatal("expected RollbackAt to be set")
	}
}

func TestPlannerDryRun(t *testing.T) {
	pl := NewPlanner()
	plan := pl.CreatePlan("Test Plan", "Test", nil, nil)
	plan.Steps = append(plan.Steps, NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh))
	plan.Steps[0].Command = "test-command"

	simulated, err := pl.DryRun(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(simulated) != 1 {
		t.Fatalf("expected 1 simulated step, got %d", len(simulated))
	}
	if simulated[0].Status != StepStatusApproved {
		t.Fatalf("expected approved status, got %q", simulated[0].Status)
	}
	if !strings.Contains(simulated[0].Output, "[dry-run]") {
		t.Fatalf("expected dry-run output, got %q", simulated[0].Output)
	}
}

func TestPlanStringSummary(t *testing.T) {
	p := NewPlan("plan-1", "Test Plan", "Test description")
	p.Steps = []Step{
		NewStep("s1", "Step 1", "Desc", "a1", PriorityHigh),
	}
	summary := p.StringSummary()
	if summary == "" {
		t.Fatal("expected non-empty summary")
	}
	if !strings.Contains(summary, "Test Plan") {
		t.Fatal("expected summary to contain plan name")
	}
	if !strings.Contains(summary, "s1") {
		t.Fatal("expected summary to contain step ID")
	}
}

// Verify time package is used.
var _ = time.Now
