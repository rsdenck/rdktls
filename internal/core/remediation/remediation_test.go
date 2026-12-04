package remediation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewBackup(t *testing.T) {
	b := NewBackup("b1", "nginx", "/etc/nginx/nginx.conf", "server { listen 443; }", "abc123")
	if b.ID != "b1" {
		t.Fatalf("expected ID 'b1', got %q", b.ID)
	}
	if b.ServerType != ServerTypeNginx {
		t.Fatalf("expected ServerType 'nginx', got %q", b.ServerType)
	}
	if b.ConfigPath != "/etc/nginx/nginx.conf" {
		t.Fatalf("expected ConfigPath, got %q", b.ConfigPath)
	}
	if b.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
	if b.Checksum != "abc123" {
		t.Fatalf("expected Checksum 'abc123', got %q", b.Checksum)
	}
}

func TestNewRemediationStep(t *testing.T) {
	s := NewRemediationStep("s1", "apply", "nginx", "Apply SSL config")
	if s.ID != "s1" {
		t.Fatalf("expected ID 's1', got %q", s.ID)
	}
	if s.Operation != OperationTypeApply {
		t.Fatalf("expected Operation 'apply', got %q", s.Operation)
	}
	if s.ServerType != ServerTypeNginx {
		t.Fatalf("expected ServerType 'nginx', got %q", s.ServerType)
	}
	if s.Status != OperationStatusPending {
		t.Fatalf("expected status 'pending', got %q", s.Status)
	}
}

func TestNewRemediationPlan(t *testing.T) {
	p := NewRemediationPlan("p1", "SSL Migration", "Migrate to TLS 1.3", "nginx")
	if p.ID != "p1" {
		t.Fatalf("expected ID 'p1', got %q", p.ID)
	}
	if p.Name != "SSL Migration" {
		t.Fatalf("expected name 'SSL Migration', got %q", p.Name)
	}
	if p.ServerType != ServerTypeNginx {
		t.Fatalf("expected ServerType 'nginx', got %q", p.ServerType)
	}
	if p.Status != OperationStatusPending {
		t.Fatalf("expected status 'pending', got %q", p.Status)
	}
	if p.Authorized {
		t.Fatal("expected not authorized")
	}
	if p.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
}

func TestPlanAddStepAndIsComplete(t *testing.T) {
	p := NewRemediationPlan("p1", "Test", "Test", "nginx")
	if p.IsComplete() {
		t.Fatal("empty plan should not be complete")
	}

	s1 := NewRemediationStep("s1", "inspect", "nginx", "Inspect config")
	s1.Status = OperationStatusCompleted
	p.AddStep(s1)
	if !p.IsComplete() {
		t.Fatal("plan with completed step should be complete")
	}

	p2 := NewRemediationPlan("p2", "Test", "Test", "nginx")
	s2 := NewRemediationStep("s2", "inspect", "nginx", "Inspect config")
	s2.Status = OperationStatusPending
	p2.AddStep(s2)
	if p2.IsComplete() {
		t.Fatal("plan with pending step should not be complete")
	}
}

func TestPlanAuthorize(t *testing.T) {
	p := NewRemediationPlan("p1", "Test", "Test", "nginx")
	if err := p.Authorize("token-123"); err != nil {
		t.Fatal(err)
	}
	if !p.Authorized {
		t.Fatal("expected authorized")
	}
	if p.AuthorizationToken != "token-123" {
		t.Fatalf("expected token 'token-123', got %q", p.AuthorizationToken)
	}
	if p.Status != OperationStatusAuthorized {
		t.Fatalf("expected status 'authorized', got %q", p.Status)
	}

	// Cannot authorize twice
	if err := p.Authorize("token-456"); err == nil {
		t.Fatal("authorizing twice should fail")
	}
}

func TestPlanCanApply(t *testing.T) {
	p := NewRemediationPlan("p1", "Test", "Test", "nginx")
	if p.CanApply() {
		t.Fatal("unauthorized plan should not be applicable")
	}

	if err := p.Authorize("token-1"); err != nil {
		t.Fatal(err)
	}
	if !p.CanApply() {
		t.Fatal("authorized plan should be applicable")
	}
}

func TestPlanProgress(t *testing.T) {
	p := NewRemediationPlan("p1", "Test", "Test", "nginx")
	if p.Progress() != 0 {
		t.Fatal("empty plan should have 0% progress")
	}

	p.AddStep(NewRemediationStep("s1", "inspect", "nginx", "Step 1"))
	p.AddStep(NewRemediationStep("s2", "inspect", "nginx", "Step 2"))
	if p.Progress() != 0 {
		t.Fatal("plan with no completed steps should have 0% progress")
	}

	p.Steps[0].Status = OperationStatusCompleted
	if p.Progress() != 50 {
		t.Fatalf("expected 50%% progress, got %.1f%%", p.Progress())
	}

	p.Steps[1].Status = OperationStatusCompleted
	if p.Progress() != 100 {
		t.Fatalf("expected 100%% progress, got %.1f%%", p.Progress())
	}
}

func TestManagedSnippet(t *testing.T) {
	s := NewManagedSnippet(ServerTypeNginx, "server { listen 443; }", "SSL config")
	if s.ServerType != ServerTypeNginx {
		t.Fatalf("expected ServerType 'nginx', got %q", s.ServerType)
	}
	if s.Content != "server { listen 443; }" {
		t.Fatalf("expected content, got %q", s.Content)
	}
	if s.GeneratedAt == "" {
		t.Fatal("expected GeneratedAt to be set")
	}
	if len(s.ValidationWarnings) != 0 {
		t.Fatalf("expected no warnings, got %d", len(s.ValidationWarnings))
	}
}

func TestDryRunResult(t *testing.T) {
	r := NewDryRunResult(true, []string{"change1"}, []string{"warn1"}, "snippet-content")
	if !r.WouldApply {
		t.Fatal("expected WouldApply true")
	}
	if len(r.Changes) != 1 {
		t.Fatalf("expected 1 change, got %d", len(r.Changes))
	}
	if len(r.Warnings) != 1 {
		t.Fatalf("expected 1 warning, got %d", len(r.Warnings))
	}
	if r.Snippet != "snippet-content" {
		t.Fatalf("expected snippet, got %q", r.Snippet)
	}
}

func TestEngineCreateAndGetPlan(t *testing.T) {
	e := NewEngine()
	plan := e.CreatePlan("SSL Migration", "Migrate to TLS 1.3", "nginx")
	if plan.ID == "" {
		t.Fatal("expected plan ID to be generated")
	}

	got, ok := e.GetPlan(plan.ID)
	if !ok {
		t.Fatal("expected plan to be found")
	}
	if got.ID != plan.ID {
		t.Fatalf("expected plan ID %q, got %q", plan.ID, got.ID)
	}

	_, ok = e.GetPlan("nonexistent")
	if ok {
		t.Fatal("expected plan not found")
	}
}

func TestEngineListPlans(t *testing.T) {
	e := NewEngine()
	e.CreatePlan("Plan 1", "Desc 1", "nginx")
	e.CreatePlan("Plan 2", "Desc 2", "apache")
	plans := e.ListPlans()
	if len(plans) != 2 {
		t.Fatalf("expected 2 plans, got %d", len(plans))
	}
}

func TestEngineAddStep(t *testing.T) {
	e := NewEngine()
	plan := e.CreatePlan("Test", "Test", "nginx")
	step := NewRemediationStep("s1", "inspect", "nginx", "Inspect")
	if err := e.AddStep(plan.ID, step); err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) != 1 {
		t.Fatalf("expected 1 step, got %d", len(plan.Steps))
	}

	if err := e.AddStep("nonexistent", step); err == nil {
		t.Fatal("adding step to nonexistent plan should fail")
	}
}

func TestEngineGenerateSnippet(t *testing.T) {
	e := NewEngine()

	// NGINX
	snippet := e.GenerateSnippet(ServerTypeNginx, map[string]interface{}{
		"ssl_certificate":     "/etc/ssl/cert.pem",
		"ssl_certificate_key": "/etc/ssl/key.pem",
	})
	if snippet.ServerType != ServerTypeNginx {
		t.Fatalf("expected ServerType 'nginx', got %q", snippet.ServerType)
	}
	if !strings.Contains(snippet.Content, "ssl_protocols") {
		t.Fatal("expected nginx snippet to contain ssl_protocols")
	}
	if !strings.Contains(snippet.Content, "ssl_ciphers") {
		t.Fatal("expected nginx snippet to contain ssl_ciphers")
	}

	// Apache
	snippet = e.GenerateSnippet(ServerTypeApache, map[string]interface{}{})
	if snippet.ServerType != ServerTypeApache {
		t.Fatalf("expected ServerType 'apache', got %q", snippet.ServerType)
	}
	if !strings.Contains(snippet.Content, "SSLEngine") {
		t.Fatal("expected apache snippet to contain SSLEngine")
	}

	// OpenSSL
	snippet = e.GenerateSnippet(ServerTypeOpenSSL, map[string]interface{}{})
	if snippet.ServerType != ServerTypeOpenSSL {
		t.Fatalf("expected ServerType 'openssl', got %q", snippet.ServerType)
	}
	if !strings.Contains(snippet.Content, "MinProtocol") {
		t.Fatal("expected openssl snippet to contain MinProtocol")
	}

	// wolfSSL
	snippet = e.GenerateSnippet(ServerTypeWolfSSL, map[string]interface{}{})
	if snippet.ServerType != ServerTypeWolfSSL {
		t.Fatalf("expected ServerType 'wolfssl', got %q", snippet.ServerType)
	}
	if !strings.Contains(snippet.Content, "method") {
		t.Fatal("expected wolfssl snippet to contain method")
	}

	// Unsupported
	snippet = e.GenerateSnippet("unsupported", map[string]interface{}{})
	if !strings.Contains(snippet.Content, "Unsupported") {
		t.Fatal("expected unsupported server type warning")
	}
}

func TestEngineDryRun(t *testing.T) {
	e := NewEngine()
	plan := e.CreatePlan("Test", "Test", "nginx")
	if err := e.AddStep(plan.ID, NewRemediationStep("s1", "generate", "nginx", "Generate snippet")); err != nil {
		t.Fatal(err)
	}
	plan.Steps[0].Snippet = "server { listen 443 ssl; }"

	if err := plan.Authorize("token-1"); err != nil {
		t.Fatal(err)
	}

	result, err := e.DryRun(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !result.WouldApply {
		t.Fatal("expected WouldApply true")
	}
}

func TestEngineDryRunNotAuthorized(t *testing.T) {
	e := NewEngine()
	plan := e.CreatePlan("Test", "Test", "nginx")

	_, err := e.DryRun(plan.ID)
	if err == nil {
		t.Fatal("dry-run on unauthorized plan should fail")
	}
}

func TestEngineBackupConfig(t *testing.T) {
	e := NewEngine()

	// Create a temp file to back up
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "test.conf")
	originalContent := "server { listen 443; }\n"
	if err := os.WriteFile(configPath, []byte(originalContent), 0644); err != nil {
		t.Fatal(err)
	}

	backup, err := e.BackupConfig(ServerTypeNginx, configPath)
	if err != nil {
		t.Fatal(err)
	}
	if backup.ConfigContent != originalContent {
		t.Fatalf("expected backup content %q, got %q", originalContent, backup.ConfigContent)
	}
	if backup.Checksum == "" {
		t.Fatal("expected checksum to be set")
	}
	if backup.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
}

func TestEngineApplyPlan(t *testing.T) {
	e := NewEngine()
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "output.conf")
	originalContent := "# original\n"
	if err := os.WriteFile(configPath, []byte(originalContent), 0644); err != nil {
		t.Fatal(err)
	}
	plan := e.CreatePlan("Apply Test", "Test apply", "nginx")
	step := NewRemediationStep("s1", "apply", "nginx", "Apply config")
	step.TargetPath = configPath
	step.Snippet = "server { listen 443 ssl; }\n"
	if err := e.AddStep(plan.ID, step); err != nil {
		t.Fatal(err)
	}

	if err := plan.Authorize("token-1"); err != nil {
		t.Fatal(err)
	}

	if err := e.Apply(plan.ID); err != nil {
		t.Fatal(err)
	}
	if plan.Status != OperationStatusCompleted {
		t.Fatalf("expected plan completed, got %q", plan.Status)
	}
	if step.Status != OperationStatusCompleted {
		t.Fatalf("expected step completed, got %q", step.Status)
	}
	if plan.Backup == nil {
		t.Fatal("expected backup to be created")
	}

	// Verify the file was written
	content, err := os.ReadFile(step.TargetPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != step.Snippet {
		t.Fatalf("expected file content %q, got %q", step.Snippet, string(content))
	}

	// Verify backup has original content
	if plan.Backup.ConfigContent != originalContent {
		t.Fatalf("expected backup content %q, got %q", originalContent, plan.Backup.ConfigContent)
	}
}

func TestEngineApplyNotAuthorized(t *testing.T) {
	e := NewEngine()
	plan := e.CreatePlan("Test", "Test", "nginx")
	step := NewRemediationStep("s1", "apply", "nginx", "Apply config")
	step.TargetPath = filepath.Join(t.TempDir(), "output.conf")
	step.Snippet = "# modified config\n"
	if err := e.AddStep(plan.ID, step); err != nil {
		t.Fatal(err)
	}

	err := e.Apply(plan.ID)
	if err == nil {
		t.Fatal("applying unauthorized plan should fail")
	}
}

func TestEngineRollback(t *testing.T) {
	e := NewEngine()
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "rollback.conf")
	originalContent := "# original config\n"
	if err := os.WriteFile(configPath, []byte(originalContent), 0644); err != nil {
		t.Fatal(err)
	}

	plan := e.CreatePlan("Rollback Test", "Test rollback", "nginx")
	step := NewRemediationStep("s1", "apply", "nginx", "Apply config")
	step.TargetPath = configPath
	step.Snippet = "# modified config\n"
	if err := e.AddStep(plan.ID, step); err != nil {
		t.Fatal(err)
	}

	if err := plan.Authorize("token-1"); err != nil {
		t.Fatal(err)
	}

	// Apply first
	if err := e.Apply(plan.ID); err != nil {
		t.Fatal(err)
	}
	if plan.Status != OperationStatusCompleted {
		t.Fatalf("expected plan completed, got %q", plan.Status)
	}

	// Verify modification
	content, _ := os.ReadFile(configPath)
	if string(content) != "# modified config\n" {
		t.Fatalf("expected modified content, got %q", string(content))
	}

	// Rollback
	if err := e.Rollback(plan.ID); err != nil {
		t.Fatal(err)
	}
	if plan.Status != OperationStatusRolledBack {
		t.Fatalf("expected plan rolled back, got %q", plan.Status)
	}

	// Verify restoration
	content, _ = os.ReadFile(configPath)
	if string(content) != originalContent {
		t.Fatalf("expected original content restored, got %q", string(content))
	}
}

func TestEngineVerify(t *testing.T) {
	e := NewEngine()
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "verify.conf")
	content := "server { listen 443; }\n"
	if err := os.WriteFile(configPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	match, err := e.Verify(ServerTypeNginx, configPath, content)
	if err != nil {
		t.Fatal(err)
	}
	if !match {
		t.Fatal("expected config to match")
	}

	match, err = e.Verify(ServerTypeNginx, configPath, "different content\n")
	if err != nil {
		t.Fatal(err)
	}
	if match {
		t.Fatal("expected config to not match")
	}
}

func TestEngineBackupNonexistentFile(t *testing.T) {
	e := NewEngine()
	_, err := e.BackupConfig(ServerTypeNginx, "/nonexistent/path.conf")
	if err == nil {
		t.Fatal("backing up nonexistent file should fail")
	}
}
