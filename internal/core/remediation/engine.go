// Package remediation provides the remediation engine for Phase 6.
package remediation

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"time"
)

// Engine manages remediation operations for web server configurations.
type Engine struct {
	plans      map[string]*RemediationPlan
	nextPlanID int
	nextBackup int
}

// NewEngine creates a new remediation engine.
func NewEngine() *Engine {
	return &Engine{
		plans: make(map[string]*RemediationPlan),
	}
}

// CreatePlan creates a new remediation plan.
func (e *Engine) CreatePlan(name, description, serverType string) *RemediationPlan {
	e.nextPlanID++
	id := fmt.Sprintf("remediation-%d", e.nextPlanID)
	plan := NewRemediationPlan(id, name, description, serverType)
	e.plans[id] = plan
	return plan
}

// GetPlan returns a plan by ID.
func (e *Engine) GetPlan(id string) (*RemediationPlan, bool) {
	plan, ok := e.plans[id]
	return plan, ok
}

// ListPlans returns all plans.
func (e *Engine) ListPlans() []*RemediationPlan {
	plans := make([]*RemediationPlan, 0, len(e.plans))
	for _, p := range e.plans {
		plans = append(plans, p)
	}
	return plans
}

// AddStep adds a step to a plan.
func (e *Engine) AddStep(planID string, step *RemediationStep) error {
	plan, ok := e.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	plan.AddStep(step)
	return nil
}

// Inspect reads a configuration file and returns its content.
func (e *Engine) Inspect(serverType ServerType, configPath string) (string, error) {
	content, err := os.ReadFile(configPath)
	if err != nil {
		return "", fmt.Errorf("failed to read config %s: %w", configPath, err)
	}
	return string(content), nil
}

// GenerateSnippet generates a managed configuration snippet for the given server type.
func (e *Engine) GenerateSnippet(serverType ServerType, config map[string]interface{}) *ManagedSnippet {
	var content string
	var warnings []string

	switch serverType {
	case ServerTypeNginx:
		content = generateNginxSnippet(config)
		warnings = validateNginxSnippet(content)
	case ServerTypeApache:
		content = generateApacheSnippet(config)
		warnings = validateApacheSnippet(content)
	case ServerTypeOpenSSL:
		content = generateOpenSSLSnippet(config)
		warnings = validateOpenSSLSnippet(content)
	case ServerTypeWolfSSL:
		content = generateWolfSSLsnippet(config)
		warnings = validateWolfSSLsnippet(content)
	default:
		content = "# Unsupported server type\n"
		warnings = []string{fmt.Sprintf("unsupported server type: %s", serverType)}
	}

	return NewManagedSnippet(serverType, content, fmt.Sprintf("Managed snippet for %s", serverType), warnings...)
}

// generateNginxSnippet generates an NGINX configuration snippet.
func generateNginxSnippet(config map[string]interface{}) string {
	var lines []string
	lines = append(lines, "# Managed by rdktls - NGINX configuration snippet")
	lines = append(lines, "")
	lines = append(lines, "server {")
	lines = append(lines, "    listen 443 ssl;")
	lines = append(lines, "    server_name _;")
	lines = append(lines, "")
	if sslCert, ok := config["ssl_certificate"].(string); ok && sslCert != "" {
		lines = append(lines, fmt.Sprintf("    ssl_certificate %s;", sslCert))
	}
	if sslKey, ok := config["ssl_certificate_key"].(string); ok && sslKey != "" {
		lines = append(lines, fmt.Sprintf("    ssl_certificate_key %s;", sslKey))
	}
	lines = append(lines, "    ssl_protocols TLSv1.2 TLSv1.3;")
	lines = append(lines, "    ssl_ciphers HIGH:!aNULL:!MD5;")
	lines = append(lines, "")
	lines = append(lines, "    location / {")
	lines = append(lines, "        try_files $uri $uri/ =404;")
	lines = append(lines, "    }")
	lines = append(lines, "}")
	return strings.Join(lines, "\n")
}

// validateNginxSnippet validates an NGINX snippet and returns warnings.
func validateNginxSnippet(content string) []string {
	var warnings []string
	if !strings.Contains(content, "ssl_protocols") {
		warnings = append(warnings, "missing ssl_protocols directive")
	}
	if !strings.Contains(content, "ssl_ciphers") {
		warnings = append(warnings, "missing ssl_ciphers directive")
	}
	return warnings
}

// generateApacheSnippet generates an Apache configuration snippet.
func generateApacheSnippet(config map[string]interface{}) string {
	var lines []string
	lines = append(lines, "# Managed by rdktls - Apache configuration snippet")
	lines = append(lines, "")
	lines = append(lines, "<VirtualHost *:443>")
	lines = append(lines, "    SSLEngine on")
	if sslCert, ok := config["ssl_certificate"].(string); ok && sslCert != "" {
		lines = append(lines, fmt.Sprintf("    SSLCertificateFile %s", sslCert))
	}
	if sslKey, ok := config["ssl_certificate_key"].(string); ok && sslKey != "" {
		lines = append(lines, fmt.Sprintf("    SSLCertificateKeyFile %s", sslKey))
	}
	lines = append(lines, "    SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1")
	lines = append(lines, "</VirtualHost>")
	return strings.Join(lines, "\n")
}

// validateApacheSnippet validates an Apache snippet and returns warnings.
func validateApacheSnippet(content string) []string {
	var warnings []string
	if !strings.Contains(content, "SSLEngine") {
		warnings = append(warnings, "missing SSLEngine directive")
	}
	if !strings.Contains(content, "SSLProtocol") {
		warnings = append(warnings, "missing SSLProtocol directive")
	}
	return warnings
}

// generateOpenSSLSnippet generates an OpenSSL configuration snippet.
func generateOpenSSLSnippet(config map[string]interface{}) string {
	var lines []string
	lines = append(lines, "# Managed by rdktls - OpenSSL configuration snippet")
	lines = append(lines, "")
	lines = append(lines, "[system_default_sect]")
	lines = append(lines, "MinProtocol = TLSv1.2")
	lines = append(lines, "CipherString = HIGH:!aNULL:!MD5")
	return strings.Join(lines, "\n")
}

// validateOpenSSLSnippet validates an OpenSSL snippet and returns warnings.
func validateOpenSSLSnippet(content string) []string {
	var warnings []string
	if !strings.Contains(content, "MinProtocol") {
		warnings = append(warnings, "missing MinProtocol directive")
	}
	return warnings
}

// generateWolfSSLsnippet generates a wolfSSL configuration snippet.
func generateWolfSSLsnippet(config map[string]interface{}) string {
	var lines []string
	lines = append(lines, "# Managed by rdktls - wolfSSL configuration snippet")
	lines = append(lines, "")
	lines = append(lines, "method = TLSv1_2_SERVER_METHOD")
	lines = append(lines, "ciphers = HIGH:!aNULL:!MD5")
	return strings.Join(lines, "\n")
}

// validateWolfSSLsnippet validates a wolfSSL snippet and returns warnings.
func validateWolfSSLsnippet(content string) []string {
	var warnings []string
	if !strings.Contains(content, "method") {
		warnings = append(warnings, "missing method directive")
	}
	return warnings
}

// DryRun performs a dry-run of the plan without making changes.
func (e *Engine) DryRun(planID string) (*DryRunResult, error) {
	plan, ok := e.plans[planID]
	if !ok {
		return nil, fmt.Errorf("plan %s not found", planID)
	}
	if !plan.Authorized {
		return nil, fmt.Errorf("plan %s is not authorized", planID)
	}

	changes := []string{}
	warnings := []string{}

	for _, step := range plan.Steps {
		if step.Operation == OperationTypeGenerate || step.Operation == OperationTypeApply {
			changes = append(changes, fmt.Sprintf("%s: %s on %s", step.Operation, step.ServerType, step.TargetPath))
			if step.Snippet != "" {
				warnings = append(warnings, fmt.Sprintf("snippet for step %s will modify %s", step.ID, step.TargetPath))
			}
		}
	}

	snippet := ""
	for _, step := range plan.Steps {
		if step.Snippet != "" {
			snippet += step.Snippet + "\n\n"
		}
	}

	return NewDryRunResult(len(changes) > 0, changes, warnings, snippet), nil
}

// BackupConfig creates a backup of a configuration file.
func (e *Engine) BackupConfig(serverType ServerType, configPath string) (*Backup, error) {
	content, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read config %s: %w", configPath, err)
	}

	checksum := fmt.Sprintf("%x", sha256.Sum256(content))

	e.nextBackup++
	id := fmt.Sprintf("backup-%d", e.nextBackup)

	return NewBackup(id, string(serverType), configPath, string(content), checksum), nil
}

// Apply applies a remediation plan.
func (e *Engine) Apply(planID string) error {
	plan, ok := e.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	if !plan.CanApply() {
		return fmt.Errorf("plan %s cannot be applied: not authorized or not in authorized status", planID)
	}

	for _, step := range plan.Steps {
		if step.Status != OperationStatusPending {
			continue
		}

		step.Status = OperationStatusInProgress
		step.StartedAt = time.Now().UTC().Format(time.RFC3339)

		// Create backup before applying if this is an apply operation.
		if step.Operation == OperationTypeApply && step.TargetPath != "" {
			// Only backup if the file exists
			if _, err := os.Stat(step.TargetPath); err == nil {
				backup, err := e.BackupConfig(step.ServerType, step.TargetPath)
				if err != nil {
					step.Status = OperationStatusFailed
					step.Error = fmt.Sprintf("backup failed: %v", err)
					plan.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
					return fmt.Errorf("backup failed for step %s: %w", step.ID, err)
				}
				step.BackupID = backup.ID
				plan.Backup = backup
			}
		}

		// Apply the snippet if provided.
		if step.Snippet != "" && step.TargetPath != "" {
			if err := os.WriteFile(step.TargetPath, []byte(step.Snippet), 0644); err != nil {
				step.Status = OperationStatusFailed
				step.Error = fmt.Sprintf("apply failed: %v", err)
				plan.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				return fmt.Errorf("apply failed for step %s: %w", step.ID, err)
			}
		}

		step.Status = OperationStatusCompleted
		step.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		plan.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}

	plan.Status = OperationStatusCompleted
	plan.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	plan.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// Rollback rolls back a remediation plan by restoring backups.
func (e *Engine) Rollback(planID string) error {
	plan, ok := e.plans[planID]
	if !ok {
		return fmt.Errorf("plan %s not found", planID)
	}
	if plan.Status != OperationStatusCompleted && plan.Status != OperationStatusFailed {
		return fmt.Errorf("cannot rollback plan %s in status %s", planID, plan.Status)
	}

	if plan.Backup != nil && plan.Backup.ConfigPath != "" && plan.Backup.ConfigContent != "" {
		if err := os.WriteFile(plan.Backup.ConfigPath, []byte(plan.Backup.ConfigContent), 0644); err != nil {
			return fmt.Errorf("rollback failed: %v", err)
		}
	}

	for _, step := range plan.Steps {
		if step.Status == OperationStatusCompleted {
			step.Status = OperationStatusRolledBack
			step.CompletedAt = time.Now().UTC().Format(time.RFC3339)
		}
	}

	plan.Status = OperationStatusRolledBack
	plan.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// Verify checks if a configuration file matches expected content.
func (e *Engine) Verify(serverType ServerType, configPath, expectedContent string) (bool, error) {
	content, err := os.ReadFile(configPath)
	if err != nil {
		return false, fmt.Errorf("failed to read config %s: %w", configPath, err)
	}
	return string(content) == expectedContent, nil
}
