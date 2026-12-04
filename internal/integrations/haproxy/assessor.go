// Package haproxy provides a read-only HAProxy integration assessor for Phase 7.
// It detects HAProxy installation, inspects configuration, and reports TLS/PQC
// findings without making any changes.
package haproxy

import (
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/integrations"
)

// Assessor assesses HAProxy installations.
type Assessor struct{}

// NewAssessor creates a new HAProxy assessor.
func NewAssessor() *Assessor {
	return &Assessor{}
}

// Type returns the integration type.
func (a *Assessor) Type() integrations.IntegrationType {
	return integrations.IntegrationTypeHAProxy
}

// IsAvailable checks if HAProxy is available in this environment.
func (a *Assessor) IsAvailable() (bool, error) {
	_, err := exec.LookPath("haproxy")
	if err != nil {
		return false, nil
	}
	return true, nil
}

// Assess performs a read-only assessment of HAProxy.
func (a *Assessor) Assess() (*integrations.AssessmentResult, error) {
	result := integrations.NewAssessmentResult(integrations.IntegrationTypeHAProxy)

	available, err := a.IsAvailable()
	if err != nil {
		result.Status = integrations.AssessmentStatusFailed
		result.Error = err.Error()
		return result, nil
	}
	if !available {
		result.Status = integrations.AssessmentStatusUnsupported
		result.Details = map[string]interface{}{
			"reason": "haproxy binary not found in PATH",
		}
		return result, nil
	}

	result.Status = integrations.AssessmentStatusInProgress

	// Get HAProxy version.
	version, err := getHAProxyVersion()
	if err == nil {
		result.Details["version"] = version
	}

	// Check for common config paths.
	configPaths := []string{
		"/etc/haproxy/haproxy.cfg",
		"/etc/haproxy.cfg",
		"/usr/local/etc/haproxy/haproxy.cfg",
	}
	foundConfig := ""
	for _, path := range configPaths {
		if _, err := os.Stat(path); err == nil {
			foundConfig = path
			break
		}
	}
	if foundConfig != "" {
		result.Details["configPath"] = foundConfig

		// Read and inspect config for TLS/PQC settings.
		content, err := os.ReadFile(foundConfig)
		if err == nil {
			configContent := string(content)
			result.Details["configContent"] = configContent

			// Check for TLS settings.
			if strings.Contains(configContent, "ssl") || strings.Contains(configContent, "SSL") {
				result.Details["tlsConfigured"] = true
			} else {
				result.AddFinding(integrations.NewIntegrationFinding(
					"haproxy-001",
					string(integrations.IntegrationTypeHAProxy),
					foundConfig,
					"missing_tls",
					"No TLS/SSL configuration found in HAProxy config",
					integrations.FindingSeverityHigh,
				))
			}

			// Check for PQC/hybrid groups.
			if strings.Contains(configContent, "X25519MLKEM768") || strings.Contains(configContent, "mlkem") {
				result.Details["pqcConfigured"] = true
			} else {
				result.AddFinding(integrations.NewIntegrationFinding(
					"haproxy-002",
					string(integrations.IntegrationTypeHAProxy),
					foundConfig,
					"no_pqc",
					"No post-quantum/hybrid key exchange groups configured",
					integrations.FindingSeverityMedium,
				))
			}

			// Check for weak protocols.
			if strings.Contains(configContent, "sslv3") || strings.Contains(configContent, "SSLv3") {
				result.AddFinding(integrations.NewIntegrationFinding(
					"haproxy-003",
					string(integrations.IntegrationTypeHAProxy),
					foundConfig,
					"weak_protocol",
					"SSLv3 protocol detected (weak and deprecated)",
					integrations.FindingSeverityCritical,
				))
			}
			if strings.Contains(configContent, "tlsv1.0") || strings.Contains(configContent, "TLSv1.0") {
				result.AddFinding(integrations.NewIntegrationFinding(
					"haproxy-004",
					string(integrations.IntegrationTypeHAProxy),
					foundConfig,
					"weak_protocol",
					"TLSv1.0 protocol detected (weak and deprecated)",
					integrations.FindingSeverityHigh,
				))
			}
		}
	} else {
		result.AddFinding(integrations.NewIntegrationFinding(
			"haproxy-005",
			string(integrations.IntegrationTypeHAProxy),
			"",
			"no_config",
			"No HAProxy configuration file found in common locations",
			integrations.FindingSeverityMedium,
		))
	}

	result.Status = integrations.AssessmentStatusCompleted
	result.AssessedAt = time.Now().UTC().Format(time.RFC3339)
	return result, nil
}

// getHAProxyVersion returns the HAProxy version string.
func getHAProxyVersion() (string, error) {
	cmd := exec.Command("haproxy", "-v")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

// Ensure Assessor implements the integrations.Assessor interface.
var _ integrations.Assessor = (*Assessor)(nil)
