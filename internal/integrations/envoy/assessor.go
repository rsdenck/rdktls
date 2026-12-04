// Package envoy provides a read-only Envoy integration assessor for Phase 7.
// It detects Envoy installation, inspects configuration, and reports TLS/PQC
// findings without making any changes.
package envoy

import (
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/integrations"
)

// Assessor assesses Envoy installations.
type Assessor struct{}

// NewAssessor creates a new Envoy assessor.
func NewAssessor() *Assessor {
	return &Assessor{}
}

// Type returns the integration type.
func (a *Assessor) Type() integrations.IntegrationType {
	return integrations.IntegrationTypeEnvoy
}

// IsAvailable checks if Envoy is available in this environment.
func (a *Assessor) IsAvailable() (bool, error) {
	_, err := exec.LookPath("envoy")
	if err != nil {
		return false, nil
	}
	return true, nil
}

// Assess performs a read-only assessment of Envoy.
func (a *Assessor) Assess() (*integrations.AssessmentResult, error) {
	result := integrations.NewAssessmentResult(integrations.IntegrationTypeEnvoy)

	available, err := a.IsAvailable()
	if err != nil {
		result.Status = integrations.AssessmentStatusFailed
		result.Error = err.Error()
		return result, nil
	}
	if !available {
		result.Status = integrations.AssessmentStatusUnsupported
		result.Details = map[string]interface{}{
			"reason": "envoy binary not found in PATH",
		}
		return result, nil
	}

	result.Status = integrations.AssessmentStatusInProgress

	// Get Envoy version.
	version, err := getEnvoyVersion()
	if err == nil {
		result.Details["version"] = version
	}

	// Check for common config paths.
	configPaths := []string{
		"/etc/envoy/envoy.yaml",
		"/etc/envoy/envoy.json",
		"/usr/local/etc/envoy/envoy.yaml",
		"/etc/envoy.yaml",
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

		content, err := os.ReadFile(foundConfig)
		if err == nil {
			configContent := string(content)
			result.Details["configContent"] = configContent

			// Check for TLS settings.
			if strings.Contains(configContent, "tls") || strings.Contains(configContent, "TLS") ||
				strings.Contains(configContent, "ssl") || strings.Contains(configContent, "SSL") {
				result.Details["tlsConfigured"] = true
			} else {
				result.AddFinding(integrations.NewIntegrationFinding(
					"envoy-001",
					string(integrations.IntegrationTypeEnvoy),
					foundConfig,
					"missing_tls",
					"No TLS/SSL configuration found in Envoy config",
					integrations.FindingSeverityHigh,
				))
			}

			// Check for PQC/hybrid groups.
			if strings.Contains(configContent, "X25519MLKEM768") || strings.Contains(configContent, "mlkem") {
				result.Details["pqcConfigured"] = true
			} else {
				result.AddFinding(integrations.NewIntegrationFinding(
					"envoy-002",
					string(integrations.IntegrationTypeEnvoy),
					foundConfig,
					"no_pqc",
					"No post-quantum/hybrid key exchange groups configured",
					integrations.FindingSeverityMedium,
				))
			}

			// Check for weak protocols.
			if strings.Contains(configContent, "TLSv1.0") || strings.Contains(configContent, "tlsv1.0") ||
				strings.Contains(configContent, "TLSVERSION_TLS10") {
				result.AddFinding(integrations.NewIntegrationFinding(
					"envoy-003",
					string(integrations.IntegrationTypeEnvoy),
					foundConfig,
					"weak_protocol",
					"TLSv1.0 protocol detected (weak and deprecated)",
					integrations.FindingSeverityHigh,
				))
			}
			if strings.Contains(configContent, "TLSv1.1") || strings.Contains(configContent, "tlsv1.1") ||
				strings.Contains(configContent, "TLSVERSION_TLS11") {
				result.AddFinding(integrations.NewIntegrationFinding(
					"envoy-004",
					string(integrations.IntegrationTypeEnvoy),
					foundConfig,
					"weak_protocol",
					"TLSv1.1 protocol detected (weak and deprecated)",
					integrations.FindingSeverityMedium,
				))
			}
		}
	} else {
		result.AddFinding(integrations.NewIntegrationFinding(
			"envoy-005",
			string(integrations.IntegrationTypeEnvoy),
			"",
			"no_config",
			"No Envoy configuration file found in common locations",
			integrations.FindingSeverityMedium,
		))
	}

	result.Status = integrations.AssessmentStatusCompleted
	result.AssessedAt = time.Now().UTC().Format(time.RFC3339)
	return result, nil
}

// getEnvoyVersion returns the Envoy version string.
func getEnvoyVersion() (string, error) {
	cmd := exec.Command("envoy", "--version")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

// Ensure Assessor implements the integrations.Assessor interface.
var _ integrations.Assessor = (*Assessor)(nil)
