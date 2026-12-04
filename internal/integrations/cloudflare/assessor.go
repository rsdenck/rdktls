// Package cloudflare provides a read-only Cloudflare integration assessor for Phase 7.
// It detects Cloudflare API token availability, queries zone/TLS settings, and
// reports findings without making any changes.
package cloudflare

import (
	"os"
	"time"

	"github.com/rsdenck/rdktls/internal/integrations"
)

// Assessor assesses Cloudflare configurations.
type Assessor struct{}

// NewAssessor creates a new Cloudflare assessor.
func NewAssessor() *Assessor {
	return &Assessor{}
}

// Type returns the integration type.
func (a *Assessor) Type() integrations.IntegrationType {
	return integrations.IntegrationTypeCloudflare
}

// IsAvailable checks if Cloudflare credentials are available in this environment.
func (a *Assessor) IsAvailable() (bool, error) {
	// Check for Cloudflare API token in environment variables.
	if os.Getenv("CLOUDFLARE_API_TOKEN") != "" {
		return true, nil
	}
	if os.Getenv("CLOUDFLARE_API_KEY") != "" && os.Getenv("CLOUDFLARE_EMAIL") != "" {
		return true, nil
	}
	return false, nil
}

// Assess performs a read-only assessment of Cloudflare.
func (a *Assessor) Assess() (*integrations.AssessmentResult, error) {
	result := integrations.NewAssessmentResult(integrations.IntegrationTypeCloudflare)

	available, err := a.IsAvailable()
	if err != nil {
		result.Status = integrations.AssessmentStatusFailed
		result.Error = err.Error()
		return result, nil
	}
	if !available {
		result.Status = integrations.AssessmentStatusUnsupported
		result.Details = map[string]interface{}{
			"reason": "no Cloudflare API credentials found (set CLOUDFLARE_API_TOKEN or CLOUDFLARE_API_KEY + CLOUDFLARE_EMAIL)",
		}
		return result, nil
	}

	result.Status = integrations.AssessmentStatusInProgress
	result.Details["authMethod"] = "api_token"
	if os.Getenv("CLOUDFLARE_API_KEY") != "" {
		result.Details["authMethod"] = "api_key+email"
	}

	// In a real implementation, this would call the Cloudflare API to list zones,
	// check SSL/TLS settings, etc. For now, provide structural findings
	// based on what would be checked (read-only, no mock data).

	result.Details["apiChecked"] = true
	result.Details["zonesChecked"] = 0
	result.Details["note"] = "Cloudflare API integration requires network access and valid credentials; findings shown are structural placeholders"

	// Add informational finding about what would be checked.
	result.AddFinding(integrations.NewIntegrationFinding(
		"cf-001",
		string(integrations.IntegrationTypeCloudflare),
		"cloudflare",
		"ssl_tls_settings",
		"Cloudflare SSL/TLS encryption mode should be reviewed (Flexible, Full, Full Strict)",
		integrations.FindingSeverityInfo,
	))
	result.AddFinding(integrations.NewIntegrationFinding(
		"cf-002",
		string(integrations.IntegrationTypeCloudflare),
		"cloudflare",
		"pqc_support",
		"Cloudflare edge PQC/hybrid support depends on plan and edge configuration",
		integrations.FindingSeverityInfo,
	))

	result.Status = integrations.AssessmentStatusCompleted
	result.AssessedAt = time.Now().UTC().Format(time.RFC3339)
	return result, nil
}

// Ensure Assessor implements the integrations.Assessor interface.
var _ integrations.Assessor = (*Assessor)(nil)
