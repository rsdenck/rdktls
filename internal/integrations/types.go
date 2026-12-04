// Package integrations provides Phase 7 Proxy and Cloud Integrations for rdktls.
// It provides read-only assessment adapters for HAProxy, Envoy, Kubernetes, and
// Cloudflare. All integrations are read-only by design; authorized changes require
// explicit user confirmation and follow the remediation engine (Phase 6) patterns.
package integrations

import (
	"time"
)

// IntegrationType represents the type of integration.
type IntegrationType string

const (
	// IntegrationTypeHAProxy represents HAProxy.
	IntegrationTypeHAProxy IntegrationType = "haproxy"
	// IntegrationTypeEnvoy represents Envoy proxy.
	IntegrationTypeEnvoy IntegrationType = "envoy"
	// IntegrationTypeKubernetes represents Kubernetes.
	IntegrationTypeKubernetes IntegrationType = "kubernetes"
	// IntegrationTypeCloudflare represents Cloudflare.
	IntegrationTypeCloudflare IntegrationType = "cloudflare"
)

// AssessmentStatus represents the current state of an integration assessment.
type AssessmentStatus string

const (
	// AssessmentStatusPending means the assessment has not yet been executed.
	AssessmentStatusPending AssessmentStatus = "pending"
	// AssessmentStatusInProgress means the assessment is currently running.
	AssessmentStatusInProgress AssessmentStatus = "in_progress"
	// AssessmentStatusCompleted means the assessment completed successfully.
	AssessmentStatusCompleted AssessmentStatus = "completed"
	// AssessmentStatusFailed means the assessment failed during execution.
	AssessmentStatusFailed AssessmentStatus = "failed"
	// AssessmentStatusUnsupported means the integration is not supported in this environment.
	AssessmentStatusUnsupported AssessmentStatus = "unsupported"
)

// FindingSeverity represents the severity of a finding.
type FindingSeverity string

const (
	// FindingSeverityCritical means immediate action is required.
	FindingSeverityCritical FindingSeverity = "critical"
	// FindingSeverityHigh means action should be taken soon.
	FindingSeverityHigh FindingSeverity = "high"
	// FindingSeverityMedium means action should be planned.
	FindingSeverityMedium FindingSeverity = "medium"
	// FindingSeverityLow means action is optional.
	FindingSeverityLow FindingSeverity = "low"
	// FindingSeverityInfo means informational only.
	FindingSeverityInfo FindingSeverity = "info"
)

// IntegrationFinding represents a finding from an integration assessment.
type IntegrationFinding struct {
	// ID is a unique identifier for the finding.
	ID string `json:"id"`
	// IntegrationType is the type of integration that produced the finding.
	IntegrationType IntegrationType `json:"integrationType"`
	// Resource identifies the affected resource.
	Resource string `json:"resource"`
	// Type is the category of the finding.
	Type string `json:"type"`
	// Description describes the finding.
	Description string `json:"description"`
	// Severity is the severity level.
	Severity FindingSeverity `json:"severity"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
	// Recommendation provides remediation guidance.
	Recommendation string `json:"recommendation,omitempty"`
	// DetectedAt is when the finding was detected (RFC3339).
	DetectedAt string `json:"detectedAt,omitempty"`
}

// NewIntegrationFinding creates a new IntegrationFinding.
func NewIntegrationFinding(id, integrationType, resource, findingType, description string, severity FindingSeverity) *IntegrationFinding {
	return &IntegrationFinding{
		ID:              id,
		IntegrationType: IntegrationType(integrationType),
		Resource:        resource,
		Type:            findingType,
		Description:     description,
		Severity:        severity,
		Evidence:        map[string]interface{}{},
		DetectedAt:      time.Now().UTC().Format(time.RFC3339),
	}
}

// AssessmentResult represents the result of assessing an integration.
type AssessmentResult struct {
	// IntegrationType is the type of integration assessed.
	IntegrationType IntegrationType `json:"integrationType"`
	// Status is the current state of the assessment.
	Status AssessmentStatus `json:"status"`
	// Findings are the findings from the assessment.
	Findings []*IntegrationFinding `json:"findings"`
	// Details contains integration-specific details.
	Details map[string]interface{} `json:"details,omitempty"`
	// Error is the error if the assessment failed.
	Error string `json:"error,omitempty"`
	// AssessedAt is when the assessment was performed (RFC3339).
	AssessedAt string `json:"assessedAt,omitempty"`
}

// NewAssessmentResult creates a new AssessmentResult.
func NewAssessmentResult(integrationType IntegrationType) *AssessmentResult {
	return &AssessmentResult{
		IntegrationType: integrationType,
		Status:          AssessmentStatusPending,
		Findings:        []*IntegrationFinding{},
		Details:         map[string]interface{}{},
		AssessedAt:      time.Now().UTC().Format(time.RFC3339),
	}
}

// AddFinding adds a finding to the assessment result.
func (r *AssessmentResult) AddFinding(finding *IntegrationFinding) {
	r.Findings = append(r.Findings, finding)
}

// CriticalCount returns the number of critical findings.
func (r *AssessmentResult) CriticalCount() int {
	count := 0
	for _, f := range r.Findings {
		if f.Severity == FindingSeverityCritical {
			count++
		}
	}
	return count
}

// HighCount returns the number of high findings.
func (r *AssessmentResult) HighCount() int {
	count := 0
	for _, f := range r.Findings {
		if f.Severity == FindingSeverityHigh {
			count++
		}
	}
	return count
}

// IsClean returns whether there are no critical or high findings.
func (r *AssessmentResult) IsClean() bool {
	return r.CriticalCount() == 0 && r.HighCount() == 0
}

// Assessor is the interface for integration assessors.
type Assessor interface {
	// Type returns the integration type.
	Type() IntegrationType
	// IsAvailable checks if the integration is available in this environment.
	IsAvailable() (bool, error)
	// Assess performs a read-only assessment of the integration.
	Assess() (*AssessmentResult, error)
}

// Registry manages integration assessors.
type Registry struct {
	assessors map[IntegrationType]Assessor
}

// NewRegistry creates a new Registry.
func NewRegistry() *Registry {
	return &Registry{
		assessors: make(map[IntegrationType]Assessor),
	}
}

// Register registers an assessor for an integration type.
func (r *Registry) Register(assessor Assessor) {
	r.assessors[assessor.Type()] = assessor
}

// Get returns the assessor for an integration type, or nil if not registered.
func (r *Registry) Get(integrationType IntegrationType) Assessor {
	return r.assessors[integrationType]
}

// List returns all registered integration types.
func (r *Registry) List() []IntegrationType {
	types := make([]IntegrationType, 0, len(r.assessors))
	for t := range r.assessors {
		types = append(types, t)
	}
	return types
}

// AssessAll assesses all registered integrations and returns results.
func (r *Registry) AssessAll() map[IntegrationType]*AssessmentResult {
	results := make(map[IntegrationType]*AssessmentResult)
	for t, assessor := range r.assessors {
		result, err := assessor.Assess()
		if err != nil {
			result = NewAssessmentResult(t)
			result.Status = AssessmentStatusFailed
			result.Error = err.Error()
		}
		results[t] = result
	}
	return results
}
