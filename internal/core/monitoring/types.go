// Package monitoring implements Phase 10: Continuous Monitoring for rdktls.
// It provides scheduled checks, drift monitoring (cert/negotiation/policy),
// alerting, and historical evidence tracking.
package monitoring

import (
	"fmt"
	"time"
)

// CheckStatus represents the status of a scheduled check.
type CheckStatus string

const (
	// CheckStatusScheduled means the check is scheduled but not yet run.
	CheckStatusScheduled CheckStatus = "scheduled"
	// CheckStatusRunning means the check is currently executing.
	CheckStatusRunning CheckStatus = "running"
	// CheckStatusCompleted means the check completed successfully.
	CheckStatusCompleted CheckStatus = "completed"
	// CheckStatusFailed means the check failed during execution.
	CheckStatusFailed CheckStatus = "failed"
	// CheckStatusSkipped means the check was skipped.
	CheckStatusSkipped CheckStatus = "skipped"
)

// DriftType represents the type of drift detected.
type DriftType string

const (
	// DriftTypeCertificate means a certificate drift was detected.
	DriftTypeCertificate DriftType = "certificate"
	// DriftTypeNegotiation means a TLS negotiation drift was detected.
	DriftTypeNegotiation DriftType = "negotiation"
	// DriftTypePolicy means a policy compliance drift was detected.
	DriftTypePolicy DriftType = "policy"
	// DriftTypeConfiguration means a server configuration drift was detected.
	DriftTypeConfiguration DriftType = "configuration"
)

// DriftSeverity represents the severity of a drift event.
type DriftSeverity string

const (
	// DriftSeverityCritical means the drift is critical and requires immediate action.
	DriftSeverityCritical DriftSeverity = "critical"
	// DriftSeverityHigh means the drift is high severity.
	DriftSeverityHigh DriftSeverity = "high"
	// DriftSeverityMedium means the drift is medium severity.
	DriftSeverityMedium DriftSeverity = "medium"
	// DriftSeverityLow means the drift is low severity.
	DriftSeverityLow DriftSeverity = "low"
	// DriftSeverityInfo means the drift is informational only.
	DriftSeverityInfo DriftSeverity = "info"
)

// AlertSeverity represents the severity of an alert.
type AlertSeverity string

const (
	// AlertSeverityCritical means the alert is critical.
	AlertSeverityCritical AlertSeverity = "critical"
	// AlertSeverityHigh means the alert is high severity.
	AlertSeverityHigh AlertSeverity = "high"
	// AlertSeverityMedium means the alert is medium severity.
	AlertSeverityMedium AlertSeverity = "medium"
	// AlertSeverityLow means the alert is low severity.
	AlertSeverityLow AlertSeverity = "low"
	// AlertSeverityInfo means the alert is informational only.
	AlertSeverityInfo AlertSeverity = "info"
)

// AlertStatus represents the status of an alert.
type AlertStatus string

const (
	// AlertStatusOpen means the alert is open and unresolved.
	AlertStatusOpen AlertStatus = "open"
	// AlertStatusAcknowledged means the alert has been acknowledged.
	AlertStatusAcknowledged AlertStatus = "acknowledged"
	// AlertStatusResolved means the alert has been resolved.
	AlertStatusResolved AlertStatus = "resolved"
	// AlertStatusClosed means the alert has been closed.
	AlertStatusClosed AlertStatus = "closed"
)

// ScheduledCheck represents a scheduled monitoring check.
type ScheduledCheck struct {
	// ID is a unique identifier for the check.
	ID string `json:"id"`
	// Name is a human-readable check name.
	Name string `json:"name"`
	// Description describes what the check does.
	Description string `json:"description,omitempty"`
	// AssetID identifies the asset being checked.
	AssetID string `json:"assetId,omitempty"`
	// CheckType is the type of check (certificate, negotiation, policy, configuration).
	CheckType DriftType `json:"checkType"`
	// Interval is the interval between checks (e.g., "1h", "24h", "7d").
	Interval string `json:"interval"`
	// Enabled indicates whether the check is enabled.
	Enabled bool `json:"enabled"`
	// LastRun is when the check was last executed (RFC3339).
	LastRun string `json:"lastRun,omitempty"`
	// NextRun is when the check is next scheduled (RFC3339).
	NextRun string `json:"nextRun,omitempty"`
	// Status is the current status of the check.
	Status CheckStatus `json:"status"`
	// LastResult is the result of the last run.
	LastResult string `json:"lastResult,omitempty"`
	// Error is the error if the check failed.
	Error string `json:"error,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewScheduledCheck creates a new ScheduledCheck.
func NewScheduledCheck(id, name, assetID string, checkType DriftType, interval string) *ScheduledCheck {
	return &ScheduledCheck{
		ID:        id,
		Name:      name,
		AssetID:   assetID,
		CheckType: checkType,
		Interval:  interval,
		Enabled:   true,
		Status:    CheckStatusScheduled,
		Evidence:  map[string]interface{}{},
	}
}

// IsDue returns whether the check is due to run based on NextRun.
func (c *ScheduledCheck) IsDue() bool {
	if c.NextRun == "" {
		return true
	}
	nextRun, err := time.Parse(time.RFC3339, c.NextRun)
	if err != nil {
		return true
	}
	return time.Now().UTC().After(nextRun)
}

// DriftEvent represents a detected drift event.
type DriftEvent struct {
	// ID is a unique identifier for the drift event.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId"`
	// Type is the type of drift detected.
	Type DriftType `json:"type"`
	// Severity is the severity of the drift.
	Severity DriftSeverity `json:"severity"`
	// Description describes the drift.
	Description string `json:"description"`
	// PreviousValue is the value before the drift.
	PreviousValue string `json:"previousValue,omitempty"`
	// CurrentValue is the value after the drift.
	CurrentValue string `json:"currentValue,omitempty"`
	// DetectedAt is when the drift was detected (RFC3339).
	DetectedAt string `json:"detectedAt,omitempty"`
	// ResolvedAt is when the drift was resolved (RFC3339).
	ResolvedAt string `json:"resolvedAt,omitempty"`
	// Status is the current status of the drift event.
	Status AlertStatus `json:"status"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewDriftEvent creates a new DriftEvent.
func NewDriftEvent(id, assetID string, driftType DriftType, severity DriftSeverity, description, previousValue, currentValue string) *DriftEvent {
	return &DriftEvent{
		ID:            id,
		AssetID:       assetID,
		Type:          driftType,
		Severity:      severity,
		Description:   description,
		PreviousValue: previousValue,
		CurrentValue:  currentValue,
		DetectedAt:    time.Now().UTC().Format(time.RFC3339),
		Status:        AlertStatusOpen,
		Evidence:      map[string]interface{}{},
	}
}

// IsResolved returns whether the drift event has been resolved.
func (d *DriftEvent) IsResolved() bool {
	return d.Status == AlertStatusResolved || d.Status == AlertStatusClosed
}

// Alert represents an alert generated from a drift event or check failure.
type Alert struct {
	// ID is a unique identifier for the alert.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId"`
	// Title is a human-readable alert title.
	Title string `json:"title"`
	// Description describes the alert.
	Description string `json:"description"`
	// Severity is the alert severity.
	Severity AlertSeverity `json:"severity"`
	// Status is the current status of the alert.
	Status AlertStatus `json:"status"`
	// RelatedDriftID references a related drift event (if any).
	RelatedDriftID string `json:"relatedDriftId,omitempty"`
	// CreatedAt is when the alert was created (RFC3339).
	CreatedAt string `json:"createdAt,omitempty"`
	// UpdatedAt is when the alert was last updated (RFC3339).
	UpdatedAt string `json:"updated_at,omitempty"`
	// ResolvedAt is when the alert was resolved (RFC3339).
	ResolvedAt string `json:"resolvedAt,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewAlert creates a new Alert.
func NewAlert(id, assetID, title, description string, severity AlertSeverity) *Alert {
	now := time.Now().UTC().Format(time.RFC3339)
	return &Alert{
		ID:          id,
		AssetID:     assetID,
		Title:       title,
		Description: description,
		Severity:    severity,
		Status:      AlertStatusOpen,
		CreatedAt:   now,
		UpdatedAt:   now,
		Evidence:    map[string]interface{}{},
	}
}

// IsOpen returns whether the alert is open.
func (a *Alert) IsOpen() bool {
	return a.Status == AlertStatusOpen || a.Status == AlertStatusAcknowledged
}

// IsResolved returns whether the alert has been resolved.
func (a *Alert) IsResolved() bool {
	return a.Status == AlertStatusResolved || a.Status == AlertStatusClosed
}

// HistoricalEvidence represents a historical evidence record.
type HistoricalEvidence struct {
	// ID is a unique identifier for the evidence record.
	ID string `json:"id"`
	// AssetID identifies the affected asset.
	AssetID string `json:"assetId"`
	// Type is the type of evidence (certificate, negotiation, policy, configuration).
	Type DriftType `json:"type"`
	// Timestamp is when the evidence was collected (RFC3339).
	Timestamp string `json:"timestamp"`
	// Value is the captured value/state.
	Value string `json:"value"`
	// Source is the source of the evidence.
	Source string `json:"source,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewHistoricalEvidence creates a new HistoricalEvidence record.
func NewHistoricalEvidence(id, assetID string, driftType DriftType, timestamp, value, source string) *HistoricalEvidence {
	return &HistoricalEvidence{
		ID:        id,
		AssetID:   assetID,
		Type:      driftType,
		Timestamp: timestamp,
		Value:     value,
		Source:    source,
		Evidence:  map[string]interface{}{},
	}
}

// MonitoringEngine manages continuous monitoring operations.
type MonitoringEngine struct {
	checks         map[string]*ScheduledCheck
	driftEvents    map[string]*DriftEvent
	alerts         map[string]*Alert
	historical     map[string][]*HistoricalEvidence
	nextCheckID    int
	nextDriftID    int
	nextAlertID    int
	nextEvidenceID int
}

// NewMonitoringEngine creates a new MonitoringEngine.
func NewMonitoringEngine() *MonitoringEngine {
	return &MonitoringEngine{
		checks:      make(map[string]*ScheduledCheck),
		driftEvents: make(map[string]*DriftEvent),
		alerts:      make(map[string]*Alert),
		historical:  make(map[string][]*HistoricalEvidence),
	}
}

// CreateCheck creates a new scheduled check.
func (m *MonitoringEngine) CreateCheck(name, assetID string, checkType DriftType, interval string) *ScheduledCheck {
	m.nextCheckID++
	id := fmt.Sprintf("check-%d", m.nextCheckID)
	check := NewScheduledCheck(id, name, assetID, checkType, interval)
	m.checks[id] = check
	return check
}

// GetCheck returns a check by ID.
func (m *MonitoringEngine) GetCheck(id string) (*ScheduledCheck, bool) {
	check, ok := m.checks[id]
	return check, ok
}

// ListChecks returns all checks.
func (m *MonitoringEngine) ListChecks() []*ScheduledCheck {
	checks := make([]*ScheduledCheck, 0, len(m.checks))
	for _, c := range m.checks {
		checks = append(checks, c)
	}
	return checks
}

// ListEnabledChecks returns all enabled checks.
func (m *MonitoringEngine) ListEnabledChecks() []*ScheduledCheck {
	var checks []*ScheduledCheck
	for _, c := range m.checks {
		if c.Enabled {
			checks = append(checks, c)
		}
	}
	return checks
}

// RecordDrift records a drift event and generates an alert.
func (m *MonitoringEngine) RecordDrift(assetID string, driftType DriftType, severity DriftSeverity, description, previousValue, currentValue string) *DriftEvent {
	m.nextDriftID++
	id := fmt.Sprintf("drift-%d", m.nextDriftID)
	event := NewDriftEvent(id, assetID, driftType, severity, description, previousValue, currentValue)
	m.driftEvents[id] = event

	// Also create an alert for the drift.
	m.nextAlertID++
	alertID := fmt.Sprintf("alert-%d", m.nextAlertID)
	alert := NewAlert(alertID, assetID, fmt.Sprintf("Drift Detected: %s", description), description, severityToAlertSeverity(severity))
	alert.RelatedDriftID = id
	m.alerts[alertID] = alert

	// Record historical evidence.
	m.nextEvidenceID++
	evidenceID := fmt.Sprintf("evidence-%d", m.nextEvidenceID)
	evidence := NewHistoricalEvidence(evidenceID, assetID, driftType, event.DetectedAt, currentValue, "drift-detection")
	m.addHistoricalEvidence(assetID, evidence)

	return event
}

// RecordHistoricalEvidence records historical evidence for an asset.
func (m *MonitoringEngine) RecordHistoricalEvidence(assetID string, driftType DriftType, timestamp, value, source string) *HistoricalEvidence {
	m.nextEvidenceID++
	id := fmt.Sprintf("evidence-%d", m.nextEvidenceID)
	evidence := NewHistoricalEvidence(id, assetID, driftType, timestamp, value, source)
	m.addHistoricalEvidence(assetID, evidence)
	return evidence
}

func (m *MonitoringEngine) addHistoricalEvidence(assetID string, evidence *HistoricalEvidence) {
	m.historical[assetID] = append(m.historical[assetID], evidence)
}

// GetDriftEvents returns all drift events.
func (m *MonitoringEngine) GetDriftEvents() []*DriftEvent {
	events := make([]*DriftEvent, 0, len(m.driftEvents))
	for _, e := range m.driftEvents {
		events = append(events, e)
	}
	return events
}

// GetOpenDriftEvents returns all open drift events.
func (m *MonitoringEngine) GetOpenDriftEvents() []*DriftEvent {
	var events []*DriftEvent
	for _, e := range m.driftEvents {
		if !e.IsResolved() {
			events = append(events, e)
		}
	}
	return events
}

// GetAlerts returns all alerts.
func (m *MonitoringEngine) GetAlerts() []*Alert {
	alerts := make([]*Alert, 0, len(m.alerts))
	for _, a := range m.alerts {
		alerts = append(alerts, a)
	}
	return alerts
}

// GetOpenAlerts returns all open alerts.
func (m *MonitoringEngine) GetOpenAlerts() []*Alert {
	var alerts []*Alert
	for _, a := range m.alerts {
		if a.IsOpen() {
			alerts = append(alerts, a)
		}
	}
	return alerts
}

// GetHistoricalEvidence returns historical evidence for an asset.
func (m *MonitoringEngine) GetHistoricalEvidence(assetID string) []*HistoricalEvidence {
	return m.historical[assetID]
}

// ResolveDrift resolves a drift event and its related alert.
func (m *MonitoringEngine) ResolveDrift(driftID string) error {
	event, ok := m.driftEvents[driftID]
	if !ok {
		return fmt.Errorf("drift event %s not found", driftID)
	}
	event.Status = AlertStatusResolved
	event.ResolvedAt = time.Now().UTC().Format(time.RFC3339)

	// Also resolve related alert.
	for _, a := range m.alerts {
		if a.RelatedDriftID == driftID && a.IsOpen() {
			a.Status = AlertStatusResolved
			a.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
			a.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		}
	}
	return nil
}

// ResolveAlert resolves an alert.
func (m *MonitoringEngine) ResolveAlert(alertID string) error {
	alert, ok := m.alerts[alertID]
	if !ok {
		return fmt.Errorf("alert %s not found", alertID)
	}
	alert.Status = AlertStatusResolved
	alert.ResolvedAt = time.Now().UTC().Format(time.RFC3339)
	alert.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// AcknowledgeAlert acknowledges an alert.
func (m *MonitoringEngine) AcknowledgeAlert(alertID string) error {
	alert, ok := m.alerts[alertID]
	if !ok {
		return fmt.Errorf("alert %s not found", alertID)
	}
	alert.Status = AlertStatusAcknowledged
	alert.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return nil
}

// GetOpenAlertCount returns the number of open alerts.
func (m *MonitoringEngine) GetOpenAlertCount() int {
	count := 0
	for _, a := range m.alerts {
		if a.IsOpen() {
			count++
		}
	}
	return count
}

// GetOpenDriftCount returns the number of open drift events.
func (m *MonitoringEngine) GetOpenDriftCount() int {
	count := 0
	for _, e := range m.driftEvents {
		if !e.IsResolved() {
			count++
		}
	}
	return count
}

// severityToAlertSeverity converts a DriftSeverity to an AlertSeverity.
func severityToAlertSeverity(s DriftSeverity) AlertSeverity {
	switch s {
	case DriftSeverityCritical:
		return AlertSeverityCritical
	case DriftSeverityHigh:
		return AlertSeverityHigh
	case DriftSeverityMedium:
		return AlertSeverityMedium
	case DriftSeverityLow:
		return AlertSeverityLow
	case DriftSeverityInfo:
		return AlertSeverityInfo
	default:
		return AlertSeverityInfo
	}
}
