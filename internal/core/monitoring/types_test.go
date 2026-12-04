package monitoring

import (
	"testing"
	"time"
)

func TestNewScheduledCheck(t *testing.T) {
	c := NewScheduledCheck("c1", "TLS Check", "asset-1", DriftTypeNegotiation, "1h")
	if c.ID != "c1" {
		t.Fatalf("expected ID 'c1', got %q", c.ID)
	}
	if c.Name != "TLS Check" {
		t.Fatalf("expected name 'TLS Check', got %q", c.Name)
	}
	if c.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", c.AssetID)
	}
	if c.CheckType != DriftTypeNegotiation {
		t.Fatalf("expected checkType 'negotiation', got %s", c.CheckType)
	}
	if c.Interval != "1h" {
		t.Fatalf("expected interval '1h', got %q", c.Interval)
	}
	if !c.Enabled {
		t.Fatal("expected enabled true")
	}
	if c.Status != CheckStatusScheduled {
		t.Fatalf("expected status 'scheduled', got %s", c.Status)
	}
	if c.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
}

func TestScheduledCheckIsDue(t *testing.T) {
	// Check with no NextRun should be due.
	c := NewScheduledCheck("c1", "Test", "asset-1", DriftTypeCertificate, "24h")
	if !c.IsDue() {
		t.Fatal("expected check with no NextRun to be due")
	}

	// Check with past NextRun should be due.
	c.NextRun = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if !c.IsDue() {
		t.Fatal("expected check with past NextRun to be due")
	}

	// Check with future NextRun should not be due.
	c.NextRun = time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	if c.IsDue() {
		t.Fatal("expected check with future NextRun not to be due")
	}

	// Check with invalid NextRun should be due.
	c.NextRun = "invalid-time"
	if !c.IsDue() {
		t.Fatal("expected check with invalid NextRun to be due")
	}
}

func TestNewCertificateInventoryEntry(t *testing.T) {
	// This test is just to verify the import path works
	_ = DriftTypeCertificate
	_ = DriftSeverityCritical
	_ = AlertSeverityCritical
	_ = AlertStatusOpen
}

func TestNewDriftEvent(t *testing.T) {
	d := NewDriftEvent("d1", "asset-1", DriftTypeCertificate, DriftSeverityHigh, "Cert expired", "2027-02-23", "2026-02-23")
	if d.ID != "d1" {
		t.Fatalf("expected ID 'd1', got %q", d.ID)
	}
	if d.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", d.AssetID)
	}
	if d.Type != DriftTypeCertificate {
		t.Fatalf("expected type 'certificate', got %s", d.Type)
	}
	if d.Severity != DriftSeverityHigh {
		t.Fatalf("expected severity 'high', got %s", d.Severity)
	}
	if d.Description != "Cert expired" {
		t.Fatalf("expected description 'Cert expired', got %q", d.Description)
	}
	if d.PreviousValue != "2027-02-23" {
		t.Fatalf("expected previousValue '2027-02-23', got %q", d.PreviousValue)
	}
	if d.CurrentValue != "2026-02-23" {
		t.Fatalf("expected currentValue '2026-02-23', got %q", d.CurrentValue)
	}
	if d.Status != AlertStatusOpen {
		t.Fatalf("expected status 'open', got %s", d.Status)
	}
	if d.DetectedAt == "" {
		t.Fatal("expected DetectedAt to be set")
	}
	if d.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
}

func TestDriftEventIsResolved(t *testing.T) {
	d := NewDriftEvent("d1", "asset-1", DriftTypeCertificate, DriftSeverityHigh, "Test", "old", "new")
	if d.IsResolved() {
		t.Fatal("expected not resolved")
	}

	d.Status = AlertStatusResolved
	if !d.IsResolved() {
		t.Fatal("expected resolved")
	}

	d.Status = AlertStatusClosed
	if !d.IsResolved() {
		t.Fatal("expected resolved for closed status")
	}
}

func TestNewAlert(t *testing.T) {
	a := NewAlert("a1", "asset-1", "Cert Expired", "Certificate has expired", AlertSeverityCritical)
	if a.ID != "a1" {
		t.Fatalf("expected ID 'a1', got %q", a.ID)
	}
	if a.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", a.AssetID)
	}
	if a.Title != "Cert Expired" {
		t.Fatalf("expected title 'Cert Expired', got %q", a.Title)
	}
	if a.Description != "Certificate has expired" {
		t.Fatalf("expected description, got %q", a.Description)
	}
	if a.Severity != AlertSeverityCritical {
		t.Fatalf("expected severity 'critical', got %s", a.Severity)
	}
	if a.Status != AlertStatusOpen {
		t.Fatalf("expected status 'open', got %s", a.Status)
	}
	if a.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
	if a.UpdatedAt == "" {
		t.Fatal("expected UpdatedAt to be set")
	}
	if a.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
}

func TestAlertIsOpen(t *testing.T) {
	a := NewAlert("a1", "asset-1", "Test", "Test", AlertSeverityHigh)
	if !a.IsOpen() {
		t.Fatal("expected open")
	}

	a.Status = AlertStatusAcknowledged
	if !a.IsOpen() {
		t.Fatal("expected acknowledged to be open")
	}

	a.Status = AlertStatusResolved
	if a.IsOpen() {
		t.Fatal("expected resolved not to be open")
	}

	a.Status = AlertStatusClosed
	if a.IsOpen() {
		t.Fatal("expected closed not to be open")
	}
}

func TestNewHistoricalEvidence(t *testing.T) {
	e := NewHistoricalEvidence("e1", "asset-1", DriftTypeNegotiation, "2026-12-03T10:00:00Z", "TLS 1.3", "scan")
	if e.ID != "e1" {
		t.Fatalf("expected ID 'e1', got %q", e.ID)
	}
	if e.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", e.AssetID)
	}
	if e.Type != DriftTypeNegotiation {
		t.Fatalf("expected type 'negotiation', got %s", e.Type)
	}
	if e.Timestamp != "2026-12-03T10:00:00Z" {
		t.Fatalf("expected timestamp '2026-12-03T10:00:00Z', got %q", e.Timestamp)
	}
	if e.Value != "TLS 1.3" {
		t.Fatalf("expected value 'TLS 1.3', got %q", e.Value)
	}
	if e.Source != "scan" {
		t.Fatalf("expected source 'scan', got %q", e.Source)
	}
	if e.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
}

func TestNewMonitoringEngine(t *testing.T) {
	m := NewMonitoringEngine()
	if m.checks == nil {
		t.Fatal("expected checks map to be initialized")
	}
	if m.driftEvents == nil {
		t.Fatal("expected driftEvents map to be initialized")
	}
	if m.alerts == nil {
		t.Fatal("expected alerts map to be initialized")
	}
	if m.historical == nil {
		t.Fatal("expected historical map to be initialized")
	}
}

func TestEngineCreateCheck(t *testing.T) {
	m := NewMonitoringEngine()
	c := m.CreateCheck("TLS Check", "asset-1", DriftTypeNegotiation, "1h")
	if c.ID == "" {
		t.Fatal("expected check ID to be generated")
	}
	if c.Name != "TLS Check" {
		t.Fatalf("expected name 'TLS Check', got %q", c.Name)
	}
	if c.CheckType != DriftTypeNegotiation {
		t.Fatalf("expected checkType 'negotiation', got %s", c.CheckType)
	}

	got, ok := m.GetCheck(c.ID)
	if !ok {
		t.Fatal("expected check to be found")
	}
	if got.ID != c.ID {
		t.Fatalf("expected check ID %q, got %q", c.ID, got.ID)
	}

	_, ok = m.GetCheck("nonexistent")
	if ok {
		t.Fatal("expected check not found")
	}
}

func TestEngineListChecks(t *testing.T) {
	m := NewMonitoringEngine()
	m.CreateCheck("Check 1", "asset-1", DriftTypeCertificate, "1h")
	m.CreateCheck("Check 2", "asset-2", DriftTypeNegotiation, "24h")
	checks := m.ListChecks()
	if len(checks) != 2 {
		t.Fatalf("expected 2 checks, got %d", len(checks))
	}
}

func TestEngineListEnabledChecks(t *testing.T) {
	m := NewMonitoringEngine()
	c1 := m.CreateCheck("Check 1", "asset-1", DriftTypeCertificate, "1h")
	c2 := m.CreateCheck("Check 2", "asset-2", DriftTypeNegotiation, "24h")
	c2.Enabled = false

	checks := m.ListEnabledChecks()
	if len(checks) != 1 {
		t.Fatalf("expected 1 enabled check, got %d", len(checks))
	}
	if checks[0].ID != c1.ID {
		t.Fatalf("expected check %s, got %s", c1.ID, checks[0].ID)
	}
}

func TestEngineRecordDrift(t *testing.T) {
	m := NewMonitoringEngine()
	event := m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityCritical, "Cert expired", "2027-02-23", "2026-02-23")
	if event.ID == "" {
		t.Fatal("expected drift event ID to be generated")
	}
	if event.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", event.AssetID)
	}
	if event.Type != DriftTypeCertificate {
		t.Fatalf("expected type 'certificate', got %s", event.Type)
	}
	if event.Severity != DriftSeverityCritical {
		t.Fatalf("expected severity 'critical', got %s", event.Severity)
	}
	if event.Status != AlertStatusOpen {
		t.Fatalf("expected status 'open', got %s", event.Status)
	}

	// Check that an alert was created.
	alerts := m.GetAlerts()
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].RelatedDriftID != event.ID {
		t.Fatalf("expected alert relatedDriftID %q, got %q", event.ID, alerts[0].RelatedDriftID)
	}
}

func TestEngineGetOpenDriftEvents(t *testing.T) {
	m := NewMonitoringEngine()
	m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityHigh, "Test 1", "old", "new")
	m.RecordDrift("asset-2", DriftTypeNegotiation, DriftSeverityMedium, "Test 2", "old", "new")

	openEvents := m.GetOpenDriftEvents()
	if len(openEvents) != 2 {
		t.Fatalf("expected 2 open drift events, got %d", len(openEvents))
	}

	// Resolve one event.
	if err := m.ResolveDrift(openEvents[0].ID); err != nil {
		t.Fatal(err)
	}

	openEvents = m.GetOpenDriftEvents()
	if len(openEvents) != 1 {
		t.Fatalf("expected 1 open drift event after resolution, got %d", len(openEvents))
	}
}

func TestEngineGetAlerts(t *testing.T) {
	m := NewMonitoringEngine()
	m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityCritical, "Test", "old", "new")

	alerts := m.GetAlerts()
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if !alerts[0].IsOpen() {
		t.Fatal("expected alert to be open")
	}
}

func TestEngineResolveAlert(t *testing.T) {
	m := NewMonitoringEngine()
	m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityHigh, "Test", "old", "new")

	alerts := m.GetAlerts()
	alertID := alerts[0].ID

	if err := m.ResolveAlert(alertID); err != nil {
		t.Fatal(err)
	}
	if alerts[0].IsOpen() {
		t.Fatal("expected alert to be resolved")
	}
}

func TestEngineAcknowledgeAlert(t *testing.T) {
	m := NewMonitoringEngine()
	m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityHigh, "Test", "old", "new")

	alerts := m.GetAlerts()
	alertID := alerts[0].ID

	if err := m.AcknowledgeAlert(alertID); err != nil {
		t.Fatal(err)
	}
	if alerts[0].Status != AlertStatusAcknowledged {
		t.Fatalf("expected status 'acknowledged', got %s", alerts[0].Status)
	}
	if !alerts[0].IsOpen() {
		t.Fatal("expected acknowledged alert to still be open")
	}
}

func TestEngineResolveDrift(t *testing.T) {
	m := NewMonitoringEngine()
	m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityHigh, "Test", "old", "new")

	events := m.GetOpenDriftEvents()
	eventID := events[0].ID

	if err := m.ResolveDrift(eventID); err != nil {
		t.Fatal(err)
	}
	if !events[0].IsResolved() {
		t.Fatal("expected drift event to be resolved")
	}

	// Related alert should also be resolved.
	alerts := m.GetAlerts()
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if !alerts[0].IsResolved() {
		t.Fatal("expected related alert to be resolved")
	}
}

func TestEngineGetCounts(t *testing.T) {
	m := NewMonitoringEngine()
	m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityHigh, "Test 1", "old", "new")
	m.RecordDrift("asset-2", DriftTypeNegotiation, DriftSeverityMedium, "Test 2", "old", "new")

	if m.GetOpenDriftCount() != 2 {
		t.Fatalf("expected 2 open drifts, got %d", m.GetOpenDriftCount())
	}
	if m.GetOpenAlertCount() != 2 {
		t.Fatalf("expected 2 open alerts, got %d", m.GetOpenAlertCount())
	}

	// Resolve one drift.
	events := m.GetOpenDriftEvents()
	if err := m.ResolveDrift(events[0].ID); err != nil {
		t.Fatal(err)
	}

	if m.GetOpenDriftCount() != 1 {
		t.Fatalf("expected 1 open drift after resolution, got %d", m.GetOpenDriftCount())
	}
	if m.GetOpenAlertCount() != 1 {
		t.Fatalf("expected 1 open alert after resolution, got %d", m.GetOpenAlertCount())
	}
}

func TestEngineRecordHistoricalEvidence(t *testing.T) {
	m := NewMonitoringEngine()
	evidence := m.RecordHistoricalEvidence("asset-1", DriftTypeCertificate, "2026-12-03T10:00:00Z", "TLS 1.3", "scan")
	if evidence.ID == "" {
		t.Fatal("expected evidence ID to be generated")
	}
	if evidence.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", evidence.AssetID)
	}
	if evidence.Type != DriftTypeCertificate {
		t.Fatalf("expected type 'certificate', got %s", evidence.Type)
	}
	if evidence.Value != "TLS 1.3" {
		t.Fatalf("expected value 'TLS 1.3', got %q", evidence.Value)
	}
	if evidence.Source != "scan" {
		t.Fatalf("expected source 'scan', got %q", evidence.Source)
	}

	// Retrieve historical evidence.
	evidences := m.GetHistoricalEvidence("asset-1")
	if len(evidences) != 1 {
		t.Fatalf("expected 1 evidence record, got %d", len(evidences))
	}
	if evidences[0].ID != evidence.ID {
		t.Fatalf("expected evidence ID %q, got %q", evidence.ID, evidences[0].ID)
	}
}

func TestEngineRecordDriftCreatesHistoricalEvidence(t *testing.T) {
	m := NewMonitoringEngine()
	m.RecordDrift("asset-1", DriftTypeCertificate, DriftSeverityHigh, "Cert expired", "2027-02-23", "2026-02-23")

	evidences := m.GetHistoricalEvidence("asset-1")
	if len(evidences) != 1 {
		t.Fatalf("expected 1 evidence record from drift, got %d", len(evidences))
	}
	if evidences[0].Type != DriftTypeCertificate {
		t.Fatalf("expected type 'certificate', got %s", evidences[0].Type)
	}
	if evidences[0].Value != "2026-02-23" {
		t.Fatalf("expected value '2026-02-23', got %q", evidences[0].Value)
	}
}
