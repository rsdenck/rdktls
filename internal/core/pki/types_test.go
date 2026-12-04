package pki

import (
	"encoding/json"
	"testing"
)

func TestNewCertificateInventoryEntry(t *testing.T) {
	e := NewCertificateInventoryEntry("e1", "asset-1", "CN=test", "CN=CA", "12345")
	if e.ID != "e1" {
		t.Fatalf("expected ID 'e1', got %q", e.ID)
	}
	if e.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", e.AssetID)
	}
	if e.Subject != "CN=test" {
		t.Fatalf("expected subject 'CN=test', got %q", e.Subject)
	}
	if e.Issuer != "CN=CA" {
		t.Fatalf("expected issuer 'CN=CA', got %q", e.Issuer)
	}
	if e.SerialNumber != "12345" {
		t.Fatalf("expected serialNumber '12345', got %q", e.SerialNumber)
	}
	if e.Status != CertificateStatusUnknown {
		t.Fatalf("expected status 'unknown', got %s", e.Status)
	}
	if e.SignatureAlgorithm != SignatureAlgorithmUnknown {
		t.Fatalf("expected signatureAlgorithm 'unknown', got %s", e.SignatureAlgorithm)
	}
	if e.SignatureReadiness != SignatureReadinessUnknown {
		t.Fatalf("expected readiness 'unknown', got %s", e.SignatureReadiness)
	}
	if e.DetectedAt == "" {
		t.Fatal("expected DetectedAt to be set")
	}
	if e.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
	if e.DNSNames == nil {
		t.Fatal("expected DNSNames to be initialized")
	}
}

func TestCertificateInventoryEntryIsExpiringSoon(t *testing.T) {
	e := NewCertificateInventoryEntry("e1", "asset-1", "CN=test", "CN=CA", "12345")
	e.DaysUntilExpiry = 10
	e.Status = CertificateStatusValid

	if !e.IsExpiringSoon(30) {
		t.Fatal("expected expiring soon within 30 days")
	}
	if e.IsExpiringSoon(5) {
		t.Fatal("expected not expiring soon within 5 days")
	}
}

func TestCertificateInventoryEntryIsExpired(t *testing.T) {
	e := NewCertificateInventoryEntry("e1", "asset-1", "CN=test", "CN=CA", "12345")
	e.Status = CertificateStatusValid
	e.DaysUntilExpiry = 30

	if e.IsExpired() {
		t.Fatal("expected not expired")
	}

	e.Status = CertificateStatusExpired
	if !e.IsExpired() {
		t.Fatal("expected expired")
	}

	e2 := NewCertificateInventoryEntry("e2", "asset-1", "CN=test", "CN=CA", "12345")
	e2.Status = CertificateStatusValid
	e2.DaysUntilExpiry = -1
	if !e2.IsExpired() {
		t.Fatal("expected expired with negative days")
	}
}

func TestNewCertificateInventory(t *testing.T) {
	inv := NewCertificateInventory("inv-1", "TLS Certificates")
	if inv.ID != "inv-1" {
		t.Fatalf("expected ID 'inv-1', got %q", inv.ID)
	}
	if inv.Name != "TLS Certificates" {
		t.Fatalf("expected name 'TLS Certificates', got %q", inv.Name)
	}
	if len(inv.Entries) != 0 {
		t.Fatalf("expected no entries, got %d", len(inv.Entries))
	}
	if inv.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
	if inv.UpdatedAt == "" {
		t.Fatal("expected UpdatedAt to be set")
	}
}

func TestCertificateInventoryAddEntry(t *testing.T) {
	inv := NewCertificateInventory("inv-1", "Test")
	e1 := NewCertificateInventoryEntry("e1", "a1", "CN=test1", "CN=CA", "1")
	e2 := NewCertificateInventoryEntry("e2", "a2", "CN=test2", "CN=CA", "2")

	inv.AddEntry(e1)
	inv.AddEntry(e2)

	if inv.EntryCount() != 2 {
		t.Fatalf("expected 2 entries, got %d", inv.EntryCount())
	}
	if inv.UpdatedAt == "" {
		t.Fatal("expected UpdatedAt to be updated")
	}
}

func TestCertificateInventoryCounts(t *testing.T) {
	inv := NewCertificateInventory("inv-1", "Test")

	// Valid cert
	e1 := NewCertificateInventoryEntry("e1", "a1", "CN=valid", "CN=CA", "1")
	e1.Status = CertificateStatusValid
	e1.DaysUntilExpiry = 60
	inv.AddEntry(e1)

	// Expiring cert
	e2 := NewCertificateInventoryEntry("e2", "a2", "CN=expiring", "CN=CA", "2")
	e2.Status = CertificateStatusValid
	e2.DaysUntilExpiry = 10
	inv.AddEntry(e2)

	// Expired cert
	e3 := NewCertificateInventoryEntry("e3", "a3", "CN=expired", "CN=CA", "3")
	e3.Status = CertificateStatusExpired
	e3.DaysUntilExpiry = -5
	inv.AddEntry(e3)

	// Not PQC ready
	e4 := NewCertificateInventoryEntry("e4", "a4", "CN=not-pqc", "CN=CA", "4")
	e4.SignatureReadiness = SignatureReadinessNotReady
	inv.AddEntry(e4)

	// mTLS disabled
	e5 := NewCertificateInventoryEntry("e5", "a5", "CN=no-mtls", "CN=CA", "5")
	e5.MTLSStatus = MTLSStatusDisabled
	inv.AddEntry(e5)

	if inv.ExpiringCount() != 1 {
		t.Fatalf("expected 1 expiring, got %d", inv.ExpiringCount())
	}
	if inv.ExpiredCount() != 1 {
		t.Fatalf("expected 1 expired, got %d", inv.ExpiredCount())
	}
	if inv.PQCNotReadyCount() != 1 {
		t.Fatalf("expected 1 PQC not ready, got %d", inv.PQCNotReadyCount())
	}
	if inv.MTLSDisabledCount() != 1 {
		t.Fatalf("expected 1 mTLS disabled, got %d", inv.MTLSDisabledCount())
	}
}

func TestNewSignatureReadinessAssessment(t *testing.T) {
	a := NewSignatureReadinessAssessment("a1", "asset-1", SignatureAlgorithmRSA, SignatureReadinessNotReady)
	if a.ID != "a1" {
		t.Fatalf("expected ID 'a1', got %q", a.ID)
	}
	if a.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", a.AssetID)
	}
	if a.CurrentAlgorithm != SignatureAlgorithmRSA {
		t.Fatalf("expected currentAlg 'RSA', got %s", a.CurrentAlgorithm)
	}
	if a.CurrentReadiness != SignatureReadinessNotReady {
		t.Fatalf("expected readiness 'not_ready', got %s", a.CurrentReadiness)
	}
	if a.RecommendedAlgorithm != SignatureAlgorithmMLDSA {
		t.Fatalf("expected recommended 'ML-DSA', got %s", a.RecommendedAlgorithm)
	}
	if a.AssessedAt == "" {
		t.Fatal("expected AssessedAt to be set")
	}
	if a.Evidence == nil {
		t.Fatal("expected Evidence to be initialized")
	}
	if a.Blockers == nil {
		t.Fatal("expected Blockers to be initialized")
	}
}

func TestNewMTLSAssessment(t *testing.T) {
	a := NewMTLSAssessment("a1", "asset-1", MTLSStatusDisabled, TrustChainStatusIncomplete)
	if a.ID != "a1" {
		t.Fatalf("expected ID 'a1', got %q", a.ID)
	}
	if a.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", a.AssetID)
	}
	if a.MTLSStatus != MTLSStatusDisabled {
		t.Fatalf("expected mtlsStatus 'disabled', got %s", a.MTLSStatus)
	}
	if a.TrustChainStatus != TrustChainStatusIncomplete {
		t.Fatalf("expected trustChainStatus 'incomplete', got %s", a.TrustChainStatus)
	}
	if a.TrustChainValid {
		t.Fatal("expected trustChainValid false")
	}
	if a.AssessedAt == "" {
		t.Fatal("expected AssessedAt to be set")
	}
	if a.Recommendations == nil {
		t.Fatal("expected Recommendations to be initialized")
	}
}

func TestNewRenewalPlan(t *testing.T) {
	now := timeNowForTest()
	r := NewRenewalPlan("r1", "cert-1", "asset-1", now, SignatureAlgorithmMLDSA)
	if r.ID != "r1" {
		t.Fatalf("expected ID 'r1', got %q", r.ID)
	}
	if r.CertificateID != "cert-1" {
		t.Fatalf("expected certificateID 'cert-1', got %q", r.CertificateID)
	}
	if r.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", r.AssetID)
	}
	if r.Status != RenewalStatusPending {
		t.Fatalf("expected status 'pending', got %s", r.Status)
	}
	if r.CurrentExpiry != now {
		t.Fatalf("expected currentExpiry '%s', got %q", now, r.CurrentExpiry)
	}
	if r.SignatureAlgorithm != SignatureAlgorithmMLDSA {
		t.Fatalf("expected signatureAlgorithm 'ML-DSA', got %s", r.SignatureAlgorithm)
	}
	if r.CreatedAt == "" {
		t.Fatal("expected CreatedAt to be set")
	}
}

func TestNewCertificateLifecycle(t *testing.T) {
	l := NewCertificateLifecycle("l1", "cert-1", "asset-1")
	if l.ID != "l1" {
		t.Fatalf("expected ID 'l1', got %q", l.ID)
	}
	if l.CertificateID != "cert-1" {
		t.Fatalf("expected certificateID 'cert-1', got %q", l.CertificateID)
	}
	if l.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", l.AssetID)
	}
	if l.CurrentPhase != "discovered" {
		t.Fatalf("expected phase 'discovered', got %s", l.CurrentPhase)
	}
	if l.NextAction != "assess" {
		t.Fatalf("expected nextAction 'assess', got %s", l.NextAction)
	}
	if l.DiscoveryDate == "" {
		t.Fatal("expected DiscoveryDate to be set")
	}
}

func TestPKIManagerCreateInventory(t *testing.T) {
	m := NewPKIManager()
	inv := m.CreateInventory("TLS Certificates")
	if inv.ID == "" {
		t.Fatal("expected inventory ID to be generated")
	}
	if inv.Name != "TLS Certificates" {
		t.Fatalf("expected name 'TLS Certificates', got %q", inv.Name)
	}

	got, ok := m.GetInventory(inv.ID)
	if !ok {
		t.Fatal("expected inventory to be found")
	}
	if got.ID != inv.ID {
		t.Fatalf("expected inventory ID %q, got %q", inv.ID, got.ID)
	}

	_, ok = m.GetInventory("nonexistent")
	if ok {
		t.Fatal("expected inventory not found")
	}
}

func TestPKIManagerListInventories(t *testing.T) {
	m := NewPKIManager()
	m.CreateInventory("Inventory 1")
	m.CreateInventory("Inventory 2")
	invs := m.ListInventories()
	if len(invs) != 2 {
		t.Fatalf("expected 2 inventories, got %d", len(invs))
	}
}

func TestPKIManagerAddEntry(t *testing.T) {
	m := NewPKIManager()
	inv := m.CreateInventory("Test")
	entry := NewCertificateInventoryEntry("e1", "asset-1", "CN=test", "CN=CA", "12345")

	if err := m.AddEntry(inv.ID, entry); err != nil {
		t.Fatal(err)
	}
	if len(inv.Entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(inv.Entries))
	}

	if err := m.AddEntry("nonexistent", entry); err == nil {
		t.Fatal("adding entry to nonexistent inventory should fail")
	}
}

func TestPKIManagerAssessSignatureReadiness(t *testing.T) {
	m := NewPKIManager()
	entry := NewCertificateInventoryEntry("e1", "asset-1", "CN=test", "CN=CA", "12345")
	entry.SignatureAlgorithm = SignatureAlgorithmRSA
	entry.SignatureReadiness = SignatureReadinessNotReady

	assessment := m.AssessSignatureReadiness(entry)
	if assessment.ID == "" {
		t.Fatal("expected assessment ID to be generated")
	}
	if assessment.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", assessment.AssetID)
	}
	if assessment.CurrentAlgorithm != SignatureAlgorithmRSA {
		t.Fatalf("expected currentAlg 'RSA', got %s", assessment.CurrentAlgorithm)
	}
	if assessment.CurrentReadiness != SignatureReadinessNotReady {
		t.Fatalf("expected readiness 'not_ready', got %s", assessment.CurrentReadiness)
	}
	if assessment.RecommendedAlgorithm != SignatureAlgorithmMLDSA {
		t.Fatalf("expected recommended 'ML-DSA', got %s", assessment.RecommendedAlgorithm)
	}
	if len(assessment.Blockers) == 0 {
		t.Fatal("expected blockers to be populated")
	}
}

func TestPKIManagerAssessMTLS(t *testing.T) {
	m := NewPKIManager()
	entry := NewCertificateInventoryEntry("e1", "asset-1", "CN=test", "CN=CA", "12345")
	entry.MTLSStatus = MTLSStatusDisabled
	entry.ChainStatus = TrustChainStatusIncomplete

	assessment := m.AssessMTLS(entry)
	if assessment.ID == "" {
		t.Fatal("expected assessment ID to be generated")
	}
	if assessment.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", assessment.AssetID)
	}
	if assessment.MTLSStatus != MTLSStatusDisabled {
		t.Fatalf("expected mtlsStatus 'disabled', got %s", assessment.MTLSStatus)
	}
	if assessment.TrustChainStatus != TrustChainStatusIncomplete {
		t.Fatalf("expected trustChainStatus 'incomplete', got %s", assessment.TrustChainStatus)
	}
	if assessment.TrustChainValid {
		t.Fatal("expected trustChainValid false")
	}
	if len(assessment.Recommendations) == 0 {
		t.Fatal("expected recommendations to be populated")
	}
}

func TestPKIManagerCreateRenewalPlan(t *testing.T) {
	m := NewPKIManager()
	now := timeNowForTest()
	plan := m.CreateRenewalPlan("cert-1", "asset-1", now, SignatureAlgorithmMLDSA)
	if plan.ID == "" {
		t.Fatal("expected plan ID to be generated")
	}
	if plan.CertificateID != "cert-1" {
		t.Fatalf("expected certificateID 'cert-1', got %q", plan.CertificateID)
	}
	if plan.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", plan.AssetID)
	}
	if plan.Status != RenewalStatusPending {
		t.Fatalf("expected status 'pending', got %s", plan.Status)
	}
	if plan.CurrentExpiry != now {
		t.Fatalf("expected currentExpiry '%s', got %q", now, plan.CurrentExpiry)
	}
	if plan.SignatureAlgorithm != SignatureAlgorithmMLDSA {
		t.Fatalf("expected signatureAlgorithm 'ML-DSA', got %s", plan.SignatureAlgorithm)
	}
}

func TestPKIManagerCreateLifecycle(t *testing.T) {
	m := NewPKIManager()
	l := m.CreateLifecycle("cert-1", "asset-1")
	if l.ID == "" {
		t.Fatal("expected lifecycle ID to be generated")
	}
	if l.CertificateID != "cert-1" {
		t.Fatalf("expected certificateID 'cert-1', got %q", l.CertificateID)
	}
	if l.AssetID != "asset-1" {
		t.Fatalf("expected assetID 'asset-1', got %q", l.AssetID)
	}
	if l.CurrentPhase != "discovered" {
		t.Fatalf("expected phase 'discovered', got %s", l.CurrentPhase)
	}
	if l.NextAction != "assess" {
		t.Fatalf("expected nextAction 'assess', got %s", l.NextAction)
	}
}

func TestCertificateInventoryEntryJSON(t *testing.T) {
	e := NewCertificateInventoryEntry("e1", "asset-1", "CN=test", "CN=CA", "12345")
	e.SignatureAlgorithm = SignatureAlgorithmECDSA
	e.SignatureReadiness = SignatureReadinessNotReady
	e.DNSNames = []string{"example.com", "*.example.com"}

	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}

	var e2 CertificateInventoryEntry
	if err := json.Unmarshal(data, &e2); err != nil {
		t.Fatal(err)
	}
	if e2.ID != "e1" {
		t.Fatalf("expected ID 'e1', got %q", e2.ID)
	}
	if e2.SignatureAlgorithm != SignatureAlgorithmECDSA {
		t.Fatalf("expected signatureAlgorithm 'ECDSA', got %s", e2.SignatureAlgorithm)
	}
	if len(e2.DNSNames) != 2 {
		t.Fatalf("expected 2 DNS names, got %d", len(e2.DNSNames))
	}
}

func timeNowForTest() string {
	return "2026-12-03T10:00:00Z"
}
