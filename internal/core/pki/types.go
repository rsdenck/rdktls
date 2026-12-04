// Package pki implements Phase 8: Certificate and PKI Modernization for rdktls.
// It provides certificate inventory/lifecycle management, signature readiness
// assessment (ML-DSA/SLH-DSA capability-aware), mTLS/trust chain assessment,
// and renewal planning.
package pki

import (
	"fmt"
	"time"
)

// SignatureAlgorithm represents a certificate signature algorithm.
type SignatureAlgorithm string

const (
	// SignatureAlgorithmRSA represents RSA signatures.
	SignatureAlgorithmRSA SignatureAlgorithm = "RSA"
	// SignatureAlgorithmECDSA represents ECDSA signatures.
	SignatureAlgorithmECDSA SignatureAlgorithm = "ECDSA"
	// SignatureAlgorithmMLDSA represents ML-DSA (FIPS 204) post-quantum signatures.
	SignatureAlgorithmMLDSA SignatureAlgorithm = "ML-DSA"
	// SignatureAlgorithmSLH_DSA represents SLH-DSA (FIPS 205) stateless hash-based signatures.
	SignatureAlgorithmSLH_DSA SignatureAlgorithm = "SLH-DSA"
	// SignatureAlgorithmUnknown represents an unknown or unsupported signature algorithm.
	SignatureAlgorithmUnknown SignatureAlgorithm = "unknown"
)

// SignatureReadiness represents the PQC signature readiness of a certificate.
type SignatureReadiness string

const (
	// SignatureReadinessReady means the certificate uses a PQC-ready signature algorithm.
	SignatureReadinessReady SignatureReadiness = "ready"
	// SignatureReadinessNotReady means the certificate uses a classical signature algorithm.
	SignatureReadinessNotReady SignatureReadiness = "not_ready"
	// SignatureReadinessUnknown means readiness could not be determined.
	SignatureReadinessUnknown SignatureReadiness = "unknown"
)

// CertificateStatus represents the current status of a certificate.
type CertificateStatus string

const (
	// CertificateStatusValid means the certificate is currently valid.
	CertificateStatusValid CertificateStatus = "valid"
	// CertificateStatusExpiring means the certificate is expiring soon.
	CertificateStatusExpiring CertificateStatus = "expiring"
	// CertificateStatusExpired means the certificate has expired.
	CertificateStatusExpired CertificateStatus = "expired"
	// CertificateStatusRevoked means the certificate has been revoked.
	CertificateStatusRevoked CertificateStatus = "revoked"
	// CertificateStatusUnknown means the status could not be determined.
	CertificateStatusUnknown CertificateStatus = "unknown"
)

// RenewalStatus represents the status of a certificate renewal.
type RenewalStatus string

const (
	// RenewalStatusPending means renewal has not yet been initiated.
	RenewalStatusPending RenewalStatus = "pending"
	// RenewalStatusInProgress means renewal is currently in progress.
	RenewalStatusInProgress RenewalStatus = "in_progress"
	// RenewalStatusCompleted means renewal has been completed.
	RenewalStatusCompleted RenewalStatus = "completed"
	// RenewalStatusFailed means renewal failed.
	RenewalStatusFailed RenewalStatus = "failed"
	// RenewalStatusSkipped means renewal was skipped.
	RenewalStatusSkipped RenewalStatus = "skipped"
)

// MTLSStatus represents the mTLS configuration status.
type MTLSStatus string

const (
	// MTLSStatusEnabled means mTLS is enabled and configured.
	MTLSStatusEnabled MTLSStatus = "enabled"
	// MTLSStatusDisabled means mTLS is disabled.
	MTLSStatusDisabled MTLSStatus = "disabled"
	// MTLSStatusPartial means mTLS is partially configured.
	MTLSStatusPartial MTLSStatus = "partial"
	// MTLSStatusUnknown means mTLS status could not be determined.
	MTLSStatusUnknown MTLSStatus = "unknown"
)

// TrustChainStatus represents the trust chain validation status.
type TrustChainStatus string

const (
	// TrustChainStatusValid means the trust chain is valid.
	TrustChainStatusValid TrustChainStatus = "valid"
	// TrustChainStatusInvalid means the trust chain is invalid.
	TrustChainStatusInvalid TrustChainStatus = "invalid"
	// TrustChainStatusIncomplete means the trust chain is incomplete.
	TrustChainStatusIncomplete TrustChainStatus = "incomplete"
	// TrustChainStatusUnknown means the trust chain status could not be determined.
	TrustChainStatusUnknown TrustChainStatus = "unknown"
)

// CertificateInventoryEntry represents a single certificate in the inventory.
type CertificateInventoryEntry struct {
	// ID is a unique identifier for the certificate entry.
	ID string `json:"id"`
	// AssetID identifies the asset this certificate belongs to.
	AssetID string `json:"assetId"`
	// Subject is the certificate subject.
	Subject string `json:"subject"`
	// Issuer is the certificate issuer.
	Issuer string `json:"issuer"`
	// SerialNumber is the certificate serial number.
	SerialNumber string `json:"serialNumber,omitempty"`
	// NotBefore is when the certificate becomes valid (RFC3339).
	NotBefore string `json:"notBefore,omitempty"`
	// NotAfter is when the certificate expires (RFC3339).
	NotAfter string `json:"notAfter,omitempty"`
	// Status is the current certificate status.
	Status CertificateStatus `json:"status"`
	// SignatureAlgorithm is the certificate signature algorithm.
	SignatureAlgorithm SignatureAlgorithm `json:"signatureAlgorithm,omitempty"`
	// SignatureReadiness indicates PQC signature readiness.
	SignatureReadiness SignatureReadiness `json:"signatureReadiness,omitempty"`
	// KeyAlgorithm is the public key algorithm.
	KeyAlgorithm string `json:"keyAlgorithm,omitempty"`
	// KeySize is the public key size in bits.
	KeySize int `json:"keySize,omitempty"`
	// IsCA indicates whether this is a CA certificate.
	IsCA bool `json:"isCA,omitempty"`
	// DNSNames lists the DNS names covered by the certificate.
	DNSNames []string `json:"dnsNames,omitempty"`
	// ChainStatus is the trust chain validation status.
	ChainStatus TrustChainStatus `json:"chainStatus,omitempty"`
	// MTLSStatus is the mTLS configuration status for this certificate.
	MTLSStatus MTLSStatus `json:"mtlsStatus,omitempty"`
	// DaysUntilExpiry is the number of days until the certificate expires.
	DaysUntilExpiry int `json:"daysUntilExpiry,omitempty"`
	// DetectedAt is when the certificate was discovered (RFC3339).
	DetectedAt string `json:"detectedAt,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewCertificateInventoryEntry creates a new CertificateInventoryEntry.
func NewCertificateInventoryEntry(id, assetID, subject, issuer, serialNumber string) *CertificateInventoryEntry {
	return &CertificateInventoryEntry{
		ID:                 id,
		AssetID:            assetID,
		Subject:            subject,
		Issuer:             issuer,
		SerialNumber:       serialNumber,
		Status:             CertificateStatusUnknown,
		SignatureAlgorithm: SignatureAlgorithmUnknown,
		SignatureReadiness: SignatureReadinessUnknown,
		KeyAlgorithm:       "",
		KeySize:            0,
		IsCA:               false,
		DNSNames:           []string{},
		ChainStatus:        TrustChainStatusUnknown,
		MTLSStatus:         MTLSStatusUnknown,
		DaysUntilExpiry:    0,
		DetectedAt:         time.Now().UTC().Format(time.RFC3339),
		Evidence:           map[string]interface{}{},
	}
}

// IsExpiringSoon returns whether the certificate is expiring within the given threshold.
func (e *CertificateInventoryEntry) IsExpiringSoon(thresholdDays int) bool {
	return e.DaysUntilExpiry > 0 && e.DaysUntilExpiry <= thresholdDays
}

// IsExpired returns whether the certificate has expired.
func (e *CertificateInventoryEntry) IsExpired() bool {
	return e.Status == CertificateStatusExpired || e.DaysUntilExpiry < 0
}

// CertificateInventory represents the complete certificate inventory.
type CertificateInventory struct {
	// ID is a unique identifier for the inventory.
	ID string `json:"id"`
	// Name is a human-readable inventory name.
	Name string `json:"name"`
	// Entries are the certificate entries in the inventory.
	Entries []*CertificateInventoryEntry `json:"entries"`
	// CreatedAt is when the inventory was created (RFC3339).
	CreatedAt string `json:"createdAt"`
	// UpdatedAt is when the inventory was last updated (RFC3339).
	UpdatedAt string `json:"updatedAt"`
}

// NewCertificateInventory creates a new CertificateInventory.
func NewCertificateInventory(id, name string) *CertificateInventory {
	now := time.Now().UTC().Format(time.RFC3339)
	return &CertificateInventory{
		ID:        id,
		Name:      name,
		Entries:   []*CertificateInventoryEntry{},
		CreatedAt: now,
		UpdatedAt: now,
	}
}

// AddEntry adds an entry to the inventory.
func (i *CertificateInventory) AddEntry(entry *CertificateInventoryEntry) {
	i.Entries = append(i.Entries, entry)
	i.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
}

// EntryCount returns the total number of entries.
func (i *CertificateInventory) EntryCount() int {
	return len(i.Entries)
}

// ExpiringCount returns the number of certificates expiring soon (within 30 days).
func (i *CertificateInventory) ExpiringCount() int {
	count := 0
	for _, e := range i.Entries {
		if e.IsExpiringSoon(30) {
			count++
		}
	}
	return count
}

// ExpiredCount returns the number of expired certificates.
func (i *CertificateInventory) ExpiredCount() int {
	count := 0
	for _, e := range i.Entries {
		if e.IsExpired() {
			count++
		}
	}
	return count
}

// PQCNotReadyCount returns the number of certificates not PQC-ready.
func (i *CertificateInventory) PQCNotReadyCount() int {
	count := 0
	for _, e := range i.Entries {
		if e.SignatureReadiness == SignatureReadinessNotReady {
			count++
		}
	}
	return count
}

// MTLSDisabledCount returns the number of certificates with mTLS disabled.
func (i *CertificateInventory) MTLSDisabledCount() int {
	count := 0
	for _, e := range i.Entries {
		if e.MTLSStatus == MTLSStatusDisabled {
			count++
		}
	}
	return count
}

// SignatureReadinessAssessment represents the PQC signature readiness assessment.
type SignatureReadinessAssessment struct {
	// ID is a unique identifier for the assessment.
	ID string `json:"id"`
	// AssetID identifies the assessed asset.
	AssetID string `json:"assetId"`
	// CurrentAlgorithm is the current signature algorithm in use.
	CurrentAlgorithm SignatureAlgorithm `json:"currentAlgorithm"`
	// CurrentReadiness is the current readiness level.
	CurrentReadiness SignatureReadiness `json:"currentReadiness"`
	// RecommendedAlgorithm is the recommended PQC algorithm.
	RecommendedAlgorithm SignatureAlgorithm `json:"recommendedAlgorithm,omitempty"`
	// MigrationPath describes the migration path to PQC.
	MigrationPath string `json:"migrationPath,omitempty"`
	// Blockers lists any blockers for migration.
	Blockers []string `json:"blockers,omitempty"`
	// AssessedAt is when the assessment was performed (RFC3339).
	AssessedAt string `json:"assessedAt,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewSignatureReadinessAssessment creates a new SignatureReadinessAssessment.
func NewSignatureReadinessAssessment(id, assetID string, currentAlg SignatureAlgorithm, currentReadiness SignatureReadiness) *SignatureReadinessAssessment {
	return &SignatureReadinessAssessment{
		ID:                   id,
		AssetID:              assetID,
		CurrentAlgorithm:     currentAlg,
		CurrentReadiness:     currentReadiness,
		RecommendedAlgorithm: SignatureAlgorithmMLDSA,
		MigrationPath:        "",
		Blockers:             []string{},
		AssessedAt:           time.Now().UTC().Format(time.RFC3339),
		Evidence:             map[string]interface{}{},
	}
}

// MTLSAssessment represents the mTLS/trust chain assessment.
type MTLSAssessment struct {
	// ID is a unique identifier for the assessment.
	ID string `json:"id"`
	// AssetID identifies the assessed asset.
	AssetID string `json:"assetId"`
	// MTLSStatus is the current mTLS status.
	MTLSStatus MTLSStatus `json:"mtlsStatus"`
	// TrustChainStatus is the trust chain validation status.
	TrustChainStatus TrustChainStatus `json:"trustChainStatus"`
	// TrustChainValid indicates whether the trust chain is valid.
	TrustChainValid bool `json:"trustChainValid"`
	// RootCAs lists the trusted root CAs.
	RootCAs []string `json:"rootCAs,omitempty"`
	// IntermediateCAs lists the intermediate CAs.
	IntermediateCAs []string `json:"intermediateCAs,omitempty"`
	// Recommendations lists mTLS improvement recommendations.
	Recommendations []string `json:"recommendations,omitempty"`
	// AssessedAt is when the assessment was performed (RFC3339).
	AssessedAt string `json:"assessedAt,omitempty"`
	// Evidence references supporting data.
	Evidence map[string]interface{} `json:"evidence,omitempty"`
}

// NewMTLSAssessment creates a new MTLSAssessment.
func NewMTLSAssessment(id, assetID string, mtlsStatus MTLSStatus, trustChainStatus TrustChainStatus) *MTLSAssessment {
	return &MTLSAssessment{
		ID:               id,
		AssetID:          assetID,
		MTLSStatus:       mtlsStatus,
		TrustChainStatus: trustChainStatus,
		TrustChainValid:  trustChainStatus == TrustChainStatusValid,
		RootCAs:          []string{},
		IntermediateCAs:  []string{},
		Recommendations:  []string{},
		AssessedAt:       time.Now().UTC().Format(time.RFC3339),
		Evidence:         map[string]interface{}{},
	}
}

// RenewalPlan represents a certificate renewal plan.
type RenewalPlan struct {
	// ID is a unique identifier for the plan.
	ID string `json:"id"`
	// CertificateID identifies the certificate to renew.
	CertificateID string `json:"certificateId"`
	// AssetID identifies the asset.
	AssetID string `json:"assetId"`
	// Status is the current renewal status.
	Status RenewalStatus `json:"status"`
	// CurrentExpiry is the current certificate expiry (RFC3339).
	CurrentExpiry string `json:"currentExpiry,omitempty"`
	// PlannedExpiry is the planned new expiry (RFC3339).
	PlannedExpiry string `json:"plannedExpiry,omitempty"`
	// SignatureAlgorithm is the algorithm to use for the renewed certificate.
	SignatureAlgorithm SignatureAlgorithm `json:"signatureAlgorithm,omitempty"`
	// Reason is the reason for renewal.
	Reason string `json:"reason,omitempty"`
	// CreatedAt is when the plan was created (RFC3339).
	CreatedAt string `json:"createdAt"`
	// UpdatedAt is when the plan was last updated (RFC3339).
	UpdatedAt string `json:"updated_at"`
	// CompletedAt is when the renewal was completed (RFC3339).
	CompletedAt string `json:"completedAt,omitempty"`
}

// NewRenewalPlan creates a new RenewalPlan.
func NewRenewalPlan(id, certificateID, assetID string, currentExpiry string, signatureAlgorithm SignatureAlgorithm) *RenewalPlan {
	now := time.Now().UTC().Format(time.RFC3339)
	return &RenewalPlan{
		ID:                 id,
		CertificateID:      certificateID,
		AssetID:            assetID,
		Status:             RenewalStatusPending,
		CurrentExpiry:      currentExpiry,
		PlannedExpiry:      "",
		SignatureAlgorithm: signatureAlgorithm,
		Reason:             "",
		CreatedAt:          now,
		UpdatedAt:          now,
	}
}

// CertificateLifecycle represents the lifecycle state of a certificate.
type CertificateLifecycle struct {
	// ID is a unique identifier for the lifecycle entry.
	ID string `json:"id"`
	// CertificateID identifies the certificate.
	CertificateID string `json:"certificateId"`
	// AssetID identifies the asset.
	AssetID string `json:"assetId"`
	// DiscoveryDate is when the certificate was discovered (RFC3339).
	DiscoveryDate string `json:"discoveryDate,omitempty"`
	// IssuanceDate is when the certificate was issued (RFC3339).
	IssuanceDate string `json:"issuanceDate,omitempty"`
	// RenewalDate is when the certificate was last renewed (RFC3339).
	RenewalDate string `json:"renewalDate,omitempty"`
	// RevocationDate is when the certificate was revoked (RFC3339).
	RevocationDate string `json:"revocationDate,omitempty"`
	// ExpiryDate is when the certificate expires (RFC3339).
	ExpiryDate string `json:"expiryDate,omitempty"`
	// CurrentPhase is the current lifecycle phase.
	CurrentPhase string `json:"currentPhase,omitempty"`
	// NextAction is the recommended next action.
	NextAction string `json:"nextAction,omitempty"`
	// NextActionDate is when the next action should occur (RFC3339).
	NextActionDate string `json:"nextActionDate,omitempty"`
}

// NewCertificateLifecycle creates a new CertificateLifecycle.
func NewCertificateLifecycle(id, certificateID, assetID string) *CertificateLifecycle {
	now := time.Now().UTC().Format(time.RFC3339)
	return &CertificateLifecycle{
		ID:             id,
		CertificateID:  certificateID,
		AssetID:        assetID,
		DiscoveryDate:  now,
		CurrentPhase:   "discovered",
		NextAction:     "assess",
		NextActionDate: now,
	}
}

// PKIManager manages PKI operations for Phase 8.
type PKIManager struct {
	inventories map[string]*CertificateInventory
	nextID      int
}

// NewPKIManager creates a new PKIManager.
func NewPKIManager() *PKIManager {
	return &PKIManager{
		inventories: make(map[string]*CertificateInventory),
	}
}

// CreateInventory creates a new certificate inventory.
func (m *PKIManager) CreateInventory(name string) *CertificateInventory {
	m.nextID++
	id := fmt.Sprintf("pki-inventory-%d", m.nextID)
	inventory := NewCertificateInventory(id, name)
	m.inventories[id] = inventory
	return inventory
}

// GetInventory returns an inventory by ID.
func (m *PKIManager) GetInventory(id string) (*CertificateInventory, bool) {
	inv, ok := m.inventories[id]
	return inv, ok
}

// ListInventories returns all inventories.
func (m *PKIManager) ListInventories() []*CertificateInventory {
	invs := make([]*CertificateInventory, 0, len(m.inventories))
	for _, inv := range m.inventories {
		invs = append(invs, inv)
	}
	return invs
}

// AddEntry adds an entry to an inventory.
func (m *PKIManager) AddEntry(inventoryID string, entry *CertificateInventoryEntry) error {
	inv, ok := m.inventories[inventoryID]
	if !ok {
		return fmt.Errorf("inventory %s not found", inventoryID)
	}
	inv.AddEntry(entry)
	return nil
}

// AssessSignatureReadiness assesses the PQC signature readiness of a certificate entry.
func (m *PKIManager) AssessSignatureReadiness(entry *CertificateInventoryEntry) *SignatureReadinessAssessment {
	m.nextID++
	id := fmt.Sprintf("pki-sig-readiness-%d", m.nextID)

	recommended := SignatureAlgorithmMLDSA
	migrationPath := "Generate CSR with ML-DSA, submit to CA, install new certificate"
	blockers := []string{}

	if entry.SignatureReadiness == SignatureReadinessReady {
		blockers = append(blockers, "Already PQC-ready")
	} else {
		blockers = append(blockers, "CA must support ML-DSA/SLH-DSA")
		blockers = append(blockers, "Client trust stores must trust new root CA")
	}

	return &SignatureReadinessAssessment{
		ID:                   id,
		AssetID:              entry.AssetID,
		CurrentAlgorithm:     entry.SignatureAlgorithm,
		CurrentReadiness:     entry.SignatureReadiness,
		RecommendedAlgorithm: recommended,
		MigrationPath:        migrationPath,
		Blockers:             blockers,
		AssessedAt:           time.Now().UTC().Format(time.RFC3339),
		Evidence:             map[string]interface{}{},
	}
}

// AssessMTLS performs mTLS/trust chain assessment for a certificate entry.
func (m *PKIManager) AssessMTLS(entry *CertificateInventoryEntry) *MTLSAssessment {
	m.nextID++
	id := fmt.Sprintf("pki-mtls-%d", m.nextID)

	recommendations := []string{}
	if entry.MTLSStatus == MTLSStatusDisabled {
		recommendations = append(recommendations, "Enable mTLS for mutual authentication")
	}
	if entry.ChainStatus != TrustChainStatusValid {
		recommendations = append(recommendations, "Complete trust chain with valid root and intermediate CAs")
	}
	if entry.SignatureReadiness == SignatureReadinessNotReady {
		recommendations = append(recommendations, "Migrate to PQC signature algorithm (ML-DSA/SLH-DSA)")
	}

	return &MTLSAssessment{
		ID:               id,
		AssetID:          entry.AssetID,
		MTLSStatus:       entry.MTLSStatus,
		TrustChainStatus: entry.ChainStatus,
		TrustChainValid:  entry.ChainStatus == TrustChainStatusValid,
		RootCAs:          []string{},
		IntermediateCAs:  []string{},
		Recommendations:  recommendations,
		AssessedAt:       time.Now().UTC().Format(time.RFC3339),
		Evidence:         map[string]interface{}{},
	}
}

// CreateRenewalPlan creates a renewal plan for a certificate.
func (m *PKIManager) CreateRenewalPlan(certificateID, assetID, currentExpiry string, signatureAlgorithm SignatureAlgorithm) *RenewalPlan {
	m.nextID++
	id := fmt.Sprintf("pki-renewal-%d", m.nextID)
	return NewRenewalPlan(id, certificateID, assetID, currentExpiry, signatureAlgorithm)
}

// CreateLifecycle creates a lifecycle entry for a certificate.
func (m *PKIManager) CreateLifecycle(certificateID, assetID string) *CertificateLifecycle {
	m.nextID++
	id := fmt.Sprintf("pki-lifecycle-%d", m.nextID)
	return NewCertificateLifecycle(id, certificateID, assetID)
}
