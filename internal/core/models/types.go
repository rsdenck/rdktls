package models

import "github.com/rsdenck/rdktls/internal/pqc"

// Asset represents a cryptographic asset in the system.
type Asset struct {
	// ID is a stable identifier for the asset (e.g., domain or IP).
	ID string `json:"id"`
	// Type is the kind of asset (e.g., "tls_endpoint", "kubernetes_ingress").
	Type string `json:"type,omitempty"`
	// Description is free-form human-readable description.
	Description string `json:"description,omitempty"`
	// Tags are free-form tags for categorization.
	Tags []string `json:"tags,omitempty"`
}

// Endpoint represents a TLS endpoint asset.
type Endpoint struct {
	Asset
	// Domain is the hostname or IP address.
	Domain string `json:"domain"`
	// Port is the TLS port.
	Port int `json:"port,omitempty"`
	// ServerName is the expected SNI.
	ServerName string `json:"serverName,omitempty"`
	// DetectedAt is when the endpoint was first discovered.
	DetectedAt string `json:"detectedAt,omitempty"`
	// LastChecked is when the endpoint was last checked.
	LastChecked string `json:"lastChecked,omitempty"`
	// ConfigPath is the path to the server config if detected.
	ConfigPath string `json:"configPath,omitempty"`
}

// Certificate represents a TLS certificate asset.
type Certificate struct {
	Asset
	// Subject is the certificate subject.
	Subject string `json:"subject"`
	// Issuer is the certificate issuer.
	Issuer string `json:"issuer"`
	// SerialNumber is the certificate serial number.
	SerialNumber string `json:"serialNumber,omitempty"`
	// NotBefore is the start validity date.
	NotBefore string `json:"notBefore,omitempty"`
	// NotAfter is the end validity date.
	NotAfter string `json:"notAfter,omitempty"`
	// DNSNames are the certificate's SAN DNS names.
	DNSNames []string `json:"dnsNames,omitempty"`
	// SignatureAlgorithm is the signature algorithm used.
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
	// PublicKeyAlgorithm is the public key algorithm used.
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm,omitempty"`
	// Version is the certificate version.
	Version int `json:"version,omitempty"`
	// IsCA indicates if the certificate is a CA.
	IsCA bool `json:"isCA,omitempty"`
	// KeyAlgorithm is the public key algorithm.
	KeyAlgorithm string `json:"keyAlgorithm,omitempty"`
}

// Finding represents a single cryptographic finding.
type Finding struct {
	// ID is a stable identifier for the finding.
	ID string `json:"id"`
	// AssetID links the finding to an asset.
	AssetID string `json:"assetId"`
	// Type is the kind of finding (e.g., "unsupported_pqc", "weak_signature", "expired_cert").
	Type string `json:"type"`
	// Evidence supports the finding.
	Evidence *Evidence `json:"evidence,omitempty"`
	// Confidence is a documented confidence level (e.g., "high", "medium", "low").
	Confidence string `json:"confidence,omitempty"`
	// Limitations describes what was not checked or is unknown.
	Limitations string `json:"limitations,omitempty"`
	// Recommendation is the recommended action.
	Recommendation string `json:"recommendation,omitempty"`
	// Blockers are external factors preventing remediation.
	Blockers []string `json:"blockers,omitempty"`
	// DetectedAt when the finding was identified.
	DetectedAt string `json:"detectedAt,omitempty"`
	// UpdatedAt when the finding was last updated.
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// Evidence supports a finding with traceable data.
type Evidence struct {
	// Method describes how the evidence was obtained (e.g., "native_tls_handshake", "openssl_s_client", "config_inspection").
	Method string `json:"method"`
	// Timestamp when the evidence was collected.
	Timestamp string `json:"timestamp"`
	// Target is the target of the evidence collection.
	Target string `json:"target,omitempty"`
	// Engine used for the evidence collection.
	Engine string `json:"engine,omitempty"`
	// EngineVersion version of the engine, if applicable.
	EngineVersion string `json:"engineVersion,omitempty"`
	// RawOutput is the unparsed output that supports the finding, safe for logs.
	RawOutput string `json:"rawOutput,omitempty"`
	// Normalized is the structured representation of the raw output.
	Normalized map[string]interface{} `json:"normalized,omitempty"`
}

// AssessmentResult represents the result of a cryptographic assessment.
type AssessmentResult struct {
	// Asset the assessment was performed on.
	Asset *Asset `json:"asset"`
	// Endpoint if the assessment was on a TLS endpoint.
	Endpoint *Endpoint `json:"endpoint,omitempty"`
	// Findings is the list of findings from the assessment.
	Findings []*Finding `json:"findings"`
	// OverallConfidence is an aggregate confidence level.
	OverallConfidence string `json:"overallConfidence,omitempty"`
	// assessedAt when the assessment was performed.
	AssessedAt string `json:"assessedAt,omitempty"`
}

// Compatibility helpers /////////////////////////////////////////////////////

// ToTLSScanResult converts an AssessmentResult to a tls.ScanResult (best-effort).
func ToTLSScanResult(res *AssessmentResult) *ScanResultCompat {
	if res == nil {
		return nil
	}
	s := &ScanResultCompat{}
	// Populate from first finding if available, otherwise zeros.
	if len(res.Findings) > 0 {
		f := res.Findings[0]
		if f.Evidence != nil {
			s.Verified = true // placeholder; real verification would inspect evidence
		}
	}
	return s
}

// ScanResultCompat is a compatibility wrapper around the existing tls.ScanResult.
type ScanResultCompat struct {
	Connected        bool
	TLSVersion       string
	CipherSuite      string
	ALPN             string
	ServerName       string
	PeerCertSubject  string
	PeerCertIssuer   string
	PeerCertNotAfter string
	Verified         bool
	VerifyError      string
	PQCHint          string
	Notes            []string
	Error            string
}

// ToPQCResult converts assessment findings to a pqc.Result (best-effort).
func ToPQCResult(f *Finding) *pqc.Result {
	if f == nil || f.Evidence == nil {
		return nil
	}
	return &pqc.Result{
		Engine: f.Evidence.Engine,
		Group:  f.Evidence.Normalized["group"].(string),
		// etc.
	}
}

// pqc.Result reference (already defined in the module).