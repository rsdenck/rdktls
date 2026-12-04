package models

import (
	"github.com/rsdenck/rdktls/internal/pqc"
	"time"
)

// Asset represents a cryptographic asset in the system.
type Asset struct {
	ID          string   `json:"id"`
	Type        string   `json:"type,omitempty"`
	Description string   `json:"description,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// Endpoint represents a TLS endpoint asset.
type Endpoint struct {
	Asset
	Domain      string `json:"domain"`
	Port        int    `json:"port,omitempty"`
	ServerName  string `json:"serverName,omitempty"`
	DetectedAt  string `json:"detectedAt,omitempty"`
	LastChecked string `json:"lastChecked,omitempty"`
	ConfigPath  string `json:"configPath,omitempty"`
}

// Certificate represents a TLS certificate asset.
type Certificate struct {
	Asset
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	SerialNumber       string   `json:"serialNumber,omitempty"`
	NotBefore          string   `json:"notBefore,omitempty"`
	NotAfter           string   `json:"notAfter,omitempty"`
	DNSNames           []string `json:"dnsNames,omitempty"`
	SignatureAlgorithm string   `json:"signatureAlgorithm,omitempty"`
	PublicKeyAlgorithm string   `json:"publicKeyAlgorithm,omitempty"`
	Version            int      `json:"version,omitempty"`
	IsCA               bool     `json:"isCA,omitempty"`
	KeyAlgorithm       string   `json:"keyAlgorithm,omitempty"`
}

// Finding represents a single cryptographic finding.
type Finding struct {
	ID             string    `json:"id"`
	AssetID        string    `json:"assetId"`
	Type           string    `json:"type"`
	Evidence       *Evidence `json:"evidence,omitempty"`
	Confidence     string    `json:"confidence,omitempty"`
	Limitations    string    `json:"limitations,omitempty"`
	Recommendation string    `json:"recommendation,omitempty"`
	Blockers       []string  `json:"blockers,omitempty"`
	DetectedAt     string    `json:"detectedAt,omitempty"`
	UpdatedAt      string    `json:"updatedAt,omitempty"`
}

// Evidence supports a finding with traceable data.
type Evidence struct {
	Method        string                 `json:"method"`
	Timestamp     string                 `json:"timestamp"`
	Target        string                 `json:"target,omitempty"`
	Engine        string                 `json:"engine,omitempty"`
	EngineVersion string                 `json:"engineVersion,omitempty"`
	RawOutput     string                 `json:"rawOutput,omitempty"`
	Normalized    map[string]interface{} `json:"normalized,omitempty"`
	Confidence    string                 `json:"confidence,omitempty"`
	Limitations   string                 `json:"limitations,omitempty"`
}

// NewEvidence creates a new Evidence instance with a timestamp.
func NewEvidence(method, target, engine string) *Evidence {
	return &Evidence{
		Method:        method,
		Target:        target,
		Engine:        engine,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		EngineVersion: "",
		RawOutput:     "",
		Normalized:    map[string]interface{}{},
	}
}

// AssessmentResult represents the result of a cryptographic assessment.
type AssessmentResult struct {
	Asset             *Asset     `json:"asset"`
	Endpoint          *Endpoint  `json:"endpoint,omitempty"`
	Findings          []*Finding `json:"findings"`
	OverallConfidence string     `json:"overallConfidence,omitempty"`
	AssessedAt        string     `json:"assessedAt,omitempty"`
}

// ScanResultCompat is a compatibility wrapper around existing tls.ScanResult.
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

// ToTLSScanResult converts an AssessmentResult to a ScanResultCompat (best-effort).
func ToTLSScanResult(res *AssessmentResult) *ScanResultCompat {
	if res == nil {
		return nil
	}
	return &ScanResultCompat{}
}

// ToPQCResult converts a Finding to a pqc.Result (best-effort).
func ToPQCResult(f *Finding) *pqc.Result {
	if f == nil || f.Evidence == nil {
		return nil
	}
	return &pqc.Result{
		Engine: f.Evidence.Engine,
		// Group and other fields would be populated from f.Evidence.Normalized
	}
}
