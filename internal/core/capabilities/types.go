package capabilities

import "github.com/rsdenck/rdktls/internal/pqc"

// Capability describes the cryptographic capability of an engine or backend.
type Capability struct {
	// Engine is the engine name (e.g., "native", "openssl", "wolfssl").
	Engine string `json:"engine"`
	// Available indicates if the engine is available in the runtime.
	Available bool `json:"available"`
	// Version is the engine version string, if known.
	Version string `json:"version,omitempty"`
	// Protocols are the TLS protocols supported.
	Protocols []string `json:"protocols,omitempty"`
	// KeyExchangeGroups are the key exchange groups/KEMs supported.
	KeyExchangeGroups []string `json:"keyExchangeGroups,omitempty"`
	// SignatureAlgorithms are the signature algorithms supported.
	SignatureAlgorithms []string `json:"signatureAlgorithms,omitempty"`
	// CertificateCapabilities describes certificate-related capabilities.
	CertificateCapabilities []string `json:"certificateCapabilities,omitempty"`
	// NegotiatedGroup is the group actually negotiated during a handshake, if observed.
	NegotiatedGroup string `json:"negotiatedGroup,omitempty"`
	// Limitations describes known limitations or unknowns.
	Limitations []string `json:"limitations,omitempty"`
	// Confidence is a documented confidence level.
	Confidence string `json:"confidence,omitempty"`
}

// NormalizedCapability is a normalized view across different engine implementations.
type NormalizedCapability struct {
	// Engine identity.
	Engine string `json:"engine"`
	// Available is whether the engine is available.
	Available bool `json:"available"`
	// EngineVersion if known.
	EngineVersion string `json:"engineVersion,omitempty"`
	// Protocols supported.
	Protocols []string `json:"protocols,omitempty"`
	// KeyExchangeGroups supported, with limitations noted.
	KeyExchangeGroups []string `json:"keyExchangeGroups,omitempty"`
	// SignatureAlgorithms supported.
	SignatureAlgorithms []string `json:"signatureAlgorithms,omitempty"`
	// CertificateCapabilities supported.
	CertificateCapabilities []string `json:"certificateCapabilities,omitempty"`
	// NegotiatedGroup if observable.
	NegotiatedGroup string `json:"negotiatedGroup,omitempty"`
	// Limitations explicit unknowns.
	Limitations []string `json:"limitations,omitempty"`
	// Confidence level.
	Confidence string `json:"confidence,omitempty"`
}

// MapFromNativeEngineCapability maps a native engine Detect() output to NormalizedCapability.
func MapFromNativeEngineCapability(c pqc.Capability) NormalizedCapability {
	return NormalizedCapability{
		Engine:                  c.Engine,
		Available:               c.Available,
		EngineVersion:           c.Version,
		Protocols:               normalizeProtocols(c), // placeholder
		KeyExchangeGroups:       c.Groups,
		SignatureAlgorithms:     normalizeSignatures(c),       // placeholder
		CertificateCapabilities: normalizeCertCapabilities(c), // placeholder
		Limitations:             c.Notes,
		Confidence:              "medium",
	}
}

// placeholder helpers //////////////////////////////////////////////////////////

func normalizeProtocols(c pqc.Capability) []string        { return nil }
func normalizeSignatures(c pqc.Capability) []string       { return nil }
func normalizeCertCapabilities(c pqc.Capability) []string { return nil }
