package tls

import (
	"crypto/x509"
	"time"
)

// Target describes a TLS endpoint.
type Target struct {
	Domain     string
	Port       int
	ServerName string
}

// ScanOptions controls scan behavior.
type ScanOptions struct {
	Engine  string
	Timeout time.Duration
}

// ScanResult is a normalized TLS scan result.
type ScanResult struct {
	Target           Target   `json:"target"`
	Engine           string   `json:"engine"`
	Connected        bool     `json:"connected"`
	TLSVersion       string   `json:"tlsVersion,omitempty"`
	CipherSuite      string   `json:"cipherSuite,omitempty"`
	ALPN             string   `json:"alpn,omitempty"`
	ServerName       string   `json:"serverName,omitempty"`
	PeerCertSubject  string   `json:"peerCertSubject,omitempty"`
	PeerCertIssuer   string   `json:"peerCertIssuer,omitempty"`
	PeerCertNotAfter string   `json:"peerCertNotAfter,omitempty"`
	Verified         bool     `json:"verified"`
	VerifyError      string   `json:"verifyError,omitempty"`
	PQCHint          string   `json:"pqcHint,omitempty"`
	Notes            []string `json:"notes,omitempty"`
	Error            string   `json:"error,omitempty"`
}

// CertInfo is a normalized certificate inspection result.
type CertInfo struct {
	Target        Target   `json:"target"`
	Engine        string   `json:"engine"`
	Subject       string   `json:"subject,omitempty"`
	Issuer        string   `json:"issuer,omitempty"`
	SerialNumber  string   `json:"serialNumber,omitempty"`
	NotBefore     string   `json:"notBefore,omitempty"`
	NotAfter      string   `json:"notAfter,omitempty"`
	DNSNames      []string `json:"dnsNames,omitempty"`
	SignatureAlg  string   `json:"signatureAlgorithm,omitempty"`
	PublicKeyAlg  string   `json:"publicKeyAlgorithm,omitempty"`
	Version       int      `json:"version,omitempty"`
	IsCA          bool     `json:"isCA"`
	Verified      bool     `json:"verified"`
	VerifyError   string   `json:"verifyError,omitempty"`
	ChainSubjects []string `json:"chainSubjects,omitempty"`
	Notes         []string `json:"notes,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// CertFromX509 converts an x509 certificate to normalized info fields.
func CertFromX509(cert *x509.Certificate) CertInfo {
	if cert == nil {
		return CertInfo{}
	}
	info := CertInfo{
		Subject:      cert.Subject.String(),
		Issuer:       cert.Issuer.String(),
		SerialNumber: cert.SerialNumber.String(),
		NotBefore:    cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:     cert.NotAfter.UTC().Format(time.RFC3339),
		DNSNames:     append([]string{}, cert.DNSNames...),
		SignatureAlg: cert.SignatureAlgorithm.String(),
		PublicKeyAlg: cert.PublicKeyAlgorithm.String(),
		Version:      cert.Version,
		IsCA:         cert.IsCA,
	}
	return info
}
