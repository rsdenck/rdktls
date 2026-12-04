package tls

import ()

// DeterministicTLSFixtures contains pre-computed TLS scan results
// for offline testing and fuzz-test readiness.
var DeterministicTLSFixtures = map[string]ScanResult{
	"denck.pro:443": {
		Target:           Target{Domain: "denck.pro", Port: 443, ServerName: "denck.pro"},
		Engine:           "native",
		Connected:        true,
		TLSVersion:       "TLS 1.3",
		CipherSuite:      "TLS_AES_128_GCM_SHA256",
		ALPN:             "h2",
		ServerName:       "denck.pro",
		PeerCertSubject:  "CN=denck.pro",
		PeerCertIssuer:   "CN=YE1,O=Let's Encrypt,C=US",
		PeerCertNotAfter: "2027-02-23T00:20:23Z",
		Verified:         true,
		PQCHint:          "X25519MLKEM768",
		Notes:            []string{"PQC/hybrid key exchange was negotiated"},
		Error:            "",
	},
	"example.com:443": {
		Target:           Target{Domain: "example.com", Port: 443, ServerName: "example.com"},
		Engine:           "native",
		Connected:        true,
		TLSVersion:       "TLS 1.2",
		CipherSuite:      "TLS_AES_256_GCM_SHA384",
		ALPN:             "http/1.1",
		ServerName:       "example.com",
		PeerCertSubject:  "CN=example.com",
		PeerCertIssuer:   "CN=R3,O=Let's Encrypt,C=US",
		PeerCertNotAfter: "2025-09-15T23:59:59Z",
		Verified:         true,
		PQCHint:          "",
		Notes:            []string{},
		Error:            "",
	},
}

// DeterministicCertFixtures contains pre-computed certificate inspection results
var DeterministicCertFixtures = map[string]CertInfo{
	"denck.pro:443": {
		Target:       Target{Domain: "denck.pro", Port: 443, ServerName: "denck.pro"},
		Engine:       "native",
		Subject:      "CN=denck.pro",
		Issuer:       "CN=YE1,O=Let's Encrypt,C=US",
		SerialNumber: "489865778489428044616847855507576785032738",
		NotBefore:    "2026-11-25T00:20:24Z",
		NotAfter:     "2027-02-23T00:20:23Z",
		DNSNames:     []string{"*.denck.pro", "denck.pro"},
		SignatureAlg: "ECDSA-SHA384",
		PublicKeyAlg: "ECDSA",
		Version:      3,
		IsCA:         false,
		Verified:     true,
		VerifyError:  "",
		ChainSubjects: []string{
			"CN=denck.pro",
			"CN=YE1,O=Let's Encrypt,C=US",
			"CN=Root YE,O=ISRG,C=US",
			"CN=ISRG Root X2,O=Internet Security Research Group,C=US",
		},
		Notes: []string{},
		Error: "",
	},
	"example.com:443": {
		Target:       Target{Domain: "example.com", Port: 443, ServerName: "example.com"},
		Engine:       "native",
		Subject:      "CN=example.com",
		Issuer:       "CN=R3,O=Let's Encrypt,C=US",
		SerialNumber: "04CF6A5B8E21E2F7E4F1C5A8E3A2D1C0B9A8F7E6D5C4B3A2918070605040302",
		NotBefore:    "2025-01-01T00:00:00Z",
		NotAfter:     "2028-09-15T23:59:59Z",
		DNSNames:     []string{"example.com"},
		SignatureAlg: "ECDSA-SHA256",
		PublicKeyAlg: "ECDSA",
		Version:      3,
		IsCA:         false,
		Verified:     true,
		VerifyError:  "",
		ChainSubjects: []string{
			"CN=example.com",
			"CN=R3,O=Let's Encrypt,C=US",
			"CN=ISRG Root X1,O=Internet Security Research Group,C=US",
		},
		Notes: []string{},
		Error: "",
	},
}
