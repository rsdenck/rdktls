package models

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAssetJSON(t *testing.T) {
	a := &Asset{ID: "test-domain", Type: "tls_endpoint", Description: "Test description", Tags: []string{"pqc", "tls"}}
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "test-domain") {
		t.Fatalf("expected id in json: %s", data)
	}
	var result Asset
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.ID != "test-domain" {
		t.Fatalf("id roundtrip failed: %+v", result)
	}
}

func TestEndpointJSON(t *testing.T) {
	e := &Endpoint{
		Asset:      Asset{ID: "ep1"},
		Domain:     "example.com",
		Port:       443,
		ServerName: "example.com",
		DetectedAt: "2026-12-03T10:00:00Z",
	}
	data, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var result Endpoint
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Domain != "example.com" || result.Port != 443 {
		t.Fatalf("endpoint roundtrip failed: %+v", result)
	}
}

func TestCertificateJSON(t *testing.T) {
	c := &Certificate{
		Asset:              Asset{ID: "cert1"},
		Subject:            "CN=example.com",
		Issuer:             "C=US,O=Let's Encrypt",
		NotBefore:          "2026-01-01T00:00:00Z",
		NotAfter:           "2027-01-01T00:00:00Z",
		DNSNames:           []string{"example.com"},
		SignatureAlgorithm: "RSA",
		PublicKeyAlgorithm: "RSA",
		Version:            3,
		IsCA:               false,
		KeyAlgorithm:       "RSA",
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var result Certificate
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Subject != "CN=example.com" || result.NotAfter != "2027-01-01T00:00:00Z" {
		t.Fatalf("cert roundtrip failed: %+v", result)
	}
}

func TestFindingJSON(t *testing.T) {
	f := &Finding{
		ID:             "find1",
		AssetID:        "asset1",
		Type:           "unsupported_pqc",
		Confidence:     "high",
		Limitations:    "engine does not support this group",
		Recommendation: "use native engine or upgrade",
		Blockers:       []string{"external vendor constraint"},
		DetectedAt:     "2026-12-03T10:00:00Z",
	}
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	var result Finding
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Type != "unsupported_pqc" || result.Confidence != "high" {
		t.Fatalf("finding roundtrip failed: %+v", result)
	}
	if len(result.Blockers) != 1 || result.Blockers[0] != "external vendor constraint" {
		t.Fatalf("blockers roundtrip failed: %+v", result.Blockers)
	}
}

func TestAssessmentResultJSON(t *testing.T) {
	asset := &Asset{ID: "a1"}
	endpoint := &Endpoint{Asset: *asset, Domain: "test.com", Port: 443}
	finding := &Finding{ID: "f1", AssetID: "a1", Type: "weak_key", Confidence: "medium"}
	assessment := &AssessmentResult{
		Asset:             asset,
		Endpoint:          endpoint,
		Findings:          []*Finding{finding},
		OverallConfidence: "medium",
		AssessedAt:        "2026-12-03T10:00:00Z",
	}
	data, err := json.Marshal(assessment)
	if err != nil {
		t.Fatal(err)
	}
	var result AssessmentResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != "weak_key" {
		t.Fatalf("assessment roundtrip failed: %+v", result)
	}
}

func TestEvidenceJSON(t *testing.T) {
	ev := &Evidence{
		Method:        "native_tls_handshake",
		Timestamp:     "2026-12-03T10:00:00Z",
		Target:        "example.com:443",
		Engine:        "native",
		EngineVersion: "go1.26.11",
		RawOutput:     "TLS 1.3 verified",
		Normalized:    map[string]interface{}{"group": "X25519MLKEM768"},
	}
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var result Evidence
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	if result.Method != "native_tls_handshake" || result.Engine != "native" || result.Timestamp != "2026-12-03T10:00:00Z" {
		t.Fatalf("evidence roundtrip failed: %+v", result)
	}
	if result.Normalized["group"] != "X25519MLKEM768" {
		t.Fatalf("normalized group mismatch: %+v", result.Normalized)
	}
}

func TestNewEvidence(t *testing.T) {
	ev := NewEvidence("config_inspection", "example.com:443", "openssl")
	if ev.Method != "config_inspection" {
		t.Fatalf("expected method config_inspection, got %q", ev.Method)
	}
	if ev.Engine != "openssl" {
		t.Fatalf("expected engine openssl, got %q", ev.Engine)
	}
	if ev.Target != "example.com:443" {
		t.Fatalf("expected target example.com:443, got %q", ev.Target)
	}
	if ev.Timestamp == "" {
		t.Fatal("timestamp should not be empty")
	}
	// Verify timestamp format is roughly RFC3339
	if len(ev.Timestamp) < 20 {
		t.Fatalf("timestamp too short: %s", ev.Timestamp)
	}
}
