package evidence

import (
	"testing"
	"time"
)

func TestNewEvidence(t *testing.T) {
	ev := New("native_tls_handshake", "example.com:443", "native")
	if ev.Method != "native_tls_handshake" {
		t.Fatalf("expected Method='native_tls_handshake', got '%s'", ev.Method)
	}
	if ev.Target != "example.com:443" {
		t.Fatalf("expected Target='example.com:443', got '%s'", ev.Target)
	}
	if ev.Engine != "native" {
		t.Fatalf("expected Engine='native', got '%s'", ev.Engine)
	}
	// Check timestamp is RFC3339 format
	_, err := time.Parse(time.RFC3339, ev.Timestamp)
	if err != nil {
		t.Fatalf("expected RFC3339 timestamp, got error: %v", err)
	}
}

func TestEvidenceWithNormalized(t *testing.T) {
	ev := New("test_method", "test.target:9999", "test_engine")
	ev.Normalized = map[string]interface{}{
		"key1": "value1",
		"key2": 42,
	}
	if ev.Normalized["key1"] != "value1" {
		t.Fatalf("expected key1=value1, got %v", ev.Normalized["key1"])
	}
	if ev.Normalized["key2"] != 42 {
		t.Fatalf("expected key2=42, got %v", ev.Normalized["key2"])
	}
}

func TestEvidenceDefaultValues(t *testing.T) {
	ev := New("test_method", "target:80", "engine")
	if ev.RawOutput != "" {
		t.Fatalf("expected empty RawOutput, got '%s'", ev.RawOutput)
	}
	if len(ev.Normalized) != 0 {
		t.Fatalf("expected empty Normalized, got %v", ev.Normalized)
	}
}
