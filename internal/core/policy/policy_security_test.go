package policy

import (
	"testing"
)

func TestPolicyID(t *testing.T) {
	p := NewPolicy("my-policy-id", "TLS 1.3 Policy", "Require TLS 1.3", AuditMode)
	if p.ID != "my-policy-id" {
		t.Errorf("expected ID 'my-policy-id', got '%s'", p.ID)
	}
}

func TestPolicyName(t *testing.T) {
	p := NewPolicy("id", "TLS 1.3 Policy", "Require TLS 1.3", AuditMode)
	if p.Name != "TLS 1.3 Policy" {
		t.Errorf("expected name 'TLS 1.3 Policy', got '%s'", p.Name)
	}
}

func TestPolicyDescription(t *testing.T) {
	p := NewPolicy("id", "TLS 1.3 Policy", "Require TLS 1.3", AuditMode)
	if p.Description != "Require TLS 1.3" {
		t.Errorf("expected description 'Require TLS 1.3', got '%s'", p.Description)
	}
}

func TestPolicyVersionDefault(t *testing.T) {
	p := NewPolicy("id", "TLS 1.3 Policy", "Require TLS 1.3", AuditMode)
	// Version is always set to "1.0.0" by NewPolicy
	if p.Version != "1.0.0" {
		t.Errorf("expected default version '1.0.0', got '%s'", p.Version)
	}
}

func TestPolicyMode(t *testing.T) {
	p := NewPolicy("id", "TLS 1.3 Policy", "Require TLS 1.3", AuditMode)
	if string(p.Mode) != "audit" {
		t.Errorf("expected mode 'audit', got '%s'", p.Mode)
	}
}

func TestPolicyEmptyName(t *testing.T) {
	p := NewPolicy("", "Some Description", "Some Policy Content", AuditMode)
	if p.Name != "Some Description" {
		t.Error("expected name 'Some Description', got '" + p.Name + "'")
	}
}

func TestPolicyEmptyContent(t *testing.T) {
	p := NewPolicy("id", "", "", AuditMode)
	if p.Description != "" {
		t.Error("expected empty description, got '" + p.Description + "'")
	}
}
