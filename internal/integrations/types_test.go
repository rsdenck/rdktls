package integrations

import (
	"encoding/json"
	"testing"
)

// mockAssessor is a test implementer of the Assessor interface.
type mockAssessor struct {
	typ    IntegrationType
	avail  bool
	err    error
	result *AssessmentResult
}

func (m *mockAssessor) Type() IntegrationType { return m.typ }
func (m *mockAssessor) IsAvailable() (bool, error) {
	return m.avail, m.err
}
func (m *mockAssessor) Assess() (*AssessmentResult, error) {
	if m.err != nil {
		return nil, m.err
	}
	if m.result != nil {
		return m.result, nil
	}
	result := NewAssessmentResult(m.typ)
	if m.avail {
		result.Status = AssessmentStatusCompleted
	} else {
		result.Status = AssessmentStatusUnsupported
	}
	return result, nil
}

func TestRegistryRegisterAndGet(t *testing.T) {
	reg := NewRegistry()
	m := &mockAssessor{typ: IntegrationTypeHAProxy, avail: true}
	reg.Register(m)

	got := reg.Get(IntegrationTypeHAProxy)
	if got == nil {
		t.Fatal("expected assessor to be registered")
	}
	if got.Type() != IntegrationTypeHAProxy {
		t.Fatalf("expected HAProxy type, got %s", got.Type())
	}

	// Non-registered type should return nil.
	if reg.Get(IntegrationTypeEnvoy) != nil {
		t.Fatal("expected nil for unregistered type")
	}
}

func TestRegistryList(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&mockAssessor{typ: IntegrationTypeHAProxy})
	reg.Register(&mockAssessor{typ: IntegrationTypeEnvoy})
	reg.Register(&mockAssessor{typ: IntegrationTypeKubernetes})

	types := reg.List()
	if len(types) != 3 {
		t.Fatalf("expected 3 types, got %d", len(types))
	}
}

func TestRegistryAssessAll(t *testing.T) {
	reg := NewRegistry()
	reg.Register(&mockAssessor{typ: IntegrationTypeHAProxy, avail: true})
	reg.Register(&mockAssessor{typ: IntegrationTypeEnvoy, avail: false})

	results := reg.AssessAll()
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	haproxyResult, ok := results[IntegrationTypeHAProxy]
	if !ok {
		t.Fatal("expected HAProxy result")
	}
	if haproxyResult.Status != AssessmentStatusCompleted {
		t.Fatalf("expected completed status, got %s", haproxyResult.Status)
	}

	envoyResult, ok := results[IntegrationTypeEnvoy]
	if !ok {
		t.Fatal("expected Envoy result")
	}
	if envoyResult.Status != AssessmentStatusUnsupported {
		t.Fatalf("expected unsupported status, got %s", envoyResult.Status)
	}
}

func TestAssessmentResult(t *testing.T) {
	r := NewAssessmentResult(IntegrationTypeHAProxy)
	if r.IntegrationType != IntegrationTypeHAProxy {
		t.Fatalf("expected HAProxy type, got %s", r.IntegrationType)
	}
	if r.Status != AssessmentStatusPending {
		t.Fatalf("expected pending status, got %s", r.Status)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("expected no findings, got %d", len(r.Findings))
	}
	if r.CriticalCount() != 0 {
		t.Fatal("expected 0 critical findings")
	}
	if !r.IsClean() {
		t.Fatal("expected clean result")
	}

	// Add critical finding.
	r.AddFinding(NewIntegrationFinding("f1", string(IntegrationTypeHAProxy), "res1", "test", "desc", FindingSeverityCritical))
	if r.CriticalCount() != 1 {
		t.Fatal("expected 1 critical finding")
	}
	if r.IsClean() {
		t.Fatal("expected not clean with critical finding")
	}

	// Add high finding.
	r.AddFinding(NewIntegrationFinding("f2", string(IntegrationTypeHAProxy), "res2", "test2", "desc2", FindingSeverityHigh))
	if r.HighCount() != 1 {
		t.Fatal("expected 1 high finding")
	}
	if r.IsClean() {
		t.Fatal("expected not clean with high finding")
	}
}

func TestIntegrationFindingJSON(t *testing.T) {
	f := NewIntegrationFinding("f1", string(IntegrationTypeHAProxy), "res1", "missing_tls", "no TLS", FindingSeverityHigh)
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}

	var f2 IntegrationFinding
	if err := json.Unmarshal(data, &f2); err != nil {
		t.Fatal(err)
	}
	if f2.ID != "f1" {
		t.Fatalf("expected ID 'f1', got %q", f2.ID)
	}
	if f2.Severity != FindingSeverityHigh {
		t.Fatalf("expected severity 'high', got %s", f2.Severity)
	}
}

func TestAssessmentResultJSON(t *testing.T) {
	r := NewAssessmentResult(IntegrationTypeEnvoy)
	r.Status = AssessmentStatusCompleted
	r.AddFinding(NewIntegrationFinding("f1", string(IntegrationTypeEnvoy), "res1", "test", "desc", FindingSeverityInfo))

	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}

	var r2 AssessmentResult
	if err := json.Unmarshal(data, &r2); err != nil {
		t.Fatal(err)
	}
	if r2.IntegrationType != IntegrationTypeEnvoy {
		t.Fatalf("expected Envoy type, got %s", r2.IntegrationType)
	}
	if r2.Status != AssessmentStatusCompleted {
		t.Fatalf("expected completed status, got %s", r2.Status)
	}
	if len(r2.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(r2.Findings))
	}
}
