package kubernetes

import (
	"testing"

	"github.com/rsdenck/rdktls/internal/integrations"
)

func TestKubernetesAssessorType(t *testing.T) {
	a := NewAssessor()
	if a.Type() != integrations.IntegrationTypeKubernetes {
		t.Fatalf("expected Kubernetes type, got %s", a.Type())
	}
}

func TestKubernetesAssessorNotAvailable(t *testing.T) {
	a := NewAssessor()
	result, err := a.Assess()
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.IntegrationType != integrations.IntegrationTypeKubernetes {
		t.Fatalf("expected Kubernetes type, got %s", result.IntegrationType)
	}
	// When not available, should be unsupported.
	if avail, _ := a.IsAvailable(); !avail {
		if result.Status != integrations.AssessmentStatusUnsupported {
			t.Fatalf("expected unsupported status, got %s", result.Status)
		}
	}
}

func TestIngressInfo(t *testing.T) {
	ing := IngressInfo{
		Name:       "test-ingress",
		Namespace:  "default",
		TLSEnabled: true,
		TLSHosts:   []string{"example.com"},
	}
	if ing.Name != "test-ingress" {
		t.Fatalf("expected name 'test-ingress', got %q", ing.Name)
	}
	if !ing.TLSEnabled {
		t.Fatal("expected TLS enabled")
	}
}

func TestTLSSecretInfo(t *testing.T) {
	sec := TLSSecretInfo{
		Name:         "tls-secret",
		Namespace:    "default",
		ExpiringSoon: true,
	}
	if sec.Name != "tls-secret" {
		t.Fatalf("expected name 'tls-secret', got %q", sec.Name)
	}
	if !sec.ExpiringSoon {
		t.Fatal("expected expiring soon")
	}
}
