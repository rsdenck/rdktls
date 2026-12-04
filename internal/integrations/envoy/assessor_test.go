package envoy

import (
	"testing"

	"github.com/rsdenck/rdktls/internal/integrations"
)

func TestEnvoyAssessorType(t *testing.T) {
	a := NewAssessor()
	if a.Type() != integrations.IntegrationTypeEnvoy {
		t.Fatalf("expected Envoy type, got %s", a.Type())
	}
}

func TestEnvoyAssessorNotAvailable(t *testing.T) {
	a := NewAssessor()
	result, err := a.Assess()
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.IntegrationType != integrations.IntegrationTypeEnvoy {
		t.Fatalf("expected Envoy type, got %s", result.IntegrationType)
	}
	// When not available, should be unsupported.
	if avail, _ := a.IsAvailable(); !avail {
		if result.Status != integrations.AssessmentStatusUnsupported {
			t.Fatalf("expected unsupported status, got %s", result.Status)
		}
	}
}
