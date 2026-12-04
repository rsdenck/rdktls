package haproxy

import (
	"testing"

	"github.com/rsdenck/rdktls/internal/integrations"
)

func TestHAProxyAssessorType(t *testing.T) {
	a := NewAssessor()
	if a.Type() != integrations.IntegrationTypeHAProxy {
		t.Fatalf("expected HAProxy type, got %s", a.Type())
	}
}

func TestHAProxyAssessorNotAvailable(t *testing.T) {
	a := NewAssessor()
	avail, err := a.IsAvailable()
	if err != nil {
		t.Fatal(err)
	}
	// HAProxy is likely not installed in test environment.
	if avail {
		t.Log("HAProxy is installed - proceeding with assessment")
	} else {
		t.Log("HAProxy is not installed - expected in test environment")
	}
}

func TestHAProxyAssessorUnsupported(t *testing.T) {
	a := NewAssessor()
	result, err := a.Assess()
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.IntegrationType != integrations.IntegrationTypeHAProxy {
		t.Fatalf("expected HAProxy type, got %s", result.IntegrationType)
	}
	// When not available, should be unsupported.
	avail, _ := a.IsAvailable()
	if !avail {
		if result.Status != integrations.AssessmentStatusUnsupported {
			t.Fatalf("expected unsupported status, got %s", result.Status)
		}
	}
}
