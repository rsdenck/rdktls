package cloudflare

import (
	"testing"

	"github.com/rsdenck/rdktls/internal/integrations"
)

func TestCloudflareAssessorType(t *testing.T) {
	a := NewAssessor()
	if a.Type() != integrations.IntegrationTypeCloudflare {
		t.Fatalf("expected Cloudflare type, got %s", a.Type())
	}
}

func TestCloudflareAssessorNotAvailable(t *testing.T) {
	a := NewAssessor()
	result, err := a.Assess()
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	if result.IntegrationType != integrations.IntegrationTypeCloudflare {
		t.Fatalf("expected Cloudflare type, got %s", result.IntegrationType)
	}
	// When credentials not available, should be unsupported.
	if avail, _ := a.IsAvailable(); !avail {
		if result.Status != integrations.AssessmentStatusUnsupported {
			t.Fatalf("expected unsupported status, got %s", result.Status)
		}
	}
}
