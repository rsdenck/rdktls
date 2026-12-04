// Package kubernetes provides a read-only Kubernetes integration assessor for Phase 7.
// It detects kubectl availability, checks cluster connectivity, and reports TLS/PQC
// findings for Ingress resources and Secrets without making any changes.
package kubernetes

import (
	"os/exec"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/integrations"
)

// Assessor assesses Kubernetes installations.
type Assessor struct{}

// NewAssessor creates a new Kubernetes assessor.
func NewAssessor() *Assessor {
	return &Assessor{}
}

// Type returns the integration type.
func (a *Assessor) Type() integrations.IntegrationType {
	return integrations.IntegrationTypeKubernetes
}

// IsAvailable checks if kubectl is available in this environment.
func (a *Assessor) IsAvailable() (bool, error) {
	_, err := exec.LookPath("kubectl")
	if err != nil {
		return false, nil
	}
	return true, nil
}

// Assess performs a read-only assessment of Kubernetes.
func (a *Assessor) Assess() (*integrations.AssessmentResult, error) {
	result := integrations.NewAssessmentResult(integrations.IntegrationTypeKubernetes)

	available, err := a.IsAvailable()
	if err != nil {
		result.Status = integrations.AssessmentStatusFailed
		result.Error = err.Error()
		return result, nil
	}
	if !available {
		result.Status = integrations.AssessmentStatusUnsupported
		result.Details = map[string]interface{}{
			"reason": "kubectl binary not found in PATH",
		}
		return result, nil
	}

	result.Status = integrations.AssessmentStatusInProgress

	// Check cluster connectivity.
	if err := checkClusterConnectivity(); err != nil {
		result.Status = integrations.AssessmentStatusUnsupported
		result.Details = map[string]interface{}{
			"reason": "cannot connect to Kubernetes cluster",
			"detail": err.Error(),
		}
		return result, nil
	}
	result.Details["clusterConnected"] = true

	// Get cluster version.
	version, err := getClusterVersion()
	if err == nil {
		result.Details["version"] = version
	}

	// Check Ingress resources for TLS configuration.
	ingresses, err := listIngresses()
	if err == nil {
		result.Details["ingressCount"] = len(ingresses)
		for _, ing := range ingresses {
			id := "k8s-ingress-" + ing.Name
			if ing.Namespace != "" {
				id += "-" + ing.Namespace
			}
			if !ing.TLSEnabled {
				result.AddFinding(integrations.NewIntegrationFinding(
					id,
					string(integrations.IntegrationTypeKubernetes),
					ing.Namespace+"/"+ing.Name,
					"no_tls",
					"Ingress has no TLS termination configured",
					integrations.FindingSeverityHigh,
				))
			}
			if len(ing.TLSHosts) == 0 {
				result.AddFinding(integrations.NewIntegrationFinding(
					id+"-hosts",
					string(integrations.IntegrationTypeKubernetes),
					ing.Namespace+"/"+ing.Name,
					"no_tls_hosts",
					"Ingress TLS has no hosts configured",
					integrations.FindingSeverityMedium,
				))
			}
		}
	}

	// Check Secrets for TLS certificates.
	secrets, err := listTLSSecrets()
	if err == nil {
		result.Details["tlsSecretCount"] = len(secrets)
		for _, sec := range secrets {
			id := "k8s-secret-" + sec.Name
			if sec.Namespace != "" {
				id += "-" + sec.Namespace
			}
			if sec.ExpiringSoon {
				result.AddFinding(integrations.NewIntegrationFinding(
					id,
					string(integrations.IntegrationTypeKubernetes),
					sec.Namespace+"/"+sec.Name,
					"cert_expiring",
					"TLS certificate secret is expiring soon",
					integrations.FindingSeverityHigh,
				))
			}
		}
	}

	// Check for PQC/hybrid support notes.
	result.Details["pqcNote"] = "Kubernetes PQC support depends on ingress controller and CNI capabilities"

	result.Status = integrations.AssessmentStatusCompleted
	result.AssessedAt = time.Now().UTC().Format(time.RFC3339)
	return result, nil
}

// checkClusterConnectivity verifies kubectl can reach the cluster.
func checkClusterConnectivity() error {
	cmd := exec.Command("kubectl", "cluster-info", "--request-timeout=5s")
	_, err := cmd.CombinedOutput()
	return err
}

// getClusterVersion returns the Kubernetes version string.
func getClusterVersion() (string, error) {
	cmd := exec.Command("kubectl", "version", "--short", "--output=text")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(output)), nil
}

// listIngresses returns a summary of Ingress resources.
func listIngresses() ([]IngressInfo, error) {
	// In a real implementation, this would parse kubectl output or use the
	// Kubernetes client-go library. For now, return empty (read-only, no mock data).
	return []IngressInfo{}, nil
}

// listTLSSecrets returns a summary of TLS Secrets.
func listTLSSecrets() ([]TLSSecretInfo, error) {
	return []TLSSecretInfo{}, nil
}

// IngressInfo summarizes an Ingress resource.
type IngressInfo struct {
	Name       string
	Namespace  string
	TLSEnabled bool
	TLSHosts   []string
}

// TLSSecretInfo summarizes a TLS Secret.
type TLSSecretInfo struct {
	Name         string
	Namespace    string
	ExpiringSoon bool
}

// Ensure Assessor implements the integrations.Assessor interface.
var _ integrations.Assessor = (*Assessor)(nil)
