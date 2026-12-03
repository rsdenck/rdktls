package discovery

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/core/models"
	"github.com/rsdenck/rdktls/internal/security"
)

// Environment describes detected local environment.
type Environment struct {
	OS        string            `json:"os"`
	Arch      string            `json:"arch"`
	GoVersion string            `json:"goVersion"`
	Tools     map[string]string `json:"tools"`
}

// Endpoint describes a locally detected TLS endpoint.
type Endpoint struct {
	models.Endpoint
	// DetectedBy is the tool/method that discovered this endpoint.
	DetectedBy string `json:"detectedBy,omitempty"`
	// ProbeVersion is the version string from the probing tool.
	ProbeVersion string `json:"probeVersion,omitempty"`
}

// Inventory represents a collection of detected assets and endpoints.
type Inventory struct {
	Environment Environment `json:"environment"`
	Endpoints   []*Endpoint `json:"endpoints,omitempty"`
}

// Detect inspects the local environment tools.
func Detect(ctx context.Context) Environment {
	env := Environment{
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		GoVersion: runtime.Version(),
		Tools:     map[string]string{},
	}
	for _, tool := range []string{"openssl", "wolfssl", "curl", "nginx", "apache2", "httpd"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		version := probeVersion(ctx, tool, path)
		if version == "" {
			version = path
		}
		env.Tools[tool] = version
	}
	return env
}

func probeVersion(ctx context.Context, tool, path string) string {
	args := []string{"version"}
	switch tool {
	case "openssl":
		args = []string{"version"}
	case "curl":
		args = []string{"--version"}
	case "nginx":
		args = []string{"-v"}
	case "apache2", "httpd":
		args = []string{"-v"}
	case "wolfssl":
		args = []string{"--version"}
	}
	res, err := security.RunCommand(ctx, 3*time.Second, path, args...)
	out := strings.TrimSpace(res.Stdout)
	if out == "" {
		out = strings.TrimSpace(res.Stderr)
	}
	if err != nil && out == "" {
		return ""
	}
	line := out
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	return security.SanitizeForLog(strings.TrimSpace(line))
}

// Inventory returns an Inventory based on the current environment.
func InventoryFromEnvironment() Inventory {
	env := Detect(context.Background())
	return Inventory{Environment: env}
}

// EndpointFromBinary detects an endpoint from a known server binary.
func EndpointFromBinary(ctx context.Context, binary string) *Endpoint {
	switch binary {
	case "nginx":
		return detectNGINXEndpoint(ctx)
	case "apache2", "httpd":
		return detectApacheEndpoint(ctx)
	default:
		return nil
	}
}

func detectNGINXEndpoint(ctx context.Context) *Endpoint {
	bin, err := exec.LookPath("nginx")
	if err != nil {
		return nil
	}
	ep := &Endpoint{
		Endpoint: models.Endpoint{
			Domain:     "localhost",
			Port:       443,
			ServerName: "localhost",
			Asset: models.Asset{
				ID:   "local-nginx",
				Type: "tls_endpoint",
			},
		},
		DetectedBy: "nginx_detector",
	}
	if v := probeVersion(ctx, "nginx", bin); v != "" {
		ep.ProbeVersion = v
	}
	return ep
}

func detectApacheEndpoint(ctx context.Context) *Endpoint {
	for _, bin := range []string{"apache2", "httpd", "apachectl"} {
		if p, err := exec.LookPath(bin); err == nil {
			ep := &Endpoint{
				Endpoint: models.Endpoint{
					Domain:     "localhost",
					Port:       443,
					ServerName: "localhost",
					Asset: models.Asset{
						ID:   "local-apache",
						Type: "tls_endpoint",
					},
				},
				DetectedBy: "apache_detector",
			}
			if v := probeVersion(ctx, bin, p); v != "" {
				ep.ProbeVersion = v
			}
			return ep
		}
	}
	return nil
}

// EndpointFromCurlAvailability reports curl availability as an endpoint hint.
func EndpointFromCurlAvailability(ctx context.Context) *Endpoint {
	ep := &Endpoint{
		Endpoint: models.Endpoint{
			Domain:     "localhost",
			Port:       443,
			ServerName: "localhost",
			Asset: models.Asset{
				ID:   "local-curl-check",
				Type: "tls_endpoint",
			},
		},
		DetectedBy: "curl_availability",
	}
	if v := probeVersion(ctx, "curl", ""); v != "" {
		ep.ProbeVersion = v
	}
	return ep
}
