package discovery

import (
	"context"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/security"
)

// Environment describes detected local environment.
type Environment struct {
	OS        string            `json:"os"`
	Arch      string            `json:"arch"`
	GoVersion string            `json:"goVersion"`
	Tools     map[string]string `json:"tools"`
}

// Detect inspects the local environment.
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
