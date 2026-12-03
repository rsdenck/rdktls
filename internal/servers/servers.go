package servers

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/security"
)

// ServerInfo describes a detected web server.
type ServerInfo struct {
	Type       string   `json:"type"`
	Detected   bool     `json:"detected"`
	Version    string   `json:"version,omitempty"`
	Binary     string   `json:"binary,omitempty"`
	ConfigPath string   `json:"configPath,omitempty"`
	Notes      []string `json:"notes,omitempty"`
}

// DetectAll detects supported web servers.
func DetectAll(ctx context.Context) []ServerInfo {
	return []ServerInfo{DetectNginx(ctx), DetectApache(ctx)}
}

// DetectNginx detects NGINX installation.
func DetectNginx(ctx context.Context) ServerInfo {
	info := ServerInfo{Type: "nginx"}
	bin, err := exec.LookPath("nginx")
	if err != nil {
		info.Notes = append(info.Notes, "nginx binary not found in PATH")
		return info
	}
	info.Detected = true
	info.Binary = bin
	res, err := security.RunCommand(ctx, 3*time.Second, bin, "-v")
	out := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	if err == nil || out != "" {
		line := out
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		info.Version = security.SanitizeForLog(strings.TrimSpace(line))
	}
	for _, p := range []string{"/etc/nginx/nginx.conf", "/usr/local/etc/nginx/nginx.conf", "/opt/homebrew/etc/nginx/nginx.conf"} {
		if _, err := os.Stat(p); err == nil {
			info.ConfigPath = p
			break
		}
	}
	return info
}

// DetectApache detects Apache HTTP Server installation.
func DetectApache(ctx context.Context) ServerInfo {
	info := ServerInfo{Type: "apache"}
	bin := ""
	for _, name := range []string{"apache2", "httpd", "apachectl"} {
		if p, err := exec.LookPath(name); err == nil {
			bin = p
			break
		}
	}
	if bin == "" {
		info.Notes = append(info.Notes, "apache/httpd binary not found in PATH")
		return info
	}
	info.Detected = true
	info.Binary = bin
	res, err := security.RunCommand(ctx, 3*time.Second, bin, "-v")
	out := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	if err == nil || out != "" {
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if strings.Contains(line, "Server version") || strings.Contains(line, "Apache") {
				info.Version = security.SanitizeForLog(line)
				break
			}
		}
	}
	for _, p := range []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/usr/local/etc/httpd/httpd.conf"} {
		if _, err := os.Stat(p); err == nil {
			info.ConfigPath = p
			break
		}
	}
	return info
}

// Inspect returns read-only config hints for a detected server.
func Inspect(ctx context.Context, serverType string) (ServerInfo, []string, error) {
	var info ServerInfo
	switch strings.ToLower(serverType) {
	case "nginx":
		info = DetectNginx(ctx)
	case "apache", "httpd", "apache2":
		info = DetectApache(ctx)
	default:
		return ServerInfo{}, nil, os.ErrInvalid
	}
	hints := []string{}
	if !info.Detected {
		hints = append(hints, "Server not detected; nothing to inspect")
		return info, hints, nil
	}
	if info.ConfigPath == "" {
		hints = append(hints, "Config path not found in common locations")
		return info, hints, nil
	}
	data, err := os.ReadFile(info.ConfigPath)
	if err != nil {
		hints = append(hints, "Unable to read config: "+security.SanitizeForLog(err.Error()))
		return info, hints, nil
	}
	content := string(data)
	lower := strings.ToLower(content)
	if strings.Contains(lower, "ssl_protocols") || strings.Contains(lower, "sslprotocol") {
		hints = append(hints, "TLS protocol directives found in config")
	}
	if strings.Contains(lower, "tlsv1.3") {
		hints = append(hints, "TLSv1.3 appears configured")
	}
	if strings.Contains(lower, "mlkem") || strings.Contains(lower, "kyber") || strings.Contains(lower, "x25519mlkem768") {
		hints = append(hints, "PQC/hybrid keywords found in config")
	} else {
		hints = append(hints, "No PQC/hybrid keywords found; review server and OpenSSL/wolfSSL support before enabling")
	}
	// Do not include config contents; only hints.
	_ = filepath.Base(info.ConfigPath)
	return info, hints, nil
}
