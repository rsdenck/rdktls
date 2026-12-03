package config

import "runtime"

// Build information set via -ldflags.
var (
	Version = "0.1.0-dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// Program metadata.
const (
	Name        = "rdktls"
	Description = "Post-Quantum TLS Manager"
	Module      = "github.com/rsdenck/rdktls"
	DocsURL     = "https://github.com/rsdenck/rdktls"
)

// Defaults used by commands when flags are omitted.
const (
	DefaultPort    = 443
	DefaultTimeout = 10 // seconds
)

// BuildInfo returns a human-readable build summary.
func BuildInfo() string {
	return Version + " (commit=" + Commit + ", date=" + Date + ", go=" + runtime.Version() + ", os=" + runtime.GOOS + "/" + runtime.GOARCH + ")"
}
