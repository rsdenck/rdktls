package pqc

import "time"

// TestOptions controls PQC testing.
type TestOptions struct {
	Engine  string
	Group   string
	Timeout time.Duration
}

// Result is a normalized PQC test result.
type Result struct {
	Domain     string   `json:"domain"`
	Port       int      `json:"port"`
	ServerName string   `json:"serverName,omitempty"`
	Engine     string   `json:"engine"`
	Group      string   `json:"group"`
	Supported  bool     `json:"supported"`
	Connected  bool     `json:"connected"`
	TLSVersion string   `json:"tlsVersion,omitempty"`
	Details    string   `json:"details,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// Capability describes PQC/group support by an engine.
type Capability struct {
	Engine       string   `json:"engine"`
	Available    bool     `json:"available"`
	Version      string   `json:"version,omitempty"`
	PQCSupported bool     `json:"pqcSupported"`
	Groups       []string `json:"groups,omitempty"`
	Signatures   []string `json:"signatures,omitempty"`
	Notes        []string `json:"notes,omitempty"`
}
