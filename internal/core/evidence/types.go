package evidence

import "time"

// Evidence supports a finding with traceable data.
type Evidence struct {
	// Method describes how the evidence was obtained (e.g., "native_tls_handshake", "openssl_s_client", "config_inspection").
	Method string `json:"method"`
	// Timestamp when the evidence was collected.
	Timestamp string `json:"timestamp"`
	// Target is the target of the evidence collection.
	Target string `json:"target,omitempty"`
	// Engine used for the evidence collection.
	Engine string `json:"engine,omitempty"`
	// EngineVersion version of the engine, if applicable.
	EngineVersion string `json:"engineVersion,omitempty"`
	// RawOutput is the unparsed output that supports the finding, safe for logs.
	RawOutput string `json:"rawOutput,omitempty"`
	// Normalized is the structured representation of the raw output.
	Normalized map[string]interface{} `json:"normalized,omitempty"`
	// Confidence indicates the confidence level in the evidence.
	Confidence string `json:"confidence,omitempty"`
	// Limitations describes any known limitations of the evidence.
	Limitations string `json:"limitations,omitempty"`
}

// New creates a new Evidence instance with a timestamp.
func New(method, target, engine string) *Evidence {
	return &Evidence{
		Method:        method,
		Target:        target,
		Engine:        engine,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		EngineVersion: "",
		RawOutput:     "",
		Normalized:    map[string]interface{}{},
		Confidence:    "",
		Limitations:   "",
	}
}
