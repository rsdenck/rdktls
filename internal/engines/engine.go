package engines

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/rsdenck/rdktls/internal/pqc"
	"github.com/rsdenck/rdktls/internal/tls"
)

// Engine is a TLS assessment backend.
type Engine interface {
	Name() string
	Detect(ctx context.Context) (pqc.Capability, error)
	Scan(ctx context.Context, target tls.Target, opts tls.ScanOptions) (tls.ScanResult, error)
	InspectCertificate(ctx context.Context, target tls.Target, opts tls.ScanOptions) (tls.CertInfo, error)
	TestPQC(ctx context.Context, target tls.Target, opts pqc.TestOptions) (pqc.Result, error)
}

// Registry holds available engines.
type Registry struct {
	engines map[string]Engine
}

// NewRegistry creates an empty registry.
func NewRegistry() *Registry {
	return &Registry{engines: map[string]Engine{}}
}

// Register adds an engine.
func (r *Registry) Register(e Engine) {
	r.engines[strings.ToLower(e.Name())] = e
}

// Get returns an engine by name.
func (r *Registry) Get(name string) (Engine, error) {
	e, ok := r.engines[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("unknown engine %q", name)
	}
	return e, nil
}

// Names returns sorted engine names.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.engines))
	for n := range r.engines {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// All returns engines in sorted name order.
func (r *Registry) All() []Engine {
	names := r.Names()
	out := make([]Engine, 0, len(names))
	for _, n := range names {
		out = append(out, r.engines[n])
	}
	return out
}
