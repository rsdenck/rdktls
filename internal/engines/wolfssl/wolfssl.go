package wolfssl

import (
	"context"
	"os/exec"

	"github.com/rsdenck/rdktls/internal/pqc"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

// Engine implements a minimal WolfSSL adapter (best effort).
type Engine struct {
	binPath string
}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string { return "wolfssl" }

func (e *Engine) detectBin() (string, error) {
	if e.binPath != "" {
		return e.binPath, nil
	}
	p, err := exec.LookPath("wolfssl")
	if err != nil {
		return "", err
	}
	e.binPath = p
	return p, nil
}

func (e *Engine) Detect(ctx context.Context) (pqc.Capability, error) {
	cap := pqc.Capability{Engine: e.Name(), Available: false}
	if _, err := e.detectBin(); err != nil {
		cap.Notes = append(cap.Notes, "wolfssl binary not found in PATH; adapter is best-effort")
		return cap, nil
	}
	cap.Available = true
	cap.Notes = append(cap.Notes, "wolfssl CLI detected; detailed probing is limited in this adapter")
	return cap, nil
}

func (e *Engine) Scan(ctx context.Context, target tlstypes.Target, opts tlstypes.ScanOptions) (tlstypes.ScanResult, error) {
	res := tlstypes.ScanResult{Target: target, Engine: e.Name()}
	res.Error = "wolfssl scan not implemented in this adapter; use native or openssl"
	return res, nil
}

func (e *Engine) InspectCertificate(ctx context.Context, target tlstypes.Target, opts tlstypes.ScanOptions) (tlstypes.CertInfo, error) {
	return tlstypes.CertInfo{Target: target, Engine: e.Name(), Error: "wolfssl certificate inspection not implemented in this adapter"}, nil
}

func (e *Engine) TestPQC(ctx context.Context, target tlstypes.Target, opts pqc.TestOptions) (pqc.Result, error) {
	return pqc.Result{Domain: target.Domain, Port: target.Port, ServerName: target.ServerName, Engine: e.Name(), Group: opts.Group, Error: "wolfssl PQC testing not implemented in this adapter"}, nil
}
