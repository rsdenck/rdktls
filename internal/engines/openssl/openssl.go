package openssl

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/pqc"
	"github.com/rsdenck/rdktls/internal/security"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

// Engine implements TLS assessment using external OpenSSL CLI.
type Engine struct {
	binPath string
}

func New() *Engine {
	return &Engine{}
}

func (e *Engine) Name() string { return "openssl" }

func (e *Engine) detectBin() (string, error) {
	if e.binPath != "" {
		return e.binPath, nil
	}
	p, err := exec.LookPath("openssl")
	if err != nil {
		return "", fmt.Errorf("openssl binary not found in PATH")
	}
	e.binPath = p
	return p, nil
}

func (e *Engine) Detect(ctx context.Context) (pqc.Capability, error) {
	cap := pqc.Capability{Engine: e.Name(), Available: false}
	bin, err := e.detectBin()
	if err != nil {
		cap.Notes = append(cap.Notes, err.Error())
		return cap, nil
	}
	res, err := security.RunCommand(ctx, 5*time.Second, bin, "version")
	if err != nil {
		cap.Notes = append(cap.Notes, security.SanitizeForLog(err.Error()))
		return cap, nil
	}
	cap.Available = true
	cap.Version = strings.TrimSpace(res.Stdout)
	if cap.Version == "" {
		cap.Version = strings.TrimSpace(res.Stderr)
	}
	cap.PQCSupported = strings.Contains(strings.ToLower(cap.Version), "oqs") || strings.Contains(strings.ToLower(res.Stdout), "kyber") || strings.Contains(strings.ToLower(res.Stdout), "mlkem")
	cap.Notes = append(cap.Notes, "OpenSSL adapter uses CLI (s_client). PQC group probing may be limited depending on build")
	if strings.TrimSpace(cap.Version) != "" {
		cap.Notes = append(cap.Notes, "Detected: "+security.SanitizeForLog(cap.Version))
	}
	_ = bin
	return cap, nil
}

func (e *Engine) Scan(ctx context.Context, target tlstypes.Target, opts tlstypes.ScanOptions) (tlstypes.ScanResult, error) {
	res := tlstypes.ScanResult{Target: target, Engine: e.Name()}
	bin, err := e.detectBin()
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	sni := target.ServerName
	if sni == "" {
		sni = target.Domain
	}
	args := []string{"s_client", "-connect", fmt.Sprintf("%s:%d", target.Domain, target.Port), "-servername", sni, "-brief"}
	// Run with short timeout via context
	cmdRes, err := security.RunCommand(ctx, timeout, bin, args...)
	out := cmdRes.Stdout + "\n" + cmdRes.Stderr
	if err != nil && strings.TrimSpace(out) == "" {
		res.Error = err.Error()
		return res, nil
	}
	res.Connected = strings.Contains(out, "Protocol") || strings.Contains(out, "TLS") || strings.Contains(out, "Cipher")
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "Protocol version:") {
			res.TLSVersion = strings.TrimSpace(strings.TrimPrefix(l, "Protocol version:"))
		} else if strings.HasPrefix(l, "Ciphersuite:") || strings.HasPrefix(l, "Cipher:") {
			res.CipherSuite = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(l, "Ciphersuite:"), "Cipher:"))
		}
		if strings.Contains(strings.ToLower(l), "mlkem") || strings.Contains(strings.ToLower(l), "kyber") {
			res.PQCHint = l
		}
	}
	if res.TLSVersion == "" && res.CipherSuite == "" && err != nil {
		res.Error = security.SanitizeForLog(err.Error())
	}
	if !res.Connected && res.Error == "" {
		res.Error = "unable to establish TLS connection via openssl s_client"
	}
	return res, nil
}

func (e *Engine) InspectCertificate(ctx context.Context, target tlstypes.Target, opts tlstypes.ScanOptions) (tlstypes.CertInfo, error) {
	info := tlstypes.CertInfo{Target: target, Engine: e.Name()}
	bin, err := e.detectBin()
	if err != nil {
		info.Error = err.Error()
		return info, nil
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	sni := target.ServerName
	if sni == "" {
		sni = target.Domain
	}
	cmdRes, err := security.RunCommand(ctx, timeout, bin, "s_client", "-connect", fmt.Sprintf("%s:%d", target.Domain, target.Port), "-servername", sni, "-showcerts")
	out := cmdRes.Stdout + "\n" + cmdRes.Stderr
	if err != nil && !strings.Contains(out, "BEGIN CERTIFICATE") {
		info.Error = security.SanitizeForLog(err.Error())
		return info, nil
	}
	info.Notes = append(info.Notes, "Parsed from OpenSSL s_client output (summary). For full details prefer native engine.")
	if strings.Contains(out, "verify return:1") || strings.Contains(out, "Verify return code: 0") {
		info.Verified = true
	}
	for _, line := range strings.Split(out, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "subject=") {
			info.Subject = strings.TrimPrefix(l, "subject=")
		} else if strings.HasPrefix(l, "issuer=") {
			info.Issuer = strings.TrimPrefix(l, "issuer=")
		}
	}
	return info, nil
}

func (e *Engine) TestPQC(ctx context.Context, target tlstypes.Target, opts pqc.TestOptions) (pqc.Result, error) {
	res := pqc.Result{Domain: target.Domain, Port: target.Port, ServerName: target.ServerName, Engine: e.Name(), Group: opts.Group}
	bin, err := e.detectBin()
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	sni := target.ServerName
	if sni == "" {
		sni = target.Domain
	}
	// Some OpenSSL builds support -groups; try it (best effort).
	args := []string{"s_client", "-connect", fmt.Sprintf("%s:%d", target.Domain, target.Port), "-servername", sni, "-groups", opts.Group}
	cmdRes, err := security.RunCommand(ctx, timeout, bin, args...)
	out := cmdRes.Stdout + "\n" + cmdRes.Stderr
	if err != nil && !strings.Contains(out, "Cipher") && !strings.Contains(out, "Protocol") {
		res.Error = security.SanitizeForLog(err.Error())
		res.Details = "openssl s_client failed; group may be unsupported by this OpenSSL build"
		return res, nil
	}
	res.Connected = strings.Contains(out, "Protocol") || strings.Contains(out, "Cipher")
	res.Supported = res.Connected && !strings.Contains(strings.ToLower(out), "no shared cipher") && !strings.Contains(strings.ToLower(out), "handshake failure")
	res.Details = "best-effort probe via openssl s_client -groups (build dependent)"
	return res, nil
}
