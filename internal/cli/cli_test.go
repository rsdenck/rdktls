package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/rsdenck/rdktls/internal/engines"
	"github.com/rsdenck/rdktls/internal/pqc"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

type mockEngine struct {
	name     string
	lastScan tlstypes.Target
	scanOpts tlstypes.ScanOptions
}

func (m *mockEngine) Name() string { return m.name }
func (m *mockEngine) Detect(context.Context) (pqc.Capability, error) {
	return pqc.Capability{Engine: m.name, Available: true}, nil
}
func (m *mockEngine) Scan(_ context.Context, target tlstypes.Target, opts tlstypes.ScanOptions) (tlstypes.ScanResult, error) {
	m.lastScan = target
	m.scanOpts = opts
	return tlstypes.ScanResult{Target: target, Engine: m.name, Connected: true, TLSVersion: "TLS 1.3", Verified: true}, nil
}
func (m *mockEngine) InspectCertificate(context.Context, tlstypes.Target, tlstypes.ScanOptions) (tlstypes.CertInfo, error) {
	return tlstypes.CertInfo{}, nil
}
func (m *mockEngine) TestPQC(context.Context, tlstypes.Target, pqc.TestOptions) (pqc.Result, error) {
	return pqc.Result{Engine: m.name}, nil
}

func newTestApp() (*App, *bytes.Buffer, *bytes.Buffer, *mockEngine) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	reg := engines.NewRegistry()
	mock := &mockEngine{name: "native"}
	reg.Register(mock)
	app.Registry = reg
	return app, &out, &errb, mock
}

func TestHelp(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	code := app.Run(context.Background(), []string{"--help"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "rdktls - Post-Quantum TLS Manager") {
		t.Fatalf("missing help output: %s", out.String())
	}
}

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	code := app.Run(context.Background(), []string{"nope"})
	if code != ExitUsage {
		t.Fatalf("code=%d", code)
	}
}

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	code := app.Run(context.Background(), []string{"version"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "rdktls") {
		t.Fatalf("unexpected output: %s", out.String())
	}
}

func TestScanNoDomain(t *testing.T) {
	app, _, errb, _ := newTestApp()
	code := app.Run(context.Background(), []string{"scan"})
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d", code)
	}
	msg := errb.String()
	for _, want := range []string{"Error: target domain is required.", "rdktls scan <domain> [options]", "rdktls scan --domain <domain> [options]", "rdktls scan denck.pro"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("missing %q in output: %s", want, msg)
		}
	}
}

func TestScanPositionalDomain(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "denck.pro"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.Domain != "denck.pro" || mock.lastScan.Port != 443 {
		t.Fatalf("unexpected target: %+v", mock.lastScan)
	}
}

func TestScanNamedDomain(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "--domain", "denck.pro"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.Domain != "denck.pro" {
		t.Fatalf("unexpected target: %+v", mock.lastScan)
	}
}

func TestScanPositionalDomainWithPort(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "denck.pro", "--port", "443"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.Domain != "denck.pro" || mock.lastScan.Port != 443 {
		t.Fatalf("unexpected target: %+v", mock.lastScan)
	}
}

func TestScanNamedDomainWithPort(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "--domain", "denck.pro", "--port", "8443"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.Port != 8443 {
		t.Fatalf("unexpected port: %+v", mock.lastScan)
	}
}

func TestScanPositionalDomainWithSNI(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "denck.pro", "--servername", "denck.pro"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.ServerName != "denck.pro" {
		t.Fatalf("unexpected sni: %+v", mock.lastScan)
	}
}

func TestScanNamedDomainWithSNI(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "--domain", "denck.pro", "--servername", "denck.pro"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.ServerName != "denck.pro" {
		t.Fatalf("unexpected sni: %+v", mock.lastScan)
	}
}

func TestScanArgumentOrdering(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "--port", "8443", "denck.pro", "--servername", "denck.pro"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.Domain != "denck.pro" || mock.lastScan.Port != 8443 || mock.lastScan.ServerName != "denck.pro" {
		t.Fatalf("unexpected target: %+v", mock.lastScan)
	}
}

func TestScanInvalidPort(t *testing.T) {
	app, _, _, _ := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "denck.pro", "--port", "99999"})
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d", code)
	}
}

func TestScanInvalidDomain(t *testing.T) {
	app, _, _, _ := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "bad_domain!"})
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d", code)
	}
}

func TestScanMissingDomainFlagValue(t *testing.T) {
	app, _, errb, _ := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "--domain"})
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d; err=%s", code, errb.String())
	}
}

func TestScanConflictingDomains(t *testing.T) {
	app, _, errb, _ := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "a.com", "--domain", "b.com"})
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d", code)
	}
	if !strings.Contains(errb.String(), "conflicting domains") {
		t.Fatalf("expected conflict error, got: %s", errb.String())
	}
}

func TestScanInvalidEngine(t *testing.T) {
	app, _, _, _ := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "denck.pro", "--engine", "bogus"})
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d", code)
	}
}

func TestScanGlobalOptionsStillWork(t *testing.T) {
	app, out, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"-q", "scan", "denck.pro"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.lastScan.Domain != "denck.pro" {
		t.Fatalf("unexpected target: %+v", mock.lastScan)
	}
	// -q suppresses infof; output should still have result
	if !strings.Contains(out.String(), "Target:") {
		t.Fatalf("missing result output: %s", out.String())
	}
}

func TestScanEngineNative(t *testing.T) {
	app, _, errb, mock := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "--domain", "denck.pro", "--engine", "native"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.scanOpts.Engine != "native" {
		t.Fatalf("unexpected engine: %+v", mock.scanOpts)
	}
}

func TestScanEngineOpenSSL(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	reg := engines.NewRegistry()
	mock := &mockEngine{name: "openssl"}
	reg.Register(mock)
	app.Registry = reg
	code := app.Run(context.Background(), []string{"scan", "--domain", "denck.pro", "--engine", "openssl"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.scanOpts.Engine != "openssl" {
		t.Fatalf("unexpected engine: %+v", mock.scanOpts)
	}
}

func TestScanEngineWolfSSL(t *testing.T) {
	var out, errb bytes.Buffer
	app := New(&out, &errb)
	reg := engines.NewRegistry()
	mock := &mockEngine{name: "wolfssl"}
	reg.Register(mock)
	app.Registry = reg
	code := app.Run(context.Background(), []string{"scan", "--domain", "denck.pro", "--engine", "wolfssl"})
	if code != ExitOK {
		t.Fatalf("code=%d err=%s", code, errb.String())
	}
	if mock.scanOpts.Engine != "wolfssl" {
		t.Fatalf("unexpected engine: %+v", mock.scanOpts)
	}
}

func TestScanDuplicateDomain(t *testing.T) {
	app, _, errb, _ := newTestApp()
	code := app.Run(context.Background(), []string{"scan", "--domain", "a.com", "--domain", "b.com"})
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage, got %d; err=%s", code, errb.String())
	}
}
