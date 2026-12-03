package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/rsdenck/rdktls/internal/config"
	"github.com/rsdenck/rdktls/internal/security"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

func (a *App) runScan(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls scan --domain <domain> [--port 443] [--servername <name>] [--engine native|openssl|wolfssl]")
		return ExitOK
	}
	fs := commonFlagSet("scan")
	domain := fs.String("domain", "", "Target domain or IP")
	port := fs.Int("port", config.DefaultPort, "Target port")
	serverName := fs.String("servername", "", "TLS SNI server name")
	engineName := fs.String("engine", "native", "Engine: native, openssl, wolfssl")
	if err := fs.Parse(args); err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	if *domain == "" {
		a.errf("scan: --domain is required\n")
		return ExitUsage
	}
	d, err := security.ValidateDomain(*domain)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	p, err := security.ValidatePort(*port)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	sni, err := security.ValidateServerName(*serverName)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	en, err := security.ValidateEngine(*engineName)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	eng, err := a.Registry.Get(en)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}

	target := tlstypes.Target{Domain: d, Port: p, ServerName: sni}
	a.infof(g, "Scanning %s:%d (engine=%s)...\n", d, p, en)
	res, err := eng.Scan(ctx, target, tlstypes.ScanOptions{Engine: en, Timeout: defaultTimeout()})
	if err != nil {
		if isCanceled(err) {
			a.errf("scan: canceled\n")
			return ExitCanceled
		}
		a.errf("scan: %v\n", err)
		return ExitError
	}
	a.printScanResult(g, res)
	if res.Error != "" {
		return ExitError
	}
	return ExitOK
}

func (a *App) printScanResult(g GlobalOptions, res tlstypes.ScanResult) {
	fmt.Fprintln(a.Out, "Target:     ", netTarget(res.Target))
	fmt.Fprintln(a.Out, "Engine:     ", res.Engine)
	fmt.Fprintln(a.Out, "Connected:  ", boolStr(res.Connected))
	if res.TLSVersion != "" {
		fmt.Fprintln(a.Out, "TLS:        ", res.TLSVersion)
	}
	if res.CipherSuite != "" {
		fmt.Fprintln(a.Out, "Cipher:     ", res.CipherSuite)
	}
	if res.ALPN != "" {
		fmt.Fprintln(a.Out, "ALPN:       ", res.ALPN)
	}
	if res.ServerName != "" {
		fmt.Fprintln(a.Out, "SNI:        ", res.ServerName)
	}
	if res.PeerCertSubject != "" {
		fmt.Fprintln(a.Out, "Cert Subject:", res.PeerCertSubject)
	}
	if res.PeerCertIssuer != "" {
		fmt.Fprintln(a.Out, "Cert Issuer:", res.PeerCertIssuer)
	}
	if res.PeerCertNotAfter != "" {
		fmt.Fprintln(a.Out, "Cert Expiry:", res.PeerCertNotAfter)
	}
	fmt.Fprintln(a.Out, "Verified:   ", boolStr(res.Verified))
	if res.VerifyError != "" {
		fmt.Fprintln(a.Out, "Verify Err: ", res.VerifyError)
	}
	if res.PQCHint != "" {
		fmt.Fprintln(a.Out, "PQC Hint:   ", res.PQCHint)
	}
	for _, n := range res.Notes {
		fmt.Fprintln(a.Out, "Note:       ", n)
	}
	if res.Error != "" {
		fmt.Fprintln(a.Out, "Error:      ", res.Error)
	}
}

func netTarget(t tlstypes.Target) string {
	return t.Domain + ":" + strconv.Itoa(t.Port)
}

func boolStr(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
