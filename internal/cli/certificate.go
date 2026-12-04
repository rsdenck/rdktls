package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/config"
	"github.com/rsdenck/rdktls/internal/core/models"
	"github.com/rsdenck/rdktls/internal/security"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

func (a *App) runCertificate(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls certificate --domain <domain> [--port 443] [--servername <name>] [--engine native|openssl|wolfssl]")
		return ExitOK
	}
	fs := commonFlagSet("certificate")
	domain := fs.String("domain", "", "Target domain or IP")
	port := fs.Int("port", config.DefaultPort, "Target port")
	serverName := fs.String("servername", "", "TLS SNI server name")
	engineName := fs.String("engine", "native", "Engine: native, openssl, wolfssl")
	if err := fs.Parse(args); err != nil {
		a.errf("certificate: %v\n", err)
		return ExitUsage
	}
	if *domain == "" {
		a.errf("certificate: --domain is required\n")
		return ExitUsage
	}
	d, err := security.ValidateDomain(*domain)
	if err != nil {
		a.errf("certificate: %v\n", err)
		return ExitUsage
	}
	p, err := security.ValidatePort(*port)
	if err != nil {
		a.errf("certificate: %v\n", err)
		return ExitUsage
	}
	sni, err := security.ValidateServerName(*serverName)
	if err != nil {
		a.errf("certificate: %v\n", err)
		return ExitUsage
	}
	en, err := security.ValidateEngine(*engineName)
	if err != nil {
		a.errf("certificate: %v\n", err)
		return ExitUsage
	}
	eng, err := a.Registry.Get(en)
	if err != nil {
		a.errf("certificate: %v\n", err)
		return ExitUsage
	}

	target := tlstypes.Target{Domain: d, Port: p, ServerName: sni}
	a.infof(g, "Inspecting certificate for %s:%d (engine=%s)...\n", d, p, en)
	info, err := eng.InspectCertificate(ctx, target, tlstypes.ScanOptions{Engine: en, Timeout: defaultTimeout()})
	if err != nil {
		if isCanceled(err) {
			a.errf("certificate: canceled\n")
			return ExitCanceled
		}
		a.errf("certificate: %v\n", err)
		return ExitError
	}
	fmt.Fprintln(a.Out, "Target:     ", netTarget(info.Target))
	fmt.Fprintln(a.Out, "Engine:     ", info.Engine)
	if info.Subject != "" {
		fmt.Fprintln(a.Out, "Subject:    ", info.Subject)
	}
	if info.Issuer != "" {
		fmt.Fprintln(a.Out, "Issuer:     ", info.Issuer)
	}
	if info.SerialNumber != "" {
		fmt.Fprintln(a.Out, "Serial:     ", info.SerialNumber)
	}
	if info.NotBefore != "" {
		fmt.Fprintln(a.Out, "Not Before: ", info.NotBefore)
	}
	if info.NotAfter != "" {
		fmt.Fprintln(a.Out, "Not After:  ", info.NotAfter)
	}
	if len(info.DNSNames) > 0 {
		fmt.Fprintln(a.Out, "DNS Names:  ", strings.Join(info.DNSNames, ", "))
	}
	if info.SignatureAlg != "" {
		fmt.Fprintln(a.Out, "Sig Alg:    ", info.SignatureAlg)
	}
	if info.PublicKeyAlg != "" {
		fmt.Fprintln(a.Out, "PubKey Alg: ", info.PublicKeyAlg)
	}
	fmt.Fprintln(a.Out, "CA:         ", boolStr(info.IsCA))
	fmt.Fprintln(a.Out, "Verified:   ", boolStr(info.Verified))
	if info.VerifyError != "" {
		fmt.Fprintln(a.Out, "Verify Err: ", info.VerifyError)
	}
	if len(info.ChainSubjects) > 0 {
		fmt.Fprintln(a.Out, "Chain:")
		for i, s := range info.ChainSubjects {
			fmt.Fprintf(a.Out, "  [%d] %s\n", i, s)
		}
	}
	for _, n := range info.Notes {
		fmt.Fprintln(a.Out, "Note:       ", n)
	}

	// Build evidence for this certificate inspection
	evidence := models.Evidence{
		Method:        "cert_inspection",
		Target:        fmt.Sprintf("%s:%d", info.Target.Domain, info.Target.Port),
		Engine:        info.Engine,
		EngineVersion: "runtime",
		RawOutput:     "",
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
	}
	if info.Verified {
		evidence.Confidence = "high"
		evidence.Normalized = map[string]interface{}{
			"subject":        info.Subject,
			"issuer":         info.Issuer,
			"serial_number":  info.SerialNumber,
			"not_before":     info.NotBefore,
			"not_after":      info.NotAfter,
			"dns_names":      info.DNSNames,
			"signature_alg":  info.SignatureAlg,
			"public_key_alg": info.PublicKeyAlg,
			"version":        info.Version,
			"is_ca":          info.IsCA,
		}
	} else {
		evidence.Confidence = "low"
		evidence.Limitations = "Certificate inspection did not verify"
	}

	fmt.Fprintln(a.Out, "---\nEvidence: method=", evidence.Method, " confidence=", evidence.Confidence, " target=", evidence.Target, "\n---")
	if info.Error != "" {
		fmt.Fprintln(a.Out, "Error:      ", info.Error)
		return ExitError
	}
	return ExitOK
}
