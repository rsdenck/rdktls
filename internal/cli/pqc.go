package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/rsdenck/rdktls/internal/config"
	"github.com/rsdenck/rdktls/internal/core/models"
	"github.com/rsdenck/rdktls/internal/pqc"
	"github.com/rsdenck/rdktls/internal/security"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

func (a *App) runPQC(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls pqc --domain <domain> --group <group> [--port 443] [--servername <name>] [--engine native|openssl|wolfssl]")
		return ExitOK
	}
	fs := commonFlagSet("pqc")
	domain := fs.String("domain", "", "Target domain or IP")
	port := fs.Int("port", config.DefaultPort, "Target port")
	serverName := fs.String("servername", "", "TLS SNI server name")
	group := fs.String("group", "", "PQC/hybrid group (e.g. X25519MLKEM768)")
	engineName := fs.String("engine", "native", "Engine: native, openssl, wolfssl")
	if err := fs.Parse(args); err != nil {
		a.errf("pqc: %v\n", err)
		return ExitUsage
	}
	if *domain == "" {
		a.errf("pqc: --domain is required\n")
		return ExitUsage
	}
	if *group == "" {
		a.errf("pqc: --group is required\n")
		return ExitUsage
	}
	d, err := security.ValidateDomain(*domain)
	if err != nil {
		a.errf("pqc: %v\n", err)
		return ExitUsage
	}
	p, err := security.ValidatePort(*port)
	if err != nil {
		a.errf("pqc: %v\n", err)
		return ExitUsage
	}
	sni, err := security.ValidateServerName(*serverName)
	if err != nil {
		a.errf("pqc: %v\n", err)
		return ExitUsage
	}
	gr, err := security.ValidateGroup(*group)
	if err != nil {
		a.errf("pqc: %v\n", err)
		return ExitUsage
	}
	en, err := security.ValidateEngine(*engineName)
	if err != nil {
		a.errf("pqc: %v\n", err)
		return ExitUsage
	}
	eng, err := a.Registry.Get(en)
	if err != nil {
		a.errf("pqc: %v\n", err)
		return ExitUsage
	}

	target := tlstypes.Target{Domain: d, Port: p, ServerName: sni}
	a.infof(g, "Testing PQC group %s on %s:%d (engine=%s)...\n", gr, d, p, en)
	res, err := eng.TestPQC(ctx, target, pqc.TestOptions{Engine: en, Group: gr, Timeout: defaultTimeout()})
	if err != nil {
		if isCanceled(err) {
			a.errf("pqc: canceled\n")
			return ExitCanceled
		}
		a.errf("pqc: %v\n", err)
		return ExitError
	}

	// Build evidence for this PQC test
	evidence := models.Evidence{
		Method:        "pqc_test",
		Target:        fmt.Sprintf("%s:%d", d, p),
		Engine:        en,
		EngineVersion: "runtime",
		RawOutput:     fmt.Sprintf("group=%s supported=%v", gr, res.Supported),
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
	}
	if res.Supported {
		evidence.Confidence = "high"
		evidence.Normalized = map[string]interface{}{
			"group":       res.Group,
			"tls_version": res.TLSVersion,
			"details":     res.Details,
			"notes":       res.Notes,
		}
	} else {
		evidence.Confidence = "low"
		evidence.Limitations = "PQC group not supported by this engine/runtime"
	}

	fmt.Fprintln(a.Out, "Target:    ", fmt.Sprintf("%s:%d", res.Domain, res.Port))
	fmt.Fprintln(a.Out, "Engine:    ", res.Engine)
	fmt.Fprintln(a.Out, "Group:     ", res.Group)
	fmt.Fprintln(a.Out, "Connected: ", boolStr(res.Connected))
	fmt.Fprintln(a.Out, "Supported: ", boolStr(res.Supported))
	if res.TLSVersion != "" {
		fmt.Fprintln(a.Out, "TLS:       ", res.TLSVersion)
	}
	if res.Details != "" {
		fmt.Fprintln(a.Out, "Details:   ", res.Details)
	}
	for _, n := range res.Notes {
		fmt.Fprintln(a.Out, "Note:      ", n)
	}
	fmt.Fprintln(a.Out, "---\nEvidence: method=", evidence.Method, " confidence=", evidence.Confidence, " target=", evidence.Target, "\n---")
	if res.Error != "" {
		fmt.Fprintln(a.Out, "Error:     ", res.Error)
		return ExitError
	}
	return ExitOK
}
