package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/rsdenck/rdktls/internal/prompts"
	"github.com/rsdenck/rdktls/internal/security"
	"github.com/rsdenck/rdktls/internal/servers"
)

func (a *App) runServer(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) || len(args) == 0 {
		fmt.Fprintln(a.Out, "Usage: rdktls server <detect|inspect|configure> [options]")
		fmt.Fprintln(a.Out, "  detect                Detect NGINX/Apache")
		fmt.Fprintln(a.Out, "  inspect --type <name> Inspect server TLS/PQC hints (read-only)")
		fmt.Fprintln(a.Out, "  configure --type <name> [--apply]  Configure server (requires explicit authorization)")
		if len(args) == 0 && !g.Help {
			return ExitUsage
		}
		return ExitOK
	}
	sub := args[0]
	subArgs := args[1:]
	switch sub {
	case "detect":
		return a.runServerDetect(ctx, g, subArgs)
	case "inspect":
		return a.runServerInspect(ctx, g, subArgs)
	case "configure":
		return a.runServerConfigure(ctx, g, subArgs)
	default:
		a.errf("server: unknown subcommand %q\n", sub)
		return ExitUsage
	}
}

func (a *App) runServerDetect(ctx context.Context, g GlobalOptions, args []string) int {
	if hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls server detect")
		return ExitOK
	}
	a.infof(g, "Detecting web servers...\n\n")
	for _, info := range servers.DetectAll(ctx) {
		fmt.Fprintln(a.Out, "Type:      ", info.Type)
		fmt.Fprintln(a.Out, "Detected:  ", boolStr(info.Detected))
		if info.Version != "" {
			fmt.Fprintln(a.Out, "Version:   ", info.Version)
		}
		if info.Binary != "" {
			fmt.Fprintln(a.Out, "Binary:    ", info.Binary)
		}
		if info.ConfigPath != "" {
			fmt.Fprintln(a.Out, "Config:    ", info.ConfigPath)
		}
		for _, n := range info.Notes {
			fmt.Fprintln(a.Out, "Note:      ", n)
		}
		fmt.Fprintln(a.Out)
	}
	return ExitOK
}

func managedSnippet(serverType string) (string, string) {
	switch strings.ToLower(serverType) {
	case "nginx":
		return `# rdktls managed snippet (review before use)
# Enable modern TLS protocols; adjust ciphers/groups based on your OpenSSL/NGINX build.
ssl_protocols TLSv1.2 TLSv1.3;
# Example hybrid PQC group (requires compatible OpenSSL/NGINX build):
# ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
ssl_prefer_server_ciphers off;
`, "/etc/nginx/conf.d/rdktls-pqc.conf"
	case "apache", "httpd", "apache2":
		return `# rdktls managed snippet (review before use)
# Enable modern TLS protocols; adjust based on your OpenSSL/Apache build.
SSLProtocol -all +TLSv1.2 +TLSv1.3
# Example hybrid PQC group (requires compatible OpenSSL/Apache build):
# SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
SSLHonorCipherOrder off
`, "/etc/httpd/conf.d/rdktls-pqc.conf"
	default:
		return "# rdktls: unsupported server type\n", ""
	}
}

func (a *App) runServerInspect(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls server inspect --type <nginx|apache>")
		return ExitOK
	}
	fs := commonFlagSet("server inspect")
	stype := fs.String("type", "", "Server type: nginx or apache")
	if err := fs.Parse(args); err != nil {
		a.errf("server inspect: %v\n", err)
		return ExitUsage
	}
	if *stype == "" {
		a.errf("server inspect: --type is required\n")
		return ExitUsage
	}
	info, hints, err := servers.Inspect(ctx, *stype)
	if err != nil {
		a.errf("server inspect: %v\n", err)
		return ExitUsage
	}
	fmt.Fprintln(a.Out, "Type:      ", info.Type)
	fmt.Fprintln(a.Out, "Detected:  ", boolStr(info.Detected))
	if info.Version != "" {
		fmt.Fprintln(a.Out, "Version:   ", info.Version)
	}
	if info.ConfigPath != "" {
		fmt.Fprintln(a.Out, "Config:    ", info.ConfigPath)
	}
	for _, h := range hints {
		fmt.Fprintln(a.Out, "Hint:      ", h)
	}
	return ExitOK
}

func (a *App) runServerConfigure(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) {
		fmt.Fprintln(a.Out, "Usage: rdktls server configure --type <nginx|apache> [--apply] [--output <path>]")
		fmt.Fprintln(a.Out, "  Default is dry-run. --apply writes a managed snippet only to --output after explicit confirmation.")
		return ExitOK
	}
	fs := commonFlagSet("server configure")
	stype := fs.String("type", "", "Server type: nginx or apache")
	apply := fs.Bool("apply", false, "Apply changes (requires explicit confirmation)")
	output := fs.String("output", "", "Output path for managed config snippet (required with --apply)")
	if err := fs.Parse(args); err != nil {
		a.errf("server configure: %v\n", err)
		return ExitUsage
	}
	if *stype == "" {
		a.errf("server configure: --type is required\n")
		return ExitUsage
	}
	t := strings.ToLower(*stype)
	if t != "nginx" && t != "apache" && t != "httpd" && t != "apache2" {
		a.errf("server configure: unsupported type %q\n", *stype)
		return ExitUsage
	}
	info, hints, err := servers.Inspect(ctx, t)
	if err != nil {
		a.errf("server configure: %v\n", err)
		return ExitError
	}
	fmt.Fprintln(a.Out, "Type:      ", info.Type)
	fmt.Fprintln(a.Out, "Detected:  ", boolStr(info.Detected))
	if info.ConfigPath != "" {
		fmt.Fprintln(a.Out, "Config:    ", info.ConfigPath)
	}
	for _, h := range hints {
		fmt.Fprintln(a.Out, "Hint:      ", h)
	}
	snippet, snippetPathHint := managedSnippet(info.Type)
	fmt.Fprintln(a.Out)
	if *apply {
		fmt.Fprintln(a.Out, "Planned action (apply requested):")
	} else {
		fmt.Fprintln(a.Out, "Planned action (dry-run):")
	}
	fmt.Fprintln(a.Out, "  - No existing server config will be modified automatically.")
	fmt.Fprintln(a.Out, "  - A managed TLS/PQC-readiness snippet can be written only to an explicit --output path.")
	fmt.Fprintln(a.Out, "  - Recommended include path hint:", snippetPathHint)
	fmt.Fprintln(a.Out, "  - Validate server config and reload only after review/backup.")
	fmt.Fprintln(a.Out, "Snippet:")
	fmt.Fprintln(a.Out, snippet)
	if !*apply {
		fmt.Fprintln(a.Out, "Status:     dry-run (no changes applied)")
		return ExitOK
	}
	if strings.TrimSpace(*output) == "" {
		a.errf("server configure: --output is required with --apply\n")
		return ExitUsage
	}
	outPath, err := security.ValidateOutputPath(*output)
	if err != nil {
		a.errf("server configure: %v\n", err)
		return ExitUsage
	}
	p := prompts.New(a.InOrStdin(), a.Out)
	ok, err := p.ConfirmAction(ctx, fmt.Sprintf("Write managed snippet to %s", outPath), g.Yes)
	if err != nil {
		if isCanceled(err) {
			a.errf("server configure: canceled\n")
			return ExitCanceled
		}
		a.errf("server configure: %v\n", err)
		return ExitError
	}
	if !ok {
		fmt.Fprintln(a.Out, "Status:     not authorized - no changes applied")
		return ExitOK
	}
	if err := security.WriteFileAtomicWithBackup(outPath, []byte(snippet), 0o644); err != nil {
		a.errf("server configure: write failed: %v\n", err)
		return ExitError
	}
	fmt.Fprintln(a.Out, "Status:     managed snippet written")
	fmt.Fprintln(a.Out, "Output:     ", outPath)
	fmt.Fprintln(a.Out, "Next:       review snippet, include it explicitly, validate config, then reload server")
	return ExitOK
}
