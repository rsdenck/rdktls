package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/rsdenck/rdktls/internal/prompts"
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
		fmt.Fprintln(a.Out, "Usage: rdktls server configure --type <nginx|apache> [--apply]")
		fmt.Fprintln(a.Out, "  Default is dry-run. --apply requires explicit confirmation and is not performed without authorization.")
		return ExitOK
	}
	fs := commonFlagSet("server configure")
	stype := fs.String("type", "", "Server type: nginx or apache")
	apply := fs.Bool("apply", false, "Apply changes (requires --yes or interactive confirmation)")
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
	fmt.Fprintln(a.Out)
	fmt.Fprintln(a.Out, "Planned action (dry-run):")
	fmt.Fprintln(a.Out, "  - No configuration files will be modified without explicit authorization.")
	fmt.Fprintln(a.Out, "  - Recommended: enable TLS 1.3 and evaluate PQC/hybrid groups supported by your server/OpenSSL build.")
	fmt.Fprintln(a.Out, "  - Recommended: test config syntax and reload only after backup and validation.")
	if !*apply {
		fmt.Fprintln(a.Out, "Status:     dry-run (no changes applied)")
		return ExitOK
	}
	// Apply path - guarded.
	if !info.Detected {
		a.errf("server configure: server not detected\n")
		return ExitUnavailable
	}
	p := prompts.New(a.InOrStdin(), a.Out)
	ok, err := p.ConfirmAction(ctx, "Apply server configuration changes", g.Yes)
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
	// We intentionally do not auto-edit server configs in this MVP; require manual reviewed change.
	fmt.Fprintln(a.Out, "Status:     authorized but automatic config mutation is disabled in this build for safety")
	fmt.Fprintln(a.Out, "Next steps: review docs/server-hardening guidance and apply changes manually with backup/validation")
	return ExitOK
}
