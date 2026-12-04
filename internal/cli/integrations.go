package cli

import (
	"encoding/json"
	"flag"
	"fmt"

	"github.com/rsdenck/rdktls/internal/core/remediation"
	"github.com/rsdenck/rdktls/internal/integrations"
	"github.com/rsdenck/rdktls/internal/integrations/cloudflare"
	"github.com/rsdenck/rdktls/internal/integrations/envoy"
	"github.com/rsdenck/rdktls/internal/integrations/haproxy"
	"github.com/rsdenck/rdktls/internal/integrations/kubernetes"
)

// runIntegrations dispatches the integrations subcommands.
func (a *App) runIntegrations(g GlobalOptions, args []string) int {
	if len(args) == 0 {
		a.printIntegrationsUsage()
		return ExitOK
	}
	subcmd := args[0]
	subArgs := args[1:]
	switch subcmd {
	case "list":
		return a.runIntegrationsList(g, subArgs)
	case "assess":
		return a.runIntegrationsAssess(g, subArgs)
	case "detect":
		return a.runIntegrationsDetect(g, subArgs)
	case "help", "--help", "-h":
		a.printIntegrationsUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.Err, "Unknown integrations subcommand: %s\n\n", subcmd)
		a.printIntegrationsUsage()
		return ExitUsage
	}
}

// runIntegrationsList lists all registered integration types.
func (a *App) runIntegrationsList(g GlobalOptions, args []string) int {
	fs := commonFlagSet("integrations list")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printIntegrationsListUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printIntegrationsListUsage()
		return ExitUsage
	}

	reg := integrations.NewRegistry()
	reg.Register(haproxy.NewAssessor())
	reg.Register(envoy.NewAssessor())
	reg.Register(kubernetes.NewAssessor())
	reg.Register(cloudflare.NewAssessor())

	types := reg.List()
	if g.Quiet {
		for _, t := range types {
			fmt.Fprintln(a.Out, t)
		}
		return ExitOK
	}

	if *format == "json" {
		out, err := json.MarshalIndent(types, "", "  ")
		if err != nil {
			fmt.Fprintf(a.Err, "Error marshaling: %v\n", err)
			return ExitError
		}
		fmt.Fprintln(a.Out, string(out))
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Registered integrations:")
	for _, t := range types {
		fmt.Fprintln(a.Out, "  -", t)
	}
	return ExitOK
}

// runIntegrationsAssess assesses integrations.
func (a *App) runIntegrationsAssess(g GlobalOptions, args []string) int {
	fs := commonFlagSet("integrations assess")
	integrationType := fs.String("type", "", "Integration type to assess (haproxy, envoy, kubernetes, cloudflare)")
	format := fs.String("format", "text", "Output format: text or json")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printIntegrationsAssessUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printIntegrationsAssessUsage()
		return ExitUsage
	}

	reg := integrations.NewRegistry()
	reg.Register(haproxy.NewAssessor())
	reg.Register(envoy.NewAssessor())
	reg.Register(kubernetes.NewAssessor())
	reg.Register(cloudflare.NewAssessor())

	var results map[integrations.IntegrationType]*integrations.AssessmentResult

	if *integrationType != "" {
		t := integrations.IntegrationType(*integrationType)
		assessor := reg.Get(t)
		if assessor == nil {
			fmt.Fprintf(a.Err, "Error: unknown integration type %q\n", *integrationType)
			return ExitUsage
		}
		result, err := assessor.Assess()
		if err != nil {
			fmt.Fprintf(a.Err, "Error assessing %s: %v\n", *integrationType, err)
			return ExitError
		}
		results = map[integrations.IntegrationType]*integrations.AssessmentResult{t: result}
	} else {
		results = reg.AssessAll()
	}

	if g.Quiet {
		for t, r := range results {
			status := "clean"
			if !r.IsClean() {
				status = "issues"
			}
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", t, r.Status, status)
		}
		return ExitOK
	}

	if *format == "json" {
		out, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			fmt.Fprintf(a.Err, "Error marshaling: %v\n", err)
			return ExitError
		}
		fmt.Fprintln(a.Out, string(out))
		return ExitOK
	}

	// Text output.
	allClean := true
	for t, r := range results {
		fmt.Fprintf(a.Out, "\n=== %s ===\n", t)
		fmt.Fprintf(a.Out, "Status: %s\n", r.Status)
		if r.Error != "" {
			fmt.Fprintf(a.Out, "Error: %s\n", r.Error)
		}
		if len(r.Details) > 0 {
			fmt.Fprintf(a.Out, "Details:\n")
			for k, v := range r.Details {
				fmt.Fprintf(a.Out, "  %s: %v\n", k, v)
			}
		}
		if len(r.Findings) > 0 {
			fmt.Fprintf(a.Out, "Findings (%d):\n", len(r.Findings))
			for _, f := range r.Findings {
				fmt.Fprintf(a.Out, "  [%s] %s: %s (resource: %s)\n",
					f.Severity, f.Type, f.Description, f.Resource)
			}
		} else {
			fmt.Fprintf(a.Out, "Findings: none\n")
		}
		if !r.IsClean() {
			allClean = false
		}
	}

	fmt.Fprintf(a.Out, "\nOverall: ")
	if allClean {
		fmt.Fprintln(a.Out, "All integrations are clean (no critical or high findings)")
	} else {
		fmt.Fprintln(a.Out, "Some integrations have findings - review details above")
		return ExitError
	}
	return ExitOK
}

// runIntegrationsDetect detects available integrations.
func (a *App) runIntegrationsDetect(g GlobalOptions, args []string) int {
	reg := integrations.NewRegistry()
	reg.Register(haproxy.NewAssessor())
	reg.Register(envoy.NewAssessor())
	reg.Register(kubernetes.NewAssessor())
	reg.Register(cloudflare.NewAssessor())

	fmt.Fprintln(a.Out, "Integration detection results:")
	fmt.Fprintln(a.Out)

	allAvailable := []integrations.IntegrationType{}
	for _, t := range reg.List() {
		assessor := reg.Get(t)
		available, err := assessor.IsAvailable()
		if err != nil {
			fmt.Fprintf(a.Out, "  %s: error - %v\n", t, err)
			continue
		}
		if available {
			fmt.Fprintf(a.Out, "  %s: available\n", t)
			allAvailable = append(allAvailable, t)
		} else {
			fmt.Fprintf(a.Out, "  %s: not available\n", t)
		}
	}

	if g.Quiet {
		for _, t := range allAvailable {
			fmt.Fprintln(a.Out, t)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out)
	fmt.Fprintf(a.Out, "Total available: %d of %d\n", len(allAvailable), len(reg.List()))
	if len(allAvailable) == 0 {
		fmt.Fprintln(a.Out, "No integrations are currently available in this environment")
	}
	return ExitOK
}

// printIntegrationsUsage displays usage for the integrations command.
func (a *App) printIntegrationsUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls integrations <subcommand> [options]

Subcommands:
  list      List registered integration types
  assess    Assess integrations for TLS/PQC readiness
  detect    Detect available integrations in this environment

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls integrations list
  rdktls integrations list --format json
  rdktls integrations assess --type haproxy
  rdktls integrations assess --format json
  rdktls integrations detect
`)
}

// printIntegrationsListUsage displays usage for integrations list.
func (a *App) printIntegrationsListUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls integrations list [--format text|json]

Options:
  --format  Output format: text or json (default: text)

Examples:
  rdktls integrations list
  rdktls integrations list --format json
`)
}

// printIntegrationsAssessUsage displays usage for integrations assess.
func (a *App) printIntegrationsAssessUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls integrations assess [--type <type>] [--format text|json]

Options:
  --type    Integration type to assess (haproxy, envoy, kubernetes, cloudflare)
  --format  Output format: text or json (default: text)

Examples:
  rdktls integrations assess
  rdktls integrations assess --type haproxy --format json
`)
}

// RemediationEngine is reserved for future integration with Phase 6 remediation.
var _ = remediation.NewEngine
