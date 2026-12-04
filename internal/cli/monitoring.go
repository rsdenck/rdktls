package cli

import (
	"flag"
	"fmt"

	"github.com/rsdenck/rdktls/internal/core/monitoring"
)

// runMonitoring dispatches the monitoring subcommands.
func (a *App) runMonitoring(g GlobalOptions, args []string) int {
	if len(args) == 0 {
		a.printMonitoringUsage()
		return ExitOK
	}
	subcmd := args[0]
	subArgs := args[1:]
	switch subcmd {
	case "check":
		return a.runMonitoringCheck(g, subArgs)
	case "drift":
		return a.runMonitoringDrift(g, subArgs)
	case "alert":
		return a.runMonitoringAlert(g, subArgs)
	case "evidence":
		return a.runMonitoringEvidence(g, subArgs)
	case "help", "--help", "-h":
		a.printMonitoringUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.Err, "Unknown monitoring subcommand: %s\n\n", subcmd)
		a.printMonitoringUsage()
		return ExitUsage
	}
}

// runMonitoringCheck manages scheduled checks.
func (a *App) runMonitoringCheck(g GlobalOptions, args []string) int {
	fs := commonFlagSet("monitoring check")
	checkID := fs.String("id", "", "Check ID (optional)")
	name := fs.String("name", "", "Check name (for new check)")
	assetID := fs.String("asset", "", "Asset ID (for new check)")
	checkType := fs.String("type", "", "Check type: certificate, negotiation, policy, configuration")
	interval := fs.String("interval", "", "Check interval: 1h, 24h, 7d")
	enabled := fs.Bool("enabled", true, "Whether the check is enabled")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printMonitoringCheckUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printMonitoringCheckUsage()
		return ExitUsage
	}

	engine := monitoring.NewMonitoringEngine()

	if *name != "" && *assetID != "" && *checkType != "" && *interval != "" {
		ct := monitoring.DriftType(*checkType)
		check := engine.CreateCheck(*name, *assetID, ct, *interval)
		check.Enabled = *enabled
		fmt.Fprintf(a.Out, "Created check: %s (%s)\n", check.Name, check.ID)
		return ExitOK
	}

	if *checkID != "" {
		check, ok := engine.GetCheck(*checkID)
		if !ok {
			fmt.Fprintf(a.Err, "Error: check %s not found\n", *checkID)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", check.Name, check.Status, check.Interval)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Check: %s (%s)\n", check.Name, check.ID)
		fmt.Fprintf(a.Out, "Type:  %s\n", check.CheckType)
		fmt.Fprintf(a.Out, "Asset: %s\n", check.AssetID)
		fmt.Fprintf(a.Out, "Interval: %s\n", check.Interval)
		fmt.Fprintf(a.Out, "Enabled: %v\n", check.Enabled)
		fmt.Fprintf(a.Out, "Status:  %s\n", check.Status)
		fmt.Fprintf(a.Out, "Due:     %v\n", check.IsDue())
		return ExitOK
	}

	// List all checks.
	checks := engine.ListChecks()
	if g.Quiet {
		for _, c := range checks {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", c.ID, c.Name, c.CheckType, c.Status)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Scheduled Checks:")
	for _, c := range checks {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s, enabled=%v)\n", c.ID, c.Name, c.CheckType, c.Interval, c.Enabled)
	}
	return ExitOK
}

// runMonitoringDrift manages drift events.
func (a *App) runMonitoringDrift(g GlobalOptions, args []string) int {
	fs := commonFlagSet("monitoring drift")
	driftID := fs.String("id", "", "Drift event ID (optional)")
	assetID := fs.String("asset", "", "Asset ID (for new drift)")
	driftType := fs.String("type", "", "Drift type: certificate, negotiation, policy, configuration")
	severity := fs.String("severity", "", "Severity: critical, high, medium, low, info")
	description := fs.String("description", "", "Drift description")
	previousValue := fs.String("previous", "", "Previous value")
	currentValue := fs.String("current", "", "Current value")
	resolve := fs.Bool("resolve", false, "Resolve a drift event by ID")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printMonitoringDriftUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printMonitoringDriftUsage()
		return ExitUsage
	}

	engine := monitoring.NewMonitoringEngine()

	if *resolve && *driftID != "" {
		if err := engine.ResolveDrift(*driftID); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(a.Out, "Drift event %s resolved\n", *driftID)
		return ExitOK
	}

	if *assetID != "" && *driftType != "" && *severity != "" && *description != "" {
		dt := monitoring.DriftType(*driftType)
		ds := monitoring.DriftSeverity(*severity)
		event := engine.RecordDrift(*assetID, dt, ds, *description, *previousValue, *currentValue)
		fmt.Fprintf(a.Out, "Drift event recorded: %s (%s)\n", event.Description, event.ID)
		return ExitOK
	}

	// List all drift events.
	events := engine.GetDriftEvents()
	if g.Quiet {
		for _, e := range events {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\t%s\n", e.ID, e.Type, e.Severity, e.Status, e.Description)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Drift Events:")
	for _, e := range events {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s): %s\n", e.ID, e.Type, e.Severity, e.Status, e.Description)
	}
	return ExitOK
}

// runMonitoringAlert manages alerts.
func (a *App) runMonitoringAlert(g GlobalOptions, args []string) int {
	fs := commonFlagSet("monitoring alert")
	alertID := fs.String("id", "", "Alert ID (optional)")
	acknowledge := fs.Bool("acknowledge", false, "Acknowledge an alert by ID")
	resolve := fs.Bool("resolve", false, "Resolve an alert by ID")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printMonitoringAlertUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printMonitoringAlertUsage()
		return ExitUsage
	}

	engine := monitoring.NewMonitoringEngine()

	if *acknowledge && *alertID != "" {
		if err := engine.AcknowledgeAlert(*alertID); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(a.Out, "Alert %s acknowledged\n", *alertID)
		return ExitOK
	}

	if *resolve && *alertID != "" {
		if err := engine.ResolveAlert(*alertID); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(a.Out, "Alert %s resolved\n", *alertID)
		return ExitOK
	}

	// List all alerts.
	alerts := engine.GetAlerts()
	if g.Quiet {
		for _, al := range alerts {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", al.ID, al.Severity, al.Status, al.Title)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Alerts:")
	for _, al := range alerts {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s): %s\n", al.ID, al.Severity, al.Status, al.AssetID, al.Title)
	}
	return ExitOK
}

// runMonitoringEvidence manages historical evidence.
func (a *App) runMonitoringEvidence(g GlobalOptions, args []string) int {
	fs := commonFlagSet("monitoring evidence")
	assetID := fs.String("asset", "", "Asset ID (required for listing evidence)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printMonitoringEvidenceUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printMonitoringEvidenceUsage()
		return ExitUsage
	}

	engine := monitoring.NewMonitoringEngine()

	if *assetID == "" {
		fmt.Fprintln(a.Err, "Error: --asset is required")
		a.printMonitoringEvidenceUsage()
		return ExitUsage
	}

	evidences := engine.GetHistoricalEvidence(*assetID)
	if g.Quiet {
		for _, e := range evidences {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", e.ID, e.Type, e.Timestamp, e.Value)
		}
		return ExitOK
	}

	fmt.Fprintf(a.Out, "Historical Evidence for %s:\n", *assetID)
	for _, e := range evidences {
		fmt.Fprintf(a.Out, "  %s - %s (%s): %s\n", e.ID, e.Type, e.Timestamp, e.Value)
	}
	return ExitOK
}

// printMonitoringUsage displays usage for the monitoring command.
func (a *App) printMonitoringUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls monitoring <subcommand> [options]

Subcommands:
  check      Manage scheduled monitoring checks
  drift      Manage drift events
  alert      Manage alerts
  evidence   View historical evidence

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls monitoring check --name "TLS Check" --asset denck.pro --type negotiation --interval 1h
  rdktls monitoring drift --asset denck.pro --type certificate --severity high --description "Cert expired" --previous 2027-02-23 --current 2026-02-23
  rdktls monitoring alert --id alert-1 --acknowledge
  rdktls monitoring evidence --asset denck.pro
`)
}

// printMonitoringCheckUsage displays usage for monitoring check.
func (a *App) printMonitoringCheckUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls monitoring check [--name <name>] [--asset <id>] [--type <type>] [--interval <interval>] [--enabled <bool>] [--id <id>]

Options:
  --name      Check name (for new check)
  --asset     Asset ID (for new check)
  --type      Check type: certificate, negotiation, policy, configuration
  --interval  Check interval: 1h, 24h, 7d
  --enabled   Whether the check is enabled (default: true)
  --id        Check ID to inspect

Examples:
  rdktls monitoring check --name "TLS Check" --asset denck.pro --type negotiation --interval 1h
  rdktls monitoring check --id <check-id>
`)
}

// printMonitoringDriftUsage displays usage for monitoring drift.
func (a *App) printMonitoringDriftUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls monitoring drift [--id <id>] [--asset <id>] [--type <type>] [--severity <severity>] [--description <desc>] [--previous <value>] [--current <value>] [--resolve]

Options:
  --id          Drift event ID (for resolve)
  --asset       Asset ID (for new drift)
  --type        Drift type: certificate, negotiation, policy, configuration
  --severity    Severity: critical, high, medium, low, info
  --description Drift description
  --previous    Previous value
  --current     Current value
  --resolve     Resolve a drift event by ID

Examples:
  rdktls monitoring drift --asset denck.pro --type certificate --severity high --description "Cert expired" --previous 2027-02-23 --current 2026-02-23
  rdktls monitoring drift --id drift-1 --resolve
`)
}

// printMonitoringAlertUsage displays usage for monitoring alert.
func (a *App) printMonitoringAlertUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls monitoring alert [--id <id>] [--acknowledge] [--resolve]

Options:
  --id          Alert ID (for acknowledge/resolve)
  --acknowledge Acknowledge an alert by ID
  --resolve     Resolve an alert by ID

Examples:
  rdktls monitoring alert --id alert-1 --acknowledge
  rdktls monitoring alert --id alert-1 --resolve
`)
}

// printMonitoringEvidenceUsage displays usage for monitoring evidence.
func (a *App) printMonitoringEvidenceUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls monitoring evidence --asset <id>

Options:
  --asset   Asset ID (required)

Example:
  rdktls monitoring evidence --asset denck.pro
`)
}

// MonitoringEngine is reserved for future direct CLI integration with Phase 10 monitoring engine.
var _ = monitoring.NewMonitoringEngine
