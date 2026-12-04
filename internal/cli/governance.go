package cli

import (
	"flag"
	"fmt"

	"github.com/rsdenck/rdktls/internal/core/governance"
)

// runGovernance dispatches the governance subcommands.
func (a *App) runGovernance(g GlobalOptions, args []string) int {
	if len(args) == 0 {
		a.printGovernanceUsage()
		return ExitOK
	}
	subcmd := args[0]
	subArgs := args[1:]
	switch subcmd {
	case "ownership":
		return a.runGovernanceOwnership(g, subArgs)
	case "lifecycle":
		return a.runGovernanceLifecycle(g, subArgs)
	case "exception":
		return a.runGovernanceException(g, subArgs)
	case "evaluate":
		return a.runGovernanceEvaluate(g, subArgs)
	case "export":
		return a.runGovernanceExport(g, subArgs)
	case "retention":
		return a.runGovernanceRetention(g, subArgs)
	case "audit":
		return a.runGovernanceAudit(g, subArgs)
	case "help", "--help", "-h":
		a.printGovernanceUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.Err, "Unknown governance subcommand: %s\n\n", subcmd)
		a.printGovernanceUsage()
		return ExitUsage
	}
}

// runGovernanceOwnership manages ownership records.
func (a *App) runGovernanceOwnership(g GlobalOptions, args []string) int {
	fs := commonFlagSet("governance ownership")
	id := fs.String("id", "", "Ownership ID (optional)")
	name := fs.String("name", "", "Owner name (for new ownership)")
	owner := fs.String("owner", "", "Owner name (for new ownership)")
	assetID := fs.String("asset", "", "Asset ID (for new ownership)")
	ownerType := fs.String("type", "", "Owner type: individual, team, department, organization")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceUsage()
		return ExitUsage
	}

	manager := governance.NewGovernanceManager()

	if *name != "" && *assetID != "" && *owner != "" && *ownerType != "" {
		ot := governance.OwnershipType(*ownerType)
		o := manager.CreateOwnership(*assetID, *owner, ot)
		fmt.Fprintf(a.Out, "Created ownership: %s (%s)\n", o.Owner, o.ID)
		return ExitOK
	}

	if *id != "" {
		o, ok := manager.GetOwnership(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: ownership %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", o.Owner, o.AssetID, o.OwnerType)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Ownership: %s (%s)\n", o.Owner, o.ID)
		fmt.Fprintf(a.Out, "Asset:     %s\n", o.AssetID)
		fmt.Fprintf(a.Out, "Owner Type: %s\n", o.OwnerType)
		fmt.Fprintf(a.Out, "Contact:   %s\n", o.Contact)
		fmt.Fprintf(a.Out, "Responsibility: %s\n", o.Responsibility)
		fmt.Fprintf(a.Out, "Assigned At: %s\n", o.AssignedAt)
		fmt.Fprintf(a.Out, "Reviewed At: %s\n", o.ReviewedAt)
		return ExitOK
	}

	// List all ownerships.
	ownerships := manager.ListOwnerships()
	if g.Quiet {
		for _, o := range ownerships {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", o.ID, o.Owner, o.AssetID, o.OwnerType)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Ownerships:")
	for _, o := range ownerships {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s)\n", o.ID, o.Owner, o.AssetID, o.OwnerType)
	}
	return ExitOK
}

// runGovernanceLifecycle manages finding lifecycles.
func (a *App) runGovernanceLifecycle(g GlobalOptions, args []string) int {
	fs := commonFlagSet("governance lifecycle")
	id := fs.String("id", "", "Lifecycle ID (optional)")
	findingID := fs.String("finding", "", "Finding ID (for new lifecycle)")
	assetID := fs.String("asset", "", "Asset ID (for new lifecycle)")
	status := fs.String("status", "", "Lifecycle status: new, reviewed, acknowledged, in_progress, resolved, closed, reopened, false_positive")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceLifecycleUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceLifecycleUsage()
		return ExitUsage
	}

	manager := governance.NewGovernanceManager()

	if *findingID != "" && *assetID != "" && *status != "" {
		ls := governance.FindingLifecycleStatus(*status)
		l := manager.CreateLifecycle(*findingID, *assetID, ls)
		fmt.Fprintf(a.Out, "Created lifecycle: %s (%s)\n", l.Status, l.ID)
		return ExitOK
	}

	if *id != "" {
		l, ok := manager.GetLifecycle(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: lifecycle %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", l.FindingID, l.Status, l.AssetID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Lifecycle: %s (%s)\n", l.FindingID, l.ID)
		fmt.Fprintf(a.Out, "Asset:     %s\n", l.AssetID)
		fmt.Fprintf(a.Out, "Status:    %s\n", l.Status)
		fmt.Fprintf(a.Out, "Owner:     %s\n", l.Owner)
		fmt.Fprintf(a.Out, "Assigned At: %s\n", l.AssignedAt)
		fmt.Fprintf(a.Out, "Updated At:  %s\n", l.UpdatedAt)
		if l.ResolvedAt != "" {
			fmt.Fprintf(a.Out, "Resolved At: %s\n", l.ResolvedAt)
		}
		if l.ClosedAt != "" {
			fmt.Fprintf(a.Out, "Closed At:   %s\n", l.ClosedAt)
		}
		if len(l.Notes) > 0 {
			fmt.Fprintf(a.Out, "Notes:\n")
			for _, n := range l.Notes {
				fmt.Fprintf(a.Out, "  - %s\n", n)
			}
		}
		return ExitOK
	}

	// List all lifecycles.
	fmt.Fprintln(a.Out, "Use --id to inspect a specific lifecycle.")
	return ExitOK
}

// runGovernanceException manages exceptions.
func (a *App) runGovernanceException(g GlobalOptions, args []string) int {
	fs := commonFlagSet("governance exception")
	id := fs.String("id", "", "Exception ID (optional)")
	assetID := fs.String("asset", "", "Asset ID (for new exception)")
	ruleID := fs.String("rule", "", "Rule ID (for new exception)")
	exceptionType := fs.String("type", "", "Exception type: temporary, permanent, conditional")
	reason := fs.String("reason", "", "Exception reason")
	approvedBy := fs.String("approved-by", "", "Approved by")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceExceptionUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceExceptionUsage()
		return ExitUsage
	}

	manager := governance.NewGovernanceManager()

	if *assetID != "" && *ruleID != "" && *exceptionType != "" && *reason != "" && *approvedBy != "" {
		et := governance.ExceptionType(*exceptionType)
		e := manager.CreateException(*assetID, *ruleID, et, *reason, *approvedBy)
		fmt.Fprintf(a.Out, "Created exception: %s (%s)\n", e.Reason, e.ID)
		return ExitOK
	}

	if *id != "" {
		e, ok := manager.GetException(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: exception %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", e.RuleID, e.Status, e.AssetID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Exception: %s (%s)\n", e.Reason, e.ID)
		fmt.Fprintf(a.Out, "Asset:     %s\n", e.AssetID)
		fmt.Fprintf(a.Out, "Rule:      %s\n", e.RuleID)
		fmt.Fprintf(a.Out, "Type:      %s\n", e.Type)
		fmt.Fprintf(a.Out, "Status:    %s\n", e.Status)
		fmt.Fprintf(a.Out, "Approved By: %s\n", e.ApprovedBy)
		fmt.Fprintf(a.Out, "Approved At: %s\n", e.ApprovedAt)
		if e.ExpiresAt != "" {
			fmt.Fprintf(a.Out, "Expires At: %s\n", e.ExpiresAt)
		}
		return ExitOK
	}

	// List all exceptions.
	exceptions := manager.ListExceptions()
	if g.Quiet {
		for _, e := range exceptions {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", e.ID, e.RuleID, e.Status, e.AssetID)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Exceptions:")
	for _, e := range exceptions {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s): %s\n", e.ID, e.RuleID, e.Type, e.Status, e.Reason)
	}
	return ExitOK
}

// runGovernanceEvaluate manages compliance evaluations.
func (a *App) runGovernanceEvaluate(g GlobalOptions, args []string) int {
	fs := commonFlagSet("governance evaluate")
	id := fs.String("id", "", "Evaluation ID (optional)")
	assetID := fs.String("asset", "", "Asset ID (for new evaluation)")
	policyID := fs.String("policy", "", "Policy ID (for new evaluation)")
	status := fs.String("status", "", "Compliance status: compliant, non_compliant, partially_compliant, unknown")
	score := fs.Int("score", 0, "Compliance score (0-100)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceEvaluateUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceEvaluateUsage()
		return ExitUsage
	}

	manager := governance.NewGovernanceManager()

	if *assetID != "" && *policyID != "" && *status != "" {
		cs := governance.ComplianceStatus(*status)
		e := manager.CreateEvaluation(*assetID, *policyID, cs, *score)
		fmt.Fprintf(a.Out, "Created evaluation: %s (%s)\n", e.Status, e.ID)
		return ExitOK
	}

	if *id != "" {
		e, ok := manager.GetEvaluation(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: evaluation %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", e.PolicyID, e.Status, e.AssetID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Evaluation: %s (%s)\n", e.PolicyID, e.ID)
		fmt.Fprintf(a.Out, "Asset:      %s\n", e.AssetID)
		fmt.Fprintf(a.Out, "Status:     %s\n", e.Status)
		fmt.Fprintf(a.Out, "Score:      %d\n", e.Score)
		fmt.Fprintf(a.Out, "Evaluated At: %s\n", e.EvaluatedAt)
		return ExitOK
	}

	// List all evaluations.
	evaluations := manager.ListEvaluations()
	if g.Quiet {
		for _, e := range evaluations {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%d\n", e.ID, e.PolicyID, e.Status, e.Score)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Compliance Evaluations:")
	for _, e := range evaluations {
		fmt.Fprintf(a.Out, "  %s - %s (%s, score: %d)\n", e.ID, e.PolicyID, e.Status, e.Score)
	}
	return ExitOK
}

// runGovernanceExport manages evidence exports.
func (a *App) runGovernanceExport(g GlobalOptions, args []string) int {
	fs := commonFlagSet("governance export")
	id := fs.String("id", "", "Export ID (optional)")
	assetID := fs.String("asset", "", "Asset ID (for new export)")
	format := fs.String("format", "", "Export format: json, csv, pdf")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceExportUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceExportUsage()
		return ExitUsage
	}

	manager := governance.NewGovernanceManager()

	if *assetID != "" && *format != "" {
		ef := governance.EvidenceExportFormat(*format)
		exp := manager.CreateExport(*assetID, ef)
		fmt.Fprintf(a.Out, "Created export: %s (%s)\n", exp.Format, exp.ID)
		return ExitOK
	}

	if *id != "" {
		exp, ok := manager.GetExport(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: export %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", exp.Format, exp.Status, exp.AssetID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Export: %s (%s)\n", exp.Format, exp.ID)
		fmt.Fprintf(a.Out, "Asset:  %s\n", exp.AssetID)
		fmt.Fprintf(a.Out, "Status: %s\n", exp.Status)
		fmt.Fprintf(a.Out, "Created At: %s\n", exp.CreatedAt)
		if exp.CompletedAt != "" {
			fmt.Fprintf(a.Out, "Completed At: %s\n", exp.CompletedAt)
		}
		if exp.DownloadURL != "" {
			fmt.Fprintf(a.Out, "Download URL: %s\n", exp.DownloadURL)
		}
		return ExitOK
	}

	// List all exports.
	fmt.Fprintln(a.Out, "Use --id to inspect a specific export.")
	return ExitOK
}

// runGovernanceRetention manages retention policies.
func (a *App) runGovernanceRetention(g GlobalOptions, args []string) int {
	fs := commonFlagSet("governance retention")
	id := fs.String("id", "", "Retention policy ID (optional)")
	name := fs.String("name", "", "Policy name (for new policy)")
	dataType := fs.String("type", "", "Data type (for new policy)")
	retentionPeriod := fs.String("period", "", "Retention period: 1y, 6m, 30d")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceRetentionUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceRetentionUsage()
		return ExitUsage
	}

	manager := governance.NewGovernanceManager()

	if *name != "" && *dataType != "" && *retentionPeriod != "" {
		p := manager.CreateRetentionPolicy(*name, *dataType, *retentionPeriod)
		fmt.Fprintf(a.Out, "Created retention policy: %s (%s)\n", p.Name, p.ID)
		return ExitOK
	}

	if *id != "" {
		p, ok := manager.GetRetentionPolicy(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: retention policy %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", p.Name, p.DataType, p.RetentionPeriod)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Retention Policy: %s (%s)\n", p.Name, p.ID)
		fmt.Fprintf(a.Out, "Data Type:    %s\n", p.DataType)
		fmt.Fprintf(a.Out, "Retention Period: %s\n", p.RetentionPeriod)
		fmt.Fprintf(a.Out, "Enabled:      %v\n", p.Enabled)
		fmt.Fprintf(a.Out, "Created At:   %s\n", p.CreatedAt)
		return ExitOK
	}

	// List all retention policies.
	policies := manager.ListRetentionPolicies()
	if g.Quiet {
		for _, p := range policies {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", p.ID, p.Name, p.DataType, p.RetentionPeriod)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Retention Policies:")
	for _, p := range policies {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s)\n", p.ID, p.Name, p.DataType, p.RetentionPeriod)
	}
	return ExitOK
}

// runGovernanceAudit manages audit trail entries.
func (a *App) runGovernanceAudit(g GlobalOptions, args []string) int {
	fs := commonFlagSet("governance audit")
	assetID := fs.String("asset", "", "Asset ID (for asset-specific audit trail)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceAuditUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceAuditUsage()
		return ExitUsage
	}

	manager := governance.NewGovernanceManager()

	if *assetID != "" {
		entries := manager.GetAssetAuditTrail(*assetID)
		if g.Quiet {
			for _, e := range entries {
				fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", e.ID, e.Action, e.Actor, e.Description)
			}
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Audit Trail for %s:\n", *assetID)
		for _, e := range entries {
			fmt.Fprintf(a.Out, "  %s - %s (%s): %s\n", e.ID, e.Action, e.Actor, e.Description)
		}
		return ExitOK
	}

	// List all audit trail entries.
	entries := manager.GetAuditTrail()
	if g.Quiet {
		for _, e := range entries {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\t%s\n", e.ID, e.AssetID, e.Action, e.Actor, e.Description)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Audit Trail:")
	for _, e := range entries {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s): %s\n", e.ID, e.AssetID, e.Action, e.Actor, e.Description)
	}
	return ExitOK
}

// printGovernanceUsage displays usage for the governance command.
func (a *App) printGovernanceUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls governance <subcommand> [options]

Subcommands:
  ownership   Manage asset ownership records
  lifecycle   Manage finding lifecycle records
  exception   Manage policy exceptions
  evaluate    Manage compliance evaluations
  export      Manage evidence exports
  retention   Manage retention policies
  audit       Manage audit trail entries

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls governance ownership --name "John Doe" --asset denck.pro --type team
  rdktls governance lifecycle --finding finding-1 --asset denck.pro --status new
  rdktls governance exception --asset denck.pro --rule rule-1 --type temporary --reason "Legacy system" --approved-by admin
  rdktls governance evaluate --asset denck.pro --policy policy-1 --status compliant --score 100
  rdktls governance export --asset denck.pro --format json
  rdktls governance retention --name "Certificate Logs" --type "Certificate Logs" --period 1y
  rdktls governance audit --asset denck.pro
`)
}

// printGovernanceLifecycleUsage displays usage for governance lifecycle.
func (a *App) printGovernanceLifecycleUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls governance lifecycle [--id <id>] [--finding <id>] [--asset <id>] [--status <status>] [--note <note>]

Options:
  --id      Lifecycle ID (for inspection)
  --finding Finding ID (for new lifecycle)
  --asset   Asset ID (for new lifecycle)
  --status  Lifecycle status: new, reviewed, acknowledged, in_progress, resolved, closed, reopened, false_positive
  --note    Lifecycle note (for status update)

Examples:
  rdktls governance lifecycle --finding finding-1 --asset denck.pro --status new
  rdktls governance lifecycle --id <lifecycle-id> --status resolved --note "Remediated"
`)
}

// printGovernanceExceptionUsage displays usage for governance exception.
func (a *App) printGovernanceExceptionUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls governance exception [--id <id>] [--asset <id>] [--rule <id>] [--type <type>] [--reason <reason>] [--approved-by <name>]

Options:
  --id          Exception ID (for inspection)
  --asset       Asset ID (for new exception)
  --rule        Rule ID (for new exception)
  --type        Exception type: temporary, permanent, conditional
  --reason      Exception reason
  --approved-by Approved by name

Examples:
  rdktls governance exception --asset denck.pro --rule rule-1 --type temporary --reason "Legacy system" --approved-by admin
  rdktls governance exception --id <exception-id>
`)
}

// printGovernanceEvaluateUsage displays usage for governance evaluate.
func (a *App) printGovernanceEvaluateUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls governance evaluate [--id <id>] [--asset <id>] [--policy <id>] [--status <status>] [--score <score>]

Options:
  --id      Evaluation ID (for inspection)
  --asset   Asset ID (for new evaluation)
  --policy  Policy ID (for new evaluation)
  --status  Compliance status: compliant, non_compliant, partially_compliant, unknown
  --score   Compliance score (0-100)

Examples:
  rdktls governance evaluate --asset denck.pro --policy policy-1 --status compliant --score 100
  rdktls governance evaluate --id <evaluation-id>
`)
}

// printGovernanceExportUsage displays usage for governance export.
func (a *App) printGovernanceExportUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls governance export [--id <id>] [--asset <id>] [--format <format>]

Options:
  --id      Export ID (for inspection)
  --asset   Asset ID (for new export)
  --format  Export format: json, csv, pdf

Examples:
  rdktls governance export --asset denck.pro --format json
  rdktls governance export --id <export-id>
`)
}

// printGovernanceRetentionUsage displays usage for governance retention.
func (a *App) printGovernanceRetentionUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls governance retention [--id <id>] [--name <name>] [--type <type>] [--period <period>]

Options:
  --id      Retention policy ID (for inspection)
  --name    Policy name (for new policy)
  --type    Data type (for new policy)
  --period  Retention period: 1y, 6m, 30d

Examples:
  rdktls governance retention --name "Certificate Logs" --type "Certificate Logs" --period 1y
  rdktls governance retention --id <retention-policy-id>
`)
}

// printGovernanceAuditUsage displays usage for governance audit.
func (a *App) printGovernanceAuditUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls governance audit [--asset <id>]

Options:
  --asset   Asset ID (for asset-specific audit trail)

Example:
  rdktls governance audit --asset denck.pro
`)
}

// GovernanceManager is reserved for future direct CLI integration with Phase 11 governance engine.
var _ = governance.NewGovernanceManager
