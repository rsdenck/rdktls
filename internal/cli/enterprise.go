package cli

import (
	"flag"
	"fmt"

	"github.com/rsdenck/rdktls/internal/core/enterprise"
)

// runEnterprise dispatches the enterprise subcommands.
func (a *App) runEnterprise(g GlobalOptions, args []string) int {
	if len(args) == 0 {
		a.printEnterpriseUsage()
		return ExitOK
	}
	subcmd := args[0]
	subArgs := args[1:]
	switch subcmd {
	case "user":
		return a.runEnterpriseUser(g, subArgs)
	case "policy":
		return a.runEnterprisePolicy(g, subArgs)
	case "inventory":
		return a.runEnterpriseInventory(g, subArgs)
	case "agent":
		return a.runEnterpriseAgent(g, subArgs)
	case "alert":
		return a.runEnterpriseAlert(g, subArgs)
	case "help", "--help", "-h":
		a.printEnterpriseUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.Err, "Unknown enterprise subcommand: %s\n\n", subcmd)
		a.printEnterpriseUsage()
		return ExitUsage
	}
}

// runEnterpriseUser manages enterprise users.
func (a *App) runEnterpriseUser(g GlobalOptions, args []string) int {
	fs := commonFlagSet("enterprise user")
	id := fs.String("id", "", "User ID (optional)")
	username := fs.String("name", "", "Username (for new user)")
	email := fs.String("email", "", "Email (for new user)")
	role := fs.String("role", "", "Role: admin, operator, auditor, viewer")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printEnterpriseUserUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printEnterpriseUserUsage()
		return ExitUsage
	}

	manager := enterprise.NewEnterpriseManager()

	if *username != "" && *email != "" && *role != "" {
		r := enterprise.Role(*role)
		u := manager.CreateUser(*username, *email, r)
		fmt.Fprintf(a.Out, "Created user: %s (%s)\n", u.Username, u.ID)
		return ExitOK
	}

	if *id != "" {
		u, ok := manager.GetUser(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: user %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", u.Username, u.Role, u.ID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "User: %s (%s)\n", u.Username, u.ID)
		fmt.Fprintf(a.Out, "Email: %s\n", u.Email)
		fmt.Fprintf(a.Out, "Role: %s\n", u.Role)
		fmt.Fprintf(a.Out, "Enabled: %v\n", u.Enabled)
		fmt.Fprintf(a.Out, "Created At: %s\n", u.CreatedAt)
		return ExitOK
	}

	// List all users.
	users := manager.ListUsers()
	if g.Quiet {
		for _, u := range users {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", u.ID, u.Username, u.Email, u.Role)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Users:")
	for _, u := range users {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s)\n", u.ID, u.Username, u.Email, u.Role)
	}
	return ExitOK
}

// runEnterprisePolicy manages centralized policies.
func (a *App) runEnterprisePolicy(g GlobalOptions, args []string) int {
	fs := commonFlagSet("enterprise policy")
	id := fs.String("id", "", "Policy ID (optional)")
	name := fs.String("name", "", "Policy name (for new policy)")
	description := fs.String("description", "", "Policy description (for new policy)")
	content := fs.String("content", "", "Policy content (for new policy)")
	owner := fs.String("owner", "", "Policy owner (for new policy)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernancePolicyUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernancePolicyUsage()
		return ExitUsage
	}

	manager := enterprise.NewEnterpriseManager()

	if *name != "" && *description != "" && *content != "" && *owner != "" {
		p := manager.CreatePolicy(*name, *description, *content, *owner)
		fmt.Fprintf(a.Out, "Created policy: %s (%s)\n", p.Name, p.ID)
		return ExitOK
	}

	if *id != "" {
		p, ok := manager.GetPolicy(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: policy %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", p.Name, p.Status, p.ID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Policy: %s (%s)\n", p.Name, p.ID)
		fmt.Fprintf(a.Out, "Description: %s\n", p.Description)
		fmt.Fprintf(a.Out, "Content: %s\n", p.PolicyContent)
		fmt.Fprintf(a.Out, "Version: %s\n", p.Version)
		fmt.Fprintf(a.Out, "Enabled: %v\n", p.Enabled)
		fmt.Fprintf(a.Out, "Owner: %s\n", p.Owner)
		fmt.Fprintf(a.Out, "Created At: %s\n", p.CreatedAt)
		fmt.Fprintf(a.Out, "Updated At: %s\n", p.UpdatedAt)
		return ExitOK
	}

	// List all policies.
	policies := manager.ListPolicies()
	if g.Quiet {
		for _, p := range policies {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", p.ID, p.Name, p.Status, p.Version)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Policies:")
	for _, p := range policies {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s)\n", p.ID, p.Name, p.Status, p.Version)
	}
	return ExitOK
}

// runEnterpriseInventory manages centralized inventory.
func (a *App) runEnterpriseInventory(g GlobalOptions, args []string) int {
	fs := commonFlagSet("enterprise inventory")
	id := fs.String("id", "", "Inventory ID (optional)")
	assetID := fs.String("asset", "", "Asset ID (for new inventory)")
	name := fs.String("name", "", "Inventory name (for new inventory)")
	assetType := fs.String("type", "", "Asset type (for new inventory)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceInventoryUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceInventoryUsage()
		return ExitUsage
	}

	manager := enterprise.NewEnterpriseManager()

	if *assetID != "" && *name != "" && *assetType != "" {
		inv := manager.CreateInventory(*assetID, *name, *assetType)
		fmt.Fprintf(a.Out, "Created inventory: %s (%s)\n", inv.Name, inv.ID)
		return ExitOK
	}

	if *id != "" {
		inv, ok := manager.GetInventory(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: inventory %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", inv.Name, inv.AssetType, inv.AssetID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Inventory: %s (%s)\n", inv.Name, inv.ID)
		fmt.Fprintf(a.Out, "Asset ID: %s\n", inv.AssetID)
		fmt.Fprintf(a.Out, "Asset Type: %s\n", inv.AssetType)
		fmt.Fprintf(a.Out, "Owner: %s\n", inv.Owner)
		fmt.Fprintf(a.Out, "Location: %s\n", inv.Location)
		fmt.Fprintf(a.Out, "Status: %s\n", inv.Status)
		fmt.Fprintf(a.Out, "Created At: %s\n", inv.CreatedAt)
		fmt.Fprintf(a.Out, "Updated At: %s\n", inv.UpdatedAt)
		return ExitOK
	}

	// List all inventory entries.
	inventory := manager.ListInventory()
	if g.Quiet {
		for _, inv := range inventory {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", inv.ID, inv.AssetID, inv.Name, inv.AssetType)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Inventory Entries:")
	for _, inv := range inventory {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s)\n", inv.ID, inv.AssetID, inv.Name, inv.AssetType)
	}
	return ExitOK
}

// runEnterpriseAgent manages distributed agents.
func (a *App) runEnterpriseAgent(g GlobalOptions, args []string) int {
	fs := commonFlagSet("enterprise agent")
	id := fs.String("id", "", "Agent ID (optional)")
	name := fs.String("name", "", "Agent name (for new agent)")
	host := fs.String("host", "", "Agent host (for new agent)")
	port := fs.Int("port", 0, "Agent port (for new agent)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceAgentUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceAgentUsage()
		return ExitUsage
	}

	manager := enterprise.NewEnterpriseManager()

	if *name != "" && *host != "" && *port != 0 {
		agent := manager.CreateAgent(*name, *host, *port)
		fmt.Fprintf(a.Out, "Created agent: %s (%s)\n", agent.Name, agent.ID)
		return ExitOK
	}

	if *id != "" {
		agent, ok := manager.GetAgent(*id)
		if !ok {
			fmt.Fprintf(a.Err, "Error: agent %s not found\n", *id)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %s (%s)\n", agent.Name, agent.Status, agent.ID)
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Agent: %s (%s)\n", agent.Name, agent.ID)
		fmt.Fprintf(a.Out, "Host: %s\n", agent.Host)
		fmt.Fprintf(a.Out, "Port: %d\n", agent.Port)
		fmt.Fprintf(a.Out, "Status: %s\n", agent.Status)
		fmt.Fprintf(a.Out, "Enabled: %v\n", agent.Enabled)
		fmt.Fprintf(a.Out, "Last Seen: %s\n", agent.LastSeen)
		return ExitOK
	}

	// List all agents.
	agents := manager.ListAgents()
	if g.Quiet {
		for _, agent := range agents {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", agent.ID, agent.Name, agent.Host, agent.Status)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Agents:")
	for _, agent := range agents {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s)\n", agent.ID, agent.Name, agent.Host, agent.Status)
	}
	return ExitOK
}

// runEnterpriseAlert manages SIEM alerts.
func (a *App) runEnterpriseAlert(g GlobalOptions, args []string) int {
	fs := commonFlagSet("enterprise alert")
	id := fs.String("id", "", "Alert ID (optional)")
	assetID := fs.String("asset", "", "Asset ID (for new alert)")
	title := fs.String("title", "", "Alert title (for new alert)")
	description := fs.String("description", "", "Alert description (for new alert)")
	severity := fs.String("severity", "", "Alert severity: critical, high, medium, low, info")
	resolve := fs.Bool("resolve", false, "Resolve an alert by ID")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printGovernanceAlertUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printGovernanceAlertUsage()
		return ExitUsage
	}

	manager := enterprise.NewEnterpriseManager()

	if *resolve && *id != "" {
		if err := manager.ResolveAlert(*id); err != nil {
			fmt.Fprintf(a.Err, "Error: %v\n", err)
			return ExitError
		}
		fmt.Fprintf(a.Out, "Alert %s resolved\n", *id)
		return ExitOK
	}

	if *assetID != "" && *title != "" && *description != "" && *severity != "" {
		alert := manager.CreateAlert(*assetID, *title, *description, *severity)
		fmt.Fprintf(a.Out, "Created alert: %s (%s)\n", alert.Title, alert.ID)
		return ExitOK
	}

	// List all alerts.
	alerts := manager.ListAlerts()
	if g.Quiet {
		for _, alert := range alerts {
			fmt.Fprintf(a.Out, "%s\t%s\t%s\t%s\n", alert.ID, alert.Severity, alert.Status, alert.Title)
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Alerts:")
	for _, alert := range alerts {
		fmt.Fprintf(a.Out, "  %s - %s (%s, %s): %s\n", alert.ID, alert.Severity, alert.Status, alert.AssetID, alert.Title)
	}
	return ExitOK
}

// printEnterpriseUsage displays usage for the enterprise command.
func (a *App) printEnterpriseUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls enterprise <subcommand> [options]

Subcommands:
  user       Manage enterprise users
  policy     Manage centralized policies
  inventory  Manage centralized inventory
  agent      Manage distributed agents
  alert      Manage SIEM alerts

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls enterprise user --name "John Doe" --email jdoe@example.com --role admin
  rdktls enterprise policy --name "TLS Policy" --description "Require TLS 1.3" --content '{"tls_version": "1.3"}' --owner admin
  rdktls enterprise inventory --asset denck.pro --name "denck.pro" --type tls_endpoint
  rdktls enterprise agent --name "agent-1" --host 192.168.1.100 --port 8080
  rdktls enterprise alert --asset denck.pro --title "Cert Expired" --description "Certificate has expired" --severity high
`)
}

// printEnterpriseUserUsage displays usage for enterprise user.
func (a *App) printEnterpriseUserUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls enterprise user [--id <id>] [--name <name>] [--email <email>] [--role <role>]

Options:
  --id      User ID (for inspection)
  --name    Owner name (for new user)
  --email   Owner email (for new user)
  --role    Owner role: admin, operator, auditor, viewer

Examples:
  rdktls enterprise user --name "John Doe" --email jdoe@example.com --role admin
  rdktls enterprise user --id <user-id>
`)
}

// printGovernancePolicyUsage displays usage for governance policy.
func (a *App) printGovernancePolicyUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls enterprise policy [--id <id>] [--name <name>] [--description <desc>] [--content <content>] [--owner <owner>]

Options:
  --id      Policy ID (for inspection)
  --name    Policy name (for new policy)
  --description Policy description (for new policy)
  --content Policy content (for new policy)
  --owner   Policy owner (for new policy)

Examples:
  rdktls enterprise policy --name "TLS Policy" --description "Require TLS 1.3" --content '{"tls_version": "1.3"}' --owner admin
  rdktls enterprise policy --id <policy-id>
`)
}

// printGovernanceInventoryUsage displays usage for governance inventory.
func (a *App) printGovernanceInventoryUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls enterprise inventory [--id <id>] [--asset <id>] [--name <name>] [--type <type>]

Options:
  --id      Inventory ID (for inspection)
  --asset   Asset ID (for new inventory)
  --name    Inventory name (for new inventory)
  --type    Asset type (for new inventory)

Examples:
  rdktls enterprise inventory --asset denck.pro --name "denck.pro" --type tls_endpoint
  rdktls enterprise inventory --id <inventory-id>
`)
}

// printGovernanceAgentUsage displays usage for governance agent.
func (a *App) printGovernanceAgentUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls enterprise agent [--id <id>] [--name <name>] [--host <host>] [--port <port>]

Options:
  --id      Agent ID (for inspection)
  --name    Agent name (for new agent)
  --host    Agent host (for new agent)
  --port    Agent port (for new agent)

Examples:
  rdktls enterprise agent --name "agent-1" --host 192.168.1.100 --port 8080
  rdktls enterprise agent --id <agent-id>
`)
}

// printGovernanceAlertUsage displays usage for governance alert.
func (a *App) printGovernanceAlertUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls enterprise alert [--id <id>] [--asset <id>] [--title <title>] [--description <desc>] [--severity <severity>] [--resolve]

Options:
  --id      Alert ID (for inspection/resolve)
  --asset   Asset ID (for new alert)
  --title   Alert title (for new alert)
  --description Alert description (for new alert)
  --severity Alert severity: critical, high, medium, low, info
  --resolve Resolve an alert by ID

Examples:
  rdktls enterprise alert --asset denck.pro --title "Cert Expired" --description "Certificate has expired" --severity high
  rdktls enterprise alert --id <alert-id> --resolve
`)
}

// EnterpriseManager is reserved for future direct CLI integration with Phase 12 enterprise manager.
var _ = enterprise.NewEnterpriseManager
