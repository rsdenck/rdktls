package cli

import (
	"flag"
	"fmt"

	"github.com/rsdenck/rdktls/internal/core/pki"
)

// runPKI dispatches the PKI subcommands.
func (a *App) runPKI(g GlobalOptions, args []string) int {
	if len(args) == 0 {
		a.printPKIUsage()
		return ExitOK
	}
	subcmd := args[0]
	subArgs := args[1:]
	switch subcmd {
	case "inventory":
		return a.runPKIInventory(g, subArgs)
	case "assess":
		return a.runPKIAssess(g, subArgs)
	case "renewal":
		return a.runPKIRenewal(g, subArgs)
	case "help", "--help", "-h":
		a.printPKIUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.Err, "Unknown pki subcommand: %s\n\n", subcmd)
		a.printPKIUsage()
		return ExitUsage
	}
}

// runPKIInventory manages certificate inventory.
func (a *App) runPKIInventory(g GlobalOptions, args []string) int {
	fs := commonFlagSet("pki inventory")
	inventoryID := fs.String("inventory", "", "Inventory ID (optional)")
	name := fs.String("name", "", "Inventory name (for new inventory)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printPKIInventoryUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printPKIInventoryUsage()
		return ExitUsage
	}

	manager := pki.NewPKIManager()

	if *name != "" {
		inv := manager.CreateInventory(*name)
		fmt.Fprintf(a.Out, "Created inventory: %s (%s)\n", inv.Name, inv.ID)
		return ExitOK
	}

	if *inventoryID != "" {
		inv, ok := manager.GetInventory(*inventoryID)
		if !ok {
			fmt.Fprintf(a.Err, "Error: inventory %s not found\n", *inventoryID)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %d entries\n", inv.Name, inv.EntryCount())
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Inventory: %s (%s)\n", inv.Name, inv.ID)
		fmt.Fprintf(a.Out, "Entries:   %d\n", inv.EntryCount())
		fmt.Fprintf(a.Out, "Expiring:  %d\n", inv.ExpiringCount())
		fmt.Fprintf(a.Out, "Expired:   %d\n", inv.ExpiredCount())
		fmt.Fprintf(a.Out, "PQC not ready: %d\n", inv.PQCNotReadyCount())
		fmt.Fprintf(a.Out, "mTLS disabled: %d\n", inv.MTLSDisabledCount())
		return ExitOK
	}

	// List all inventories.
	invs := manager.ListInventories()
	if g.Quiet {
		for _, inv := range invs {
			fmt.Fprintf(a.Out, "%s\t%s\t%d entries\n", inv.ID, inv.Name, inv.EntryCount())
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Certificate Inventories:")
	for _, inv := range invs {
		fmt.Fprintf(a.Out, "  %s - %s (%d entries)\n", inv.ID, inv.Name, inv.EntryCount())
	}
	return ExitOK
}

// runPKIAssess assesses certificate signature readiness and mTLS.
func (a *App) runPKIAssess(g GlobalOptions, args []string) int {
	fs := commonFlagSet("pki assess")
	assetID := fs.String("asset", "", "Asset ID (required)")
	sigAlg := fs.String("sig-alg", "", "Current signature algorithm (RSA, ECDSA, ML-DSA, SLH-DSA)")
	readiness := fs.String("readiness", "", "Current readiness (ready, not_ready, unknown)")
	mtls := fs.String("mtls", "", "mTLS status (enabled, disabled, partial, unknown)")
	chain := fs.String("chain", "", "Trust chain status (valid, invalid, incomplete, unknown)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printPKIAssessUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printPKIAssessUsage()
		return ExitUsage
	}

	if *assetID == "" {
		fmt.Fprintln(a.Err, "Error: --asset is required")
		a.printPKIAssessUsage()
		return ExitUsage
	}

	manager := pki.NewPKIManager()

	// Build a synthetic entry for assessment.
	entry := pki.NewCertificateInventoryEntry("entry-1", *assetID, "CN="+*assetID, "CN=CA", "serial-1")

	// Parse signature algorithm.
	var sigAlgEnum pki.SignatureAlgorithm
	switch *sigAlg {
	case "RSA":
		sigAlgEnum = pki.SignatureAlgorithmRSA
	case "ECDSA":
		sigAlgEnum = pki.SignatureAlgorithmECDSA
	case "ML-DSA":
		sigAlgEnum = pki.SignatureAlgorithmMLDSA
	case "SLH-DSA":
		sigAlgEnum = pki.SignatureAlgorithmSLH_DSA
	case "":
		sigAlgEnum = pki.SignatureAlgorithmUnknown
	default:
		fmt.Fprintf(a.Err, "Error: invalid signature algorithm %q\n", *sigAlg)
		return ExitUsage
	}
	entry.SignatureAlgorithm = sigAlgEnum

	// Parse readiness.
	var readinessEnum pki.SignatureReadiness
	switch *readiness {
	case "ready":
		readinessEnum = pki.SignatureReadinessReady
	case "not_ready":
		readinessEnum = pki.SignatureReadinessNotReady
	case "unknown":
		readinessEnum = pki.SignatureReadinessUnknown
	case "":
		readinessEnum = pki.SignatureReadinessUnknown
	default:
		fmt.Fprintf(a.Err, "Error: invalid readiness %q\n", *readiness)
		return ExitUsage
	}
	entry.SignatureReadiness = readinessEnum

	// Parse mTLS status.
	var mtlsEnum pki.MTLSStatus
	switch *mtls {
	case "enabled":
		mtlsEnum = pki.MTLSStatusEnabled
	case "disabled":
		mtlsEnum = pki.MTLSStatusDisabled
	case "partial":
		mtlsEnum = pki.MTLSStatusPartial
	case "unknown":
		mtlsEnum = pki.MTLSStatusUnknown
	case "":
		mtlsEnum = pki.MTLSStatusUnknown
	default:
		fmt.Fprintf(a.Err, "Error: invalid mTLS status %q\n", *mtls)
		return ExitUsage
	}
	entry.MTLSStatus = mtlsEnum

	// Parse chain status.
	var chainEnum pki.TrustChainStatus
	switch *chain {
	case "valid":
		chainEnum = pki.TrustChainStatusValid
	case "invalid":
		chainEnum = pki.TrustChainStatusInvalid
	case "incomplete":
		chainEnum = pki.TrustChainStatusIncomplete
	case "unknown":
		chainEnum = pki.TrustChainStatusUnknown
	case "":
		chainEnum = pki.TrustChainStatusUnknown
	default:
		fmt.Fprintf(a.Err, "Error: invalid chain status %q\n", *chain)
		return ExitUsage
	}
	entry.ChainStatus = chainEnum

	// Perform assessments.
	sigAssessment := manager.AssessSignatureReadiness(entry)
	mtlsAssessment := manager.AssessMTLS(entry)

	if g.Quiet {
		fmt.Fprintf(a.Out, "Signature readiness: %s (recommended: %s)\n",
			sigAssessment.CurrentReadiness, sigAssessment.RecommendedAlgorithm)
		fmt.Fprintf(a.Out, "mTLS status: %s (trust chain: %s)\n",
			mtlsAssessment.MTLSStatus, mtlsAssessment.TrustChainStatus)
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== PKI Assessment for %s ===\n", *assetID)
	fmt.Fprintf(a.Out, "\n-- Signature Readiness --\n")
	fmt.Fprintf(a.Out, "Current algorithm: %s\n", sigAssessment.CurrentAlgorithm)
	fmt.Fprintf(a.Out, "Current readiness: %s\n", sigAssessment.CurrentReadiness)
	fmt.Fprintf(a.Out, "Recommended:       %s\n", sigAssessment.RecommendedAlgorithm)
	fmt.Fprintf(a.Out, "Migration path:    %s\n", sigAssessment.MigrationPath)
	if len(sigAssessment.Blockers) > 0 {
		fmt.Fprintf(a.Out, "Blockers:\n")
		for _, b := range sigAssessment.Blockers {
			fmt.Fprintf(a.Out, "  - %s\n", b)
		}
	}

	fmt.Fprintf(a.Out, "\n-- mTLS / Trust Chain --\n")
	fmt.Fprintf(a.Out, "mTLS status:     %s\n", mtlsAssessment.MTLSStatus)
	fmt.Fprintf(a.Out, "Trust chain:     %s (valid: %v)\n",
		mtlsAssessment.TrustChainStatus, mtlsAssessment.TrustChainValid)
	if len(mtlsAssessment.Recommendations) > 0 {
		fmt.Fprintf(a.Out, "Recommendations:\n")
		for _, r := range mtlsAssessment.Recommendations {
			fmt.Fprintf(a.Out, "  - %s\n", r)
		}
	}

	return ExitOK
}

// runPKIRenewal manages certificate renewal plans.
func (a *App) runPKIRenewal(g GlobalOptions, args []string) int {
	fs := commonFlagSet("pki renewal")
	certificateID := fs.String("certificate", "", "Certificate ID (required)")
	assetID := fs.String("asset", "", "Asset ID (required)")
	expiry := fs.String("expiry", "", "Current expiry date (RFC3339, required)")
	sigAlg := fs.String("sig-alg", "ML-DSA", "Signature algorithm for renewed certificate")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printPKIRenewalUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printPKIRenewalUsage()
		return ExitUsage
	}

	if *certificateID == "" || *assetID == "" || *expiry == "" {
		fmt.Fprintln(a.Err, "Error: --certificate, --asset, and --expiry are required")
		a.printPKIRenewalUsage()
		return ExitUsage
	}

	manager := pki.NewPKIManager()

	var sigAlgEnum pki.SignatureAlgorithm
	switch *sigAlg {
	case "RSA":
		sigAlgEnum = pki.SignatureAlgorithmRSA
	case "ECDSA":
		sigAlgEnum = pki.SignatureAlgorithmECDSA
	case "ML-DSA":
		sigAlgEnum = pki.SignatureAlgorithmMLDSA
	case "SLH-DSA":
		sigAlgEnum = pki.SignatureAlgorithmSLH_DSA
	default:
		fmt.Fprintf(a.Err, "Error: invalid signature algorithm %q\n", *sigAlg)
		return ExitUsage
	}

	plan := manager.CreateRenewalPlan(*certificateID, *assetID, *expiry, sigAlgEnum)

	if g.Quiet {
		fmt.Fprintf(a.Out, "%s: %s\n", plan.ID, plan.Status)
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== Certificate Renewal Plan ===\n")
	fmt.Fprintf(a.Out, "Plan ID:       %s\n", plan.ID)
	fmt.Fprintf(a.Out, "Certificate:   %s\n", plan.CertificateID)
	fmt.Fprintf(a.Out, "Asset:         %s\n", plan.AssetID)
	fmt.Fprintf(a.Out, "Status:        %s\n", plan.Status)
	fmt.Fprintf(a.Out, "Current Expiry: %s\n", plan.CurrentExpiry)
	fmt.Fprintf(a.Out, "Signature Alg: %s\n", plan.SignatureAlgorithm)
	fmt.Fprintf(a.Out, "Created:       %s\n", plan.CreatedAt)
	fmt.Fprintf(a.Out, "\nNext steps:\n")
	fmt.Fprintf(a.Out, "  1. Generate CSR with %s\n", plan.SignatureAlgorithm)
	fmt.Fprintf(a.Out, "  2. Submit to CA for issuance\n")
	fmt.Fprintf(a.Out, "  3. Install renewed certificate\n")
	fmt.Fprintf(a.Out, "  4. Update trust stores if needed\n")

	return ExitOK
}

// printPKIUsage displays usage for the pki command.
func (a *App) printPKIUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls pki <subcommand> [options]

Subcommands:
  inventory  Manage certificate inventory
  assess     Assess certificate signature readiness and mTLS
  renewal    Create certificate renewal plans

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls pki inventory --name "Production Certs"
  rdktls pki inventory --inventory <id>
  rdktls pki assess --asset denck.pro --sig-alg RSA --readiness not_ready --mtls disabled --chain incomplete
  rdktls pki renewal --certificate cert-1 --asset denck.pro --expiry 2027-02-23T00:20:23Z --sig-alg ML-DSA
`)
}

// printPKIInventoryUsage displays usage for pki inventory.
func (a *App) printPKIInventoryUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls pki inventory [--name <name>] [--inventory <id>]

Options:
  --name     Name for new inventory (creates a new inventory)
  --inventory  Inventory ID to inspect (displays inventory details)

Examples:
  rdktls pki inventory --name "Production Certificates"
  rdktls pki inventory --inventory <inventory-id>
`)
}

// printPKIAssessUsage displays usage for pki assess.
func (a *App) printPKIAssessUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls pki assess --asset <id> [--sig-alg <alg>] [--readiness <level>] [--mtls <status>] [--chain <status>]

Options:
  --asset      Asset identifier (required)
  --sig-alg    Signature algorithm: RSA, ECDSA, ML-DSA, SLH-DSA (default: unknown)
  --readiness  Readiness level: ready, not_ready, unknown (default: unknown)
  --mtls       mTLS status: enabled, disabled, partial, unknown (default: unknown)
  --chain      Trust chain status: valid, invalid, incomplete, unknown (default: unknown)

Examples:
  rdktls pki assess --asset denck.pro --sig-alg RSA --readiness not_ready --mtls disabled --chain incomplete
  rdktls pki assess --asset denck.pro --sig-alg ML-DSA --readiness ready --mtls enabled --chain valid
`)
}

// printPKIRenewalUsage displays usage for pki renewal.
func (a *App) printPKIRenewalUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls pki renewal --certificate <id> --asset <id> --expiry <rfc3339> [--sig-alg <alg>]

Options:
  --certificate  Certificate identifier (required)
  --asset        Asset identifier (required)
  --expiry       Current certificate expiry in RFC3339 format (required)
  --sig-alg      Signature algorithm for renewed certificate: RSA, ECDSA, ML-DSA, SLH-DSA (default: ML-DSA)

Examples:
  rdktls pki renewal --certificate cert-1 --asset denck.pro --expiry 2027-02-23T00:20:23Z --sig-alg ML-DSA
`)
}

// PKIManager is reserved for future direct CLI integration with Phase 8 PKI manager.
var _ = pki.NewPKIManager
