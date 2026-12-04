package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/rsdenck/rdktls/internal/core/models"
	"github.com/rsdenck/rdktls/internal/core/policy"
)

// runPolicy dispatches the policy subcommands.
func (a *App) runPolicy(g GlobalOptions, args []string) int {
	if len(args) == 0 {
		a.printPolicyUsage()
		return ExitOK
	}
	subcmd := args[0]
	subArgs := args[1:]
	switch subcmd {
	case "evaluate", "eval":
		return a.runPolicyEvaluate(g, subArgs)
	case "validate":
		return a.runPolicyValidate(g, subArgs)
	case "help", "--help", "-h":
		a.printPolicyUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.Err, "Unknown policy subcommand: %s\n\n", subcmd)
		a.printPolicyUsage()
		return ExitUsage
	}
}

// runPolicyEvaluate evaluates a policy JSON file against assessment data.
func (a *App) runPolicyEvaluate(g GlobalOptions, args []string) int {
	fs := commonFlagSet("policy evaluate")
	policyFile := fs.String("policy", "", "Path to policy JSON file")
	assetID := fs.String("asset", "", "Asset identifier (optional)")
	dataFile := fs.String("data", "", "Path to assessment data JSON file (optional)")
	dataStr := fs.String("data-string", "", "Assessment data as JSON string (optional)")
	mode := fs.String("mode", "", "Override policy mode: audit, advisory, enforcement")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printPolicyEvaluateUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printPolicyEvaluateUsage()
		return ExitUsage
	}

	if *policyFile == "" {
		fmt.Fprintln(a.Err, "Error: --policy is required")
		a.printPolicyEvaluateUsage()
		return ExitUsage
	}

	// Load policy file.
	policyData, err := os.ReadFile(*policyFile)
	if err != nil {
		fmt.Fprintf(a.Err, "Error reading policy file: %v\n", err)
		return ExitError
	}
	var pol policy.Policy
	if err := json.Unmarshal(policyData, &pol); err != nil {
		fmt.Fprintf(a.Err, "Error parsing policy JSON: %v\n", err)
		return ExitError
	}

	// Apply mode override if provided.
	if *mode != "" {
		switch policy.Mode(*mode) {
		case policy.AuditMode, policy.AdvisoryMode, policy.EnforcementMode:
			pol.Mode = policy.Mode(*mode)
		default:
			fmt.Fprintf(a.Err, "Error: invalid mode %q (must be audit, advisory, or enforcement)\n", *mode)
			return ExitUsage
		}
	}

	// Load assessment data.
	data := map[string]interface{}{}
	if *dataFile != "" {
		dataBytes, err := os.ReadFile(*dataFile)
		if err != nil {
			fmt.Fprintf(a.Err, "Error reading data file: %v\n", err)
			return ExitError
		}
		if err := json.Unmarshal(dataBytes, &data); err != nil {
			fmt.Fprintf(a.Err, "Error parsing data JSON: %v\n", err)
			return ExitError
		}
	}
	if *dataStr != "" {
		if err := json.Unmarshal([]byte(*dataStr), &data); err != nil {
			fmt.Fprintf(a.Err, "Error parsing data-string JSON: %v\n", err)
			return ExitError
		}
	}

	// Evaluate.
	result, err := policy.EvaluatePolicy(&pol, *assetID, data)
	if err != nil {
		fmt.Fprintf(a.Err, "Error evaluating policy: %v\n", err)
		return ExitError
	}

	// Output.
	if g.Quiet {
		if result.Compliant {
			fmt.Fprintln(a.Out, "compliant")
		} else {
			fmt.Fprintln(a.Out, "non-compliant")
		}
		return ExitOK
	}

	// Structured JSON output.
	out, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fmt.Fprintf(a.Err, "Error marshaling result: %v\n", err)
		return ExitError
	}
	fmt.Fprintln(a.Out, string(out))

	if !result.Compliant {
		return ExitError
	}
	return ExitOK
}

// runPolicyValidate validates a policy JSON file against the schema.
func (a *App) runPolicyValidate(g GlobalOptions, args []string) int {
	fs := commonFlagSet("policy validate")
	policyFile := fs.String("policy", "", "Path to policy JSON file")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printPolicyValidateUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printPolicyValidateUsage()
		return ExitUsage
	}

	if *policyFile == "" {
		fmt.Fprintln(a.Err, "Error: --policy is required")
		a.printPolicyValidateUsage()
		return ExitUsage
	}

	policyData, err := os.ReadFile(*policyFile)
	if err != nil {
		fmt.Fprintf(a.Err, "Error reading policy file: %v\n", err)
		return ExitError
	}
	var pol policy.Policy
	if err := json.Unmarshal(policyData, &pol); err != nil {
		fmt.Fprintf(a.Err, "Error parsing policy JSON: %v\n", err)
		return ExitError
	}

	if err := policy.ValidatePolicy(&pol); err != nil {
		fmt.Fprintf(a.Err, "Policy validation failed: %v\n", err)
		return ExitError
	}

	fmt.Fprintln(a.Out, "Policy is valid.")
	fmt.Fprintf(a.Out, "  ID:        %s\n", pol.ID)
	fmt.Fprintf(a.Out, "  Name:      %s\n", pol.Name)
	fmt.Fprintf(a.Out, "  Version:   %s\n", pol.Version)
	fmt.Fprintf(a.Out, "  Mode:      %s\n", pol.Mode)
	fmt.Fprintf(a.Out, "  Rules:     %d\n", len(pol.Rules))
	fmt.Fprintf(a.Out, "  Exceptions: %d\n", len(pol.Exceptions))
	return ExitOK
}

// printPolicyUsage displays usage for the policy command.
func (a *App) printPolicyUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls policy <subcommand> [options]

Subcommands:
  evaluate  Evaluate a policy against assessment data
  validate  Validate a policy JSON file against the schema

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls policy evaluate --policy policy.json --asset denck.pro --data-string '{"tls_version":"TLS 1.3","pqc_supported":true,"cert_verified":true}'
  rdktls policy validate --policy policy.json
`)
}

// printPolicyEvaluateUsage displays usage for policy evaluate.
func (a *App) printPolicyEvaluateUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls policy evaluate --policy <file> [--asset <id>] [--data <file> | --data-string <json>] [--mode <audit|advisory|enforcement>]

Options:
  --policy       Path to policy JSON file (required)
  --asset        Asset identifier (optional)
  --data         Path to assessment data JSON file (optional)
  --data-string  Assessment data as JSON string (optional)
  --mode         Override policy mode: audit, advisory, enforcement (optional)

Examples:
  rdktls policy evaluate --policy policy.json --asset denck.pro --data-string '{"tls_version":"TLS 1.3","pqc_supported":true,"cert_verified":true}'
  rdktls policy evaluate --policy policy.json --data assessment.json --mode audit
`)
}

// printPolicyValidateUsage displays usage for policy validate.
func (a *App) printPolicyValidateUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls policy validate --policy <file>

Options:
  --policy  Path to policy JSON file (required)

Example:
  rdktls policy validate --policy policy.json
`)
}

// ExamplePolicy returns an example policy JSON for documentation and testing.
func ExamplePolicy() string {
	p := policy.NewPolicy("tls-pqc-baseline", "TLS/PQC Baseline", "Baseline policy requiring TLS 1.3 and PQC support", policy.EnforcementMode)
	p.Rules = []policy.Rule{
		policy.NewRule("tls-version", "TLS Version", "Require TLS 1.3 or higher", policy.SeverityHigh,
			policy.Condition{Field: "tls_version", Op: policy.OperatorEqual, Value: "TLS 1.3"}, policy.ActionPass, "Upgrade to TLS 1.3"),
		policy.NewRule("pqc-supported", "PQC Support", "Require PQC key exchange support", policy.SeverityCritical,
			policy.Condition{Field: "pqc_supported", Op: policy.OperatorEqual, Value: true}, policy.ActionPass, "Enable PQC hybrid groups"),
		policy.NewRule("cert-verified", "Certificate Verified", "Require certificate verification", policy.SeverityMedium,
			policy.Condition{Field: "cert_verified", Op: policy.OperatorEqual, Value: true}, policy.ActionWarn, "Configure valid certificate"),
		policy.NewRule("no-tls10", "No TLS 1.0", "Prohibit TLS 1.0", policy.SeverityCritical,
			policy.Condition{Field: "tls_version", Op: policy.OperatorEqual, Value: "TLS 1.0"}, policy.ActionFail, "Disable TLS 1.0"),
	}
	p.Exceptions = []policy.Exception{
		{ID: "exc-legacy", RuleID: "tls-version", AssetID: "legacy-server-01", Reason: "Legacy system awaiting migration", ExpiresAt: "2027-06-30T23:59:59Z"},
	}

	out, _ := json.MarshalIndent(p, "", "  ")
	return string(out)
}

// PolicyDataFromScanResult builds an assessment data map from models.ScanResultCompat.
func PolicyDataFromScanResult(res models.ScanResultCompat) map[string]interface{} {
	data := map[string]interface{}{
		"tls_version":    res.TLSVersion,
		"cipher_suite":   res.CipherSuite,
		"alpn":           res.ALPN,
		"server_name":    res.ServerName,
		"verified":       res.Verified,
		"cert_subject":   res.PeerCertSubject,
		"cert_issuer":    res.PeerCertIssuer,
		"cert_not_after": res.PeerCertNotAfter,
		"pqc_hint":       res.PQCHint,
		"connected":      res.Connected,
	}
	if res.Error != "" {
		data["error"] = res.Error
	}
	if len(res.Notes) > 0 {
		data["notes"] = res.Notes
	}
	return data
}

// PolicyDataFromCertificate builds an assessment data map from models.Certificate.
func PolicyDataFromCertificate(cert models.Certificate) map[string]interface{} {
	data := map[string]interface{}{
		"subject":        cert.Subject,
		"issuer":         cert.Issuer,
		"serial_number":  cert.SerialNumber,
		"not_before":     cert.NotBefore,
		"not_after":      cert.NotAfter,
		"signature_alg":  cert.SignatureAlgorithm,
		"public_key_alg": cert.PublicKeyAlgorithm,
		"key_alg":        cert.KeyAlgorithm,
		"version":        cert.Version,
		"is_ca":          cert.IsCA,
	}
	if len(cert.DNSNames) > 0 {
		data["dns_names"] = cert.DNSNames
	}
	return data
}
