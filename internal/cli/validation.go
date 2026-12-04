package cli

import (
	"flag"
	"fmt"

	"github.com/rsdenck/rdktls/internal/core/validation"
)

// runValidation dispatches the validation subcommands.
func (a *App) runValidation(g GlobalOptions, args []string) int {
	if len(args) == 0 {
		a.printValidationUsage()
		return ExitOK
	}
	subcmd := args[0]
	subArgs := args[1:]
	switch subcmd {
	case "suite":
		return a.runValidationSuite(g, subArgs)
	case "run":
		return a.runValidationRun(g, subArgs)
	case "interop":
		return a.runValidationInterop(g, subArgs)
	case "hybrid":
		return a.runValidationHybrid(g, subArgs)
	case "fallback":
		return a.runValidationFallback(g, subArgs)
	case "negative":
		return a.runValidationNegative(g, subArgs)
	case "beforeafter":
		return a.runValidationBeforeAfter(g, subArgs)
	case "help", "--help", "-h":
		a.printValidationUsage()
		return ExitOK
	default:
		fmt.Fprintf(a.Err, "Unknown validation subcommand: %s\n\n", subcmd)
		a.printValidationUsage()
		return ExitUsage
	}
}

// runValidationSuite manages validation suites.
func (a *App) runValidationSuite(g GlobalOptions, args []string) int {
	fs := commonFlagSet("validation suite")
	suiteID := fs.String("suite", "", "Suite ID (optional)")
	name := fs.String("name", "", "Suite name (for new suite)")
	description := fs.String("description", "", "Suite description (for new suite)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printValidationSuiteUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printValidationSuiteUsage()
		return ExitUsage
	}

	engine := validation.NewEngine()

	if *name != "" {
		suite := engine.CreateSuite(*name, *description)
		fmt.Fprintf(a.Out, "Created validation suite: %s (%s)\n", suite.Name, suite.ID)
		return ExitOK
	}

	if *suiteID != "" {
		suite, ok := engine.GetSuite(*suiteID)
		if !ok {
			fmt.Fprintf(a.Err, "Error: suite %s not found\n", *suiteID)
			return ExitUsage
		}
		if g.Quiet {
			fmt.Fprintf(a.Out, "%s: %d tests (passed: %d, failed: %d)\n",
				suite.Name, suite.TotalCount(), suite.PassedCount(), suite.FailedCount())
			return ExitOK
		}
		fmt.Fprintf(a.Out, "Validation Suite: %s (%s)\n", suite.Name, suite.ID)
		fmt.Fprintf(a.Out, "Description: %s\n", suite.Description)
		fmt.Fprintf(a.Out, "Tests: %d (passed: %d, failed: %d, skipped: %d)\n",
			suite.TotalCount(), suite.PassedCount(), suite.FailedCount(), suite.SkippedCount())
		if len(suite.InteropEngines()) > 0 {
			fmt.Fprintf(a.Out, "Interop Engines: %v\n", suite.InteropEngines())
		}
		if len(suite.HybridGroups()) > 0 {
			fmt.Fprintf(a.Out, "Hybrid Groups: %v\n", suite.HybridGroups())
		}
		return ExitOK
	}

	// List all suites.
	suites := engine.ListSuites()
	if g.Quiet {
		for _, s := range suites {
			fmt.Fprintf(a.Out, "%s\t%s\t%d tests\n", s.ID, s.Name, s.TotalCount())
		}
		return ExitOK
	}

	fmt.Fprintln(a.Out, "Validation Suites:")
	for _, s := range suites {
		fmt.Fprintf(a.Out, "  %s - %s (%d tests)\n", s.ID, s.Name, s.TotalCount())
	}
	return ExitOK
}

// runValidationRun runs a full validation suite.
func (a *App) runValidationRun(g GlobalOptions, args []string) int {
	fs := commonFlagSet("validation run")
	suiteID := fs.String("suite", "", "Suite ID (required)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printValidationRunUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printValidationRunUsage()
		return ExitUsage
	}

	if *suiteID == "" {
		fmt.Fprintln(a.Err, "Error: --suite is required")
		a.printValidationRunUsage()
		return ExitUsage
	}

	engine := validation.NewEngine()

	if _, ok := engine.GetSuite(*suiteID); !ok {
		engine.CreateSuite(*suiteID, *suiteID)
	}

	if _, err := engine.RunFullValidation(*suiteID); err != nil {
		fmt.Fprintf(a.Err, "Error running validation: %v\n", err)
		return ExitError
	}

	suite, _ := engine.GetSuite(*suiteID)

	if g.Quiet {
		fmt.Fprintf(a.Out, "%s: %d tests (passed: %d, failed: %d)\n",
			suite.Name, suite.TotalCount(), suite.PassedCount(), suite.FailedCount())
		if suite.FailedCount() > 0 {
			return ExitError
		}
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== Validation Suite: %s ===\n", suite.Name)
	fmt.Fprintf(a.Out, "ID: %s\n", suite.ID)
	fmt.Fprintf(a.Out, "Tests: %d (passed: %d, failed: %d, skipped: %d)\n",
		suite.TotalCount(), suite.PassedCount(), suite.FailedCount(), suite.SkippedCount())

	if len(suite.InteropResults) > 0 {
		fmt.Fprintf(a.Out, "\n-- Engine Interop --\n")
		for _, r := range suite.InteropResults {
			status := "connected"
			if !r.Connected {
				status = "failed"
			}
			fmt.Fprintf(a.Out, "  %s: %s (TLS: %s, Cipher: %s, PQC: %s)\n",
				r.Engine, status, r.TLSVersion, r.CipherSuite, r.PQCGroup)
		}
	}

	if len(suite.HybridResults) > 0 {
		fmt.Fprintf(a.Out, "\n-- Hybrid Handshake --\n")
		for _, r := range suite.HybridResults {
			status := "supported"
			if !r.Supported {
				status = "not supported"
			}
			fmt.Fprintf(a.Out, "  %s: %s (connected: %v)\n",
				r.Group, status, r.Connected)
		}
	}

	if len(suite.FallbackResults) > 0 {
		fmt.Fprintf(a.Out, "\n-- Fallback --\n")
		for _, r := range suite.FallbackResults {
			status := "no fallback"
			if r.FallbackOccurred {
				status = "fallback to " + r.FallbackTo
			}
			fmt.Fprintf(a.Out, "  %s: %s\n", r.Scenario, status)
		}
	}

	if len(suite.NegativeResults) > 0 {
		fmt.Fprintf(a.Out, "\n-- Negative Tests --\n")
		for _, r := range suite.NegativeResults {
			status := "passed"
			if !r.FailureOccurred == r.ExpectedFailure {
				status = "failed"
			}
			fmt.Fprintf(a.Out, "  %s: %s (expected failure: %v, occurred: %v)\n",
				r.TestCase, status, r.ExpectedFailure, r.FailureOccurred)
		}
	}

	if len(suite.BeforeAfterResults) > 0 {
		fmt.Fprintf(a.Out, "\n-- Before/After --\n")
		for _, r := range suite.BeforeAfterResults {
			status := "improved"
			if !r.Improved {
				status = "not improved"
			}
			fmt.Fprintf(a.Out, "  %s: %s -> %s (%s)\n",
				r.Change, r.Before, r.After, status)
		}
	}

	fmt.Fprintf(a.Out, "\nOverall: ")
	if suite.IsAllPassed() {
		fmt.Fprintln(a.Out, "ALL TESTS PASSED")
	} else {
		fmt.Fprintln(a.Out, "SOME TESTS FAILED")
		return ExitError
	}
	return ExitOK
}

// runValidationInterop runs an engine interop test.
func (a *App) runValidationInterop(g GlobalOptions, args []string) int {
	fs := commonFlagSet("validation interop")
	suiteID := fs.String("suite", "", "Suite ID (required)")
	engine := fs.String("engine", "", "Engine to test (native, openssl, wolfssl)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printValidationInteropUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printValidationInteropUsage()
		return ExitUsage
	}

	if *suiteID == "" || *engine == "" {
		fmt.Fprintln(a.Err, "Error: --suite and --engine are required")
		a.printValidationInteropUsage()
		return ExitUsage
	}

	eng := validation.NewEngine()

	result, err := eng.RunInteropTest(*suiteID, *engine)
	if err != nil {
		fmt.Fprintf(a.Err, "Error running interop test: %v\n", err)
		return ExitError
	}

	if g.Quiet {
		fmt.Fprintf(a.Out, "%s: %s\n", result.Engine, result.TLSVersion)
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== Interop Test: %s ===\n", result.Engine)
	fmt.Fprintf(a.Out, "Connected:  %v\n", result.Connected)
	fmt.Fprintf(a.Out, "TLS:        %s\n", result.TLSVersion)
	fmt.Fprintf(a.Out, "Cipher:     %s\n", result.CipherSuite)
	fmt.Fprintf(a.Out, "PQC Group:  %s\n", result.PQCGroup)
	if result.Error != "" {
		fmt.Fprintf(a.Out, "Error:      %s\n", result.Error)
		return ExitError
	}
	return ExitOK
}

// runValidationHybrid runs a hybrid handshake test.
func (a *App) runValidationHybrid(g GlobalOptions, args []string) int {
	fs := commonFlagSet("validation hybrid")
	suiteID := fs.String("suite", "", "Suite ID (required)")
	group := fs.String("group", "", "PQC group (X25519MLKEM768, P256MLKEM768, etc.)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printValidationHybridUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printValidationHybridUsage()
		return ExitUsage
	}

	if *suiteID == "" || *group == "" {
		fmt.Fprintln(a.Err, "Error: --suite and --group are required")
		a.printValidationHybridUsage()
		return ExitUsage
	}

	eng := validation.NewEngine()

	result, err := eng.RunHybridHandshakeTest(*suiteID, *group)
	if err != nil {
		fmt.Fprintf(a.Err, "Error running hybrid test: %v\n", err)
		return ExitError
	}

	if g.Quiet {
		fmt.Fprintf(a.Out, "%s: supported=%v connected=%v\n",
			result.Group, result.Supported, result.Connected)
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== Hybrid Handshake: %s ===\n", result.Group)
	fmt.Fprintf(a.Out, "Supported: %v\n", result.Supported)
	fmt.Fprintf(a.Out, "Connected: %v\n", result.Connected)
	if result.Error != "" {
		fmt.Fprintf(a.Out, "Error:     %s\n", result.Error)
		return ExitError
	}
	return ExitOK
}

// runValidationFallback runs a fallback test.
func (a *App) runValidationFallback(g GlobalOptions, args []string) int {
	fs := commonFlagSet("validation fallback")
	suiteID := fs.String("suite", "", "Suite ID (required)")
	scenario := fs.String("scenario", "", "Fallback scenario (pqc_to_classical, ml_dsa_to_ecdsa, etc.)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printValidationFallbackUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printValidationFallbackUsage()
		return ExitUsage
	}

	if *suiteID == "" || *scenario == "" {
		fmt.Fprintln(a.Err, "Error: --suite and --scenario are required")
		a.printValidationFallbackUsage()
		return ExitUsage
	}

	eng := validation.NewEngine()

	result, err := eng.RunFallbackTest(*suiteID, *scenario)
	if err != nil {
		fmt.Fprintf(a.Err, "Error running fallback test: %v\n", err)
		return ExitError
	}

	if g.Quiet {
		fmt.Fprintf(a.Out, "%s: fallback=%v to=%s\n",
			result.Scenario, result.FallbackOccurred, result.FallbackTo)
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== Fallback Test: %s ===\n", result.Scenario)
	fmt.Fprintf(a.Out, "Fallback Occurred: %v\n", result.FallbackOccurred)
	fmt.Fprintf(a.Out, "Fallback To:       %s\n", result.FallbackTo)
	if result.Error != "" {
		fmt.Fprintf(a.Out, "Error:             %s\n", result.Error)
		return ExitError
	}
	return ExitOK
}

// runValidationNegative runs a negative test.
func (a *App) runValidationNegative(g GlobalOptions, args []string) int {
	fs := commonFlagSet("validation negative")
	suiteID := fs.String("suite", "", "Suite ID (required)")
	testCase := fs.String("test-case", "", "Negative test case")
	expectedFailure := fs.Bool("expected-failure", true, "Whether a failure is expected")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printValidationNegativeUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printValidationNegativeUsage()
		return ExitUsage
	}

	if *suiteID == "" || *testCase == "" {
		fmt.Fprintln(a.Err, "Error: --suite and --test-case are required")
		a.printValidationNegativeUsage()
		return ExitUsage
	}

	eng := validation.NewEngine()

	result, err := eng.RunNegativeTest(*suiteID, *testCase, *expectedFailure)
	if err != nil {
		fmt.Fprintf(a.Err, "Error running negative test: %v\n", err)
		return ExitError
	}

	if g.Quiet {
		fmt.Fprintf(a.Out, "%s: failure=%v expected=%v\n",
			result.TestCase, result.FailureOccurred, result.ExpectedFailure)
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== Negative Test: %s ===\n", result.TestCase)
	fmt.Fprintf(a.Out, "Expected Failure: %v\n", result.ExpectedFailure)
	fmt.Fprintf(a.Out, "Failure Occurred: %v\n", result.FailureOccurred)
	if result.Error != "" {
		fmt.Fprintf(a.Out, "Error:            %s\n", result.Error)
	}
	return ExitOK
}

// runValidationBeforeAfter runs a before/after validation test.
func (a *App) runValidationBeforeAfter(g GlobalOptions, args []string) int {
	fs := commonFlagSet("validation beforeafter")
	suiteID := fs.String("suite", "", "Suite ID (required)")
	change := fs.String("change", "", "Change description (required)")
	before := fs.String("before", "", "State before change (required)")
	after := fs.String("after", "", "State after change (required)")
	improved := fs.Bool("improved", true, "Whether the change improved the state")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			a.printValidationBeforeAfterUsage()
			return ExitOK
		}
		fmt.Fprintf(a.Err, "Error: %v\n\n", err)
		a.printValidationBeforeAfterUsage()
		return ExitUsage
	}

	if *suiteID == "" || *change == "" || *before == "" || *after == "" {
		fmt.Fprintln(a.Err, "Error: --suite, --change, --before, and --after are required")
		a.printValidationBeforeAfterUsage()
		return ExitUsage
	}

	eng := validation.NewEngine()

	result, err := eng.RunBeforeAfterTest(*suiteID, *change, *before, *after, *improved)
	if err != nil {
		fmt.Fprintf(a.Err, "Error running before/after test: %v\n", err)
		return ExitError
	}

	if g.Quiet {
		fmt.Fprintf(a.Out, "%s: improved=%v\n", result.Change, result.Improved)
		return ExitOK
	}

	fmt.Fprintf(a.Out, "\n=== Before/After: %s ===\n", result.Change)
	fmt.Fprintf(a.Out, "Before:  %s\n", result.Before)
	fmt.Fprintf(a.Out, "After:   %s\n", result.After)
	fmt.Fprintf(a.Out, "Improved: %v\n", result.Improved)
	if result.Error != "" {
		fmt.Fprintf(a.Out, "Error:     %s\n", result.Error)
		return ExitError
	}
	return ExitOK
}

// printValidationUsage displays usage for the validation command.
func (a *App) printValidationUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation <subcommand> [options]

Subcommands:
  suite      Manage validation suites
  run        Run a full validation suite
  interop    Run engine interop test
  hybrid     Run hybrid handshake test
  fallback   Run fallback behavior test
  negative   Run negative test case
  beforeafter Run before/after validation test

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls validation suite --name "TLS Validation"
  rdktls validation run --suite <id>
  rdktls validation interop --suite <id> --engine native
  rdktls validation hybrid --suite <id> --group X25519MLKEM768
  rdktls validation fallback --suite <id> --scenario pqc_to_classical
  rdktls validation negative --suite <id> --test-case invalid_domain
  rdktls validation beforeafter --suite <id> --change "TLS 1.2 to 1.3" --before "TLS 1.2" --after "TLS 1.3"
`)
}

// printValidationSuiteUsage displays usage for validation suite.
func (a *App) printValidationSuiteUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation suite [--name <name>] [--description <desc>] [--suite <id>]

Options:
  --name        Name for new suite (creates a new suite)
  --description Description for new suite
  --suite       Suite ID to inspect

Examples:
  rdktls validation suite --name "TLS Validation"
  rdktls validation suite --suite <suite-id>
`)
}

// printValidationRunUsage displays usage for validation run.
func (a *App) printValidationRunUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation run --suite <id>

Options:
  --suite  Suite ID to run (required)

Example:
  rdktls validation run --suite <suite-id>
`)
}

// printValidationInteropUsage displays usage for validation interop.
func (a *App) printValidationInteropUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation interop --suite <id> --engine <engine>

Options:
  --suite   Suite ID (required)
  --engine  Engine to test: native, openssl, wolfssl (required)

Example:
  rdktls validation interop --suite <id> --engine native
`)
}

// printValidationHybridUsage displays usage for validation hybrid.
func (a *App) printValidationHybridUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation hybrid --suite <id> --group <group>

Options:
  --suite  Suite ID (required)
  --group  PQC group: X25519MLKEM768, P256MLKEM768, SECP256R1MLKEM768 (required)

Example:
  rdktls validation hybrid --suite <id> --group X25519MLKEM768
`)
}

// printValidationFallbackUsage displays usage for validation fallback.
func (a *App) printValidationFallbackUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation fallback --suite <id> --scenario <scenario>

Options:
  --suite    Suite ID (required)
  --scenario Fallback scenario: pqc_to_classical, ml_dsa_to_ecdsa, tls13_to_tls12 (required)

Example:
  rdktls validation fallback --suite <id> --scenario pqc_to_classical
`)
}

// printValidationNegativeUsage displays usage for validation negative.
func (a *App) printValidationNegativeUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation negative --suite <id> --test-case <case> [--expected-failure <bool>]

Options:
  --suite          Suite ID (required)
  --test-case      Negative test case: invalid_domain, expired_certificate, etc. (required)
  --expected-failure Whether a failure is expected (default: true)

Example:
  rdktls validation negative --suite <id> --test-case invalid_domain
`)
}

// printValidationBeforeAfterUsage displays usage for validation beforeafter.
func (a *App) printValidationBeforeAfterUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls validation beforeafter --suite <id> --change <desc> --before <state> --after <state> [--improved <bool>]

Options:
  --suite    Suite ID (required)
  --change   Change description (required)
  --before   State before change (required)
  --after    State after change (required)
  --improved Whether the change improved the state (default: true)

Example:
  rdktls validation beforeafter --suite <id> --change "TLS 1.2 to 1.3" --before "TLS 1.2" --after "TLS 1.3"
`)
}

// ValidationEngine is reserved for future direct CLI integration with Phase 9 validation engine.
var _ = validation.NewEngine
