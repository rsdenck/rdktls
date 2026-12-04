package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rsdenck/rdktls/internal/config"
	"github.com/rsdenck/rdktls/internal/engines"
	"github.com/rsdenck/rdktls/internal/engines/native"
	"github.com/rsdenck/rdktls/internal/engines/openssl"
	"github.com/rsdenck/rdktls/internal/engines/wolfssl"
)

// Exit codes.
const (
	ExitOK          = 0
	ExitError       = 1
	ExitUsage       = 2
	ExitUnavailable = 3
	ExitCanceled    = 4
)

// GlobalOptions holds global flags.
type GlobalOptions struct {
	Help    bool
	Version bool
	Quiet   bool
	Debug   bool
	Yes     bool
}

// App is the CLI application.
type App struct {
	In       io.Reader
	Out      io.Writer
	Err      io.Writer
	Registry *engines.Registry
}

// New creates a CLI app with default engines.
func New(out, err io.Writer) *App {
	reg := engines.NewRegistry()
	reg.Register(native.New())
	reg.Register(openssl.New())
	reg.Register(wolfssl.New())
	return &App{In: os.Stdin, Out: out, Err: err, Registry: reg}
}

// InOrStdin returns configured input or os.Stdin.
func (a *App) InOrStdin() io.Reader {
	if a.In != nil {
		return a.In
	}
	return os.Stdin
}

// Run executes the CLI.
func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.printHelp()
		return ExitOK
	}
	// Global flags can appear before command.
	g, rest, err := parseGlobal(args)
	if err != nil {
		fmt.Fprintln(a.Err, "Error:", err)
		return ExitUsage
	}
	if g.Help && len(rest) == 0 {
		a.printHelp()
		return ExitOK
	}
	if g.Version && len(rest) == 0 {
		fmt.Fprintln(a.Out, config.Name, config.BuildInfo())
		return ExitOK
	}
	if len(rest) == 0 {
		a.printHelp()
		return ExitOK
	}
	cmd := rest[0]
	cmdArgs := rest[1:]
	switch cmd {
	case "help", "--help", "-h":
		a.printHelp()
		return ExitOK
	case "version":
		return a.runVersion(g, cmdArgs)
	case "scan":
		return a.runScan(ctx, g, cmdArgs)
	case "pqc":
		return a.runPQC(ctx, g, cmdArgs)
	case "certificate", "cert":
		return a.runCertificate(ctx, g, cmdArgs)
	case "detect":
		return a.runDetect(ctx, g, cmdArgs)
	case "server":
		return a.runServer(ctx, g, cmdArgs)
	case "engines":
		return a.runEngines(ctx, g, cmdArgs)
	case "policy":
		return a.runPolicy(g, cmdArgs)
	case "integrations":
		return a.runIntegrations(g, cmdArgs)
	case "pki":
		return a.runPKI(g, cmdArgs)
	case "validation":
		return a.runValidation(g, cmdArgs)
	case "monitoring":
		return a.runMonitoring(g, cmdArgs)
	case "governance":
		return a.runGovernance(g, cmdArgs)
	case "enterprise":
		return a.runEnterprise(g, cmdArgs)
	default:
		fmt.Fprintf(a.Err, "Unknown command: %s\n\n", cmd)
		a.printHelp()
		return ExitUsage
	}
}

func parseGlobal(args []string) (GlobalOptions, []string, error) {
	var g GlobalOptions
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-h", "--help":
			g.Help = true
		case "-v", "--version":
			g.Version = true
		case "-q", "--quiet":
			g.Quiet = true
		case "-d", "--debug":
			g.Debug = true
		case "-y", "--yes":
			g.Yes = true
		default:
			rest = append(rest, a)
		}
	}
	return g, rest, nil
}

func (a *App) printHelp() {
	fmt.Fprint(a.Out, `rdktls - Post-Quantum TLS Manager

Usage:
  rdktls [command] [options]

Commands:
  scan          Check TLS connections
  pqc           Test post-quantum TLS
  certificate   Inspect TLS certificates
  detect        Detect TLS environment
  server        Inspect or configure web servers
  engines       Inspect cryptographic engines
  policy        Evaluate and validate TLS policies
  integrations  Assess proxy/cloud integrations (HAProxy, Envoy, Kubernetes, Cloudflare)
  pki           Certificate and PKI modernization (inventory, assessment, renewal)
  validation    Validation and interoperability testing (Phase 9)
  monitoring    Continuous monitoring and drift detection (Phase 10)
  governance    Governance and compliance (Phase 11)
  enterprise    Enterprise management (Phase 12)
  version       Display version information
  help          Display help information

Global Options:
  -h, --help       Show help
  -v, --version    Show version
  -q, --quiet      Suppress informational output
  -d, --debug      Enable debug output
  -y, --yes        Skip safe confirmation prompts

Examples:
  rdktls
  rdktls scan --domain example.com
  rdktls scan --domain example.com --port 443
  rdktls scan --domain example.com --servername example.com
  rdktls scan --domain example.com --engine openssl
  rdktls scan --domain example.com --engine wolfssl
  rdktls pqc --domain example.com --group X25519MLKEM768
  rdktls certificate --domain example.com
  rdktls detect
  rdktls server detect
  rdktls engines
  rdktls policy evaluate --policy policy.json --data-string '{"tls_version":"TLS 1.3"}'
  rdktls integrations list
  rdktls integrations assess --type haproxy
  rdktls pki inventory --name "Production Certs"
  rdktls pki assess --asset denck.pro --sig-alg RSA --readiness not_ready
  rdktls validation suite --name "TLS Validation"
  rdktls validation run --suite <id>
  rdktls monitoring check --name "TLS Check" --asset denck.pro --type negotiation --interval 1h
  rdktls monitoring drift --asset denck.pro --type certificate --severity high --description "Cert expired"
  rdktls governance ownership --name "John Doe" --asset denck.pro --type team
  rdktls enterprise user --name "John Doe" --email jdoe@example.com --role admin

Documentation:
  https://github.com/rsdenck/rdktls
`)
}

func (a *App) infof(g GlobalOptions, format string, args ...any) {
	if g.Quiet {
		return
	}
	fmt.Fprintf(a.Out, format, args...)
}

func (a *App) errf(format string, args ...any) {
	fmt.Fprintf(a.Err, format, args...)
}

func isCanceled(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func defaultTimeout() time.Duration {
	return time.Duration(config.DefaultTimeout) * time.Second
}

func commonFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func hasHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}
