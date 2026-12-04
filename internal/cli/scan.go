package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/config"
	"github.com/rsdenck/rdktls/internal/core/models"
	"github.com/rsdenck/rdktls/internal/security"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

type scanArgs struct {
	Domain     string
	Port       int
	ServerName string
	Engine     string
}

func (a *App) runScan(ctx context.Context, g GlobalOptions, args []string) int {
	if g.Help || hasHelp(args) {
		a.printScanUsage()
		return ExitOK
	}
	parsed, err := parseScanArgs(args)
	if err != nil {
		a.errf("Error: %v\n\n", err)
		a.printScanUsage()
		return ExitUsage
	}
	if parsed.Domain == "" {
		a.errf("%s", scanMissingDomainMessage)
		return ExitUsage
	}

	d, err := security.ValidateDomain(parsed.Domain)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	p, err := security.ValidatePort(parsed.Port)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	sni, err := security.ValidateServerName(parsed.ServerName)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	en, err := security.ValidateEngine(parsed.Engine)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}
	eng, err := a.Registry.Get(en)
	if err != nil {
		a.errf("scan: %v\n", err)
		return ExitUsage
	}

	target := tlstypes.Target{Domain: d, Port: p, ServerName: sni}
	a.infof(g, "Scanning %s:%d (engine=%s)...\n", d, p, en)
	res, err := eng.Scan(ctx, target, tlstypes.ScanOptions{Engine: en, Timeout: defaultTimeout()})
	if err != nil {
		if isCanceled(err) {
			a.errf("scan: canceled\n")
			return ExitCanceled
		}
		a.errf("scan: %v\n", err)
		return ExitError
	}

	// Build evidence for this scan
	evidence := models.Evidence{
		Method:        "native_tls_handshake",
		Target:        fmt.Sprintf("%s:%d", d, p),
		Engine:        en,
		EngineVersion: "runtime",
		RawOutput:     "",
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
	}
	if res.Connected {
		evidence.Confidence = "high"
		evidence.Normalized = map[string]interface{}{
			"tls_version":         res.TLSVersion,
			"cipher_suite":        res.CipherSuite,
			"alpn":                res.ALPN,
			"server_name":         res.ServerName,
			"verified":            res.Verified,
			"peer_cert_subject":   res.PeerCertSubject,
			"peer_cert_issuer":    res.PeerCertIssuer,
			"peer_cert_not_after": res.PeerCertNotAfter,
			"pqc_hint":            res.PQCHint,
			"notes":               res.Notes,
		}
	} else {
		evidence.Confidence = "low"
		evidence.Limitations = "no TLS connection established"
	}

	a.printScanResult(g, res)
	fmt.Fprintln(a.Out, "---\nEvidence: method=", evidence.Method, " confidence=", evidence.Confidence, " target=", evidence.Target, "\n---")
	if res.Error != "" {
		return ExitError
	}
	return ExitOK
}

const scanMissingDomainMessage = `Error: target domain is required.

Usage:
  rdktls scan <domain> [options]
  rdktls scan --domain <domain> [options]

Examples:
  rdktls scan denck.pro
  rdktls scan denck.pro --port 443
  rdktls scan --domain denck.pro --engine native
`

func (a *App) printScanUsage() {
	fmt.Fprint(a.Out, `Usage:
  rdktls scan <domain> [options]
  rdktls scan --domain <domain> [options]

Examples:
  rdktls scan denck.pro
  rdktls scan denck.pro --port 443
  rdktls scan --domain denck.pro --engine native
`)
}

func parseScanArgs(args []string) (scanArgs, error) {
	out := scanArgs{Port: config.DefaultPort, Engine: "native"}
	var (
		domainFlag    string
		domainFlagSet bool
		posDomain     string
		posDomainSet  bool
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			for j := i + 1; j < len(args); j++ {
				if posDomainSet {
					return scanArgs{}, fmt.Errorf("unexpected argument: %s", args[j])
				}
				posDomain = args[j]
				posDomainSet = true
			}
			break
		}
		if strings.HasPrefix(arg, "-") {
			name, value, hasValue := splitFlag(arg)
			switch name {
			case "h", "help":
				// handled by caller
				continue
			case "domain":
				v, next, err := flagValue(args, i, name, value, hasValue)
				if err != nil {
					return scanArgs{}, err
				}
				if domainFlagSet {
					return scanArgs{}, fmt.Errorf("duplicate flag: --domain")
				}
				domainFlag = v
				domainFlagSet = true
				i = next
			case "port":
				v, next, err := flagValue(args, i, name, value, hasValue)
				if err != nil {
					return scanArgs{}, err
				}
				p, err := strconv.Atoi(v)
				if err != nil {
					return scanArgs{}, fmt.Errorf("invalid value for --port: %s", v)
				}
				out.Port = p
				i = next
			case "servername":
				v, next, err := flagValue(args, i, name, value, hasValue)
				if err != nil {
					return scanArgs{}, err
				}
				out.ServerName = v
				i = next
			case "engine":
				v, next, err := flagValue(args, i, name, value, hasValue)
				if err != nil {
					return scanArgs{}, err
				}
				out.Engine = v
				i = next
			default:
				return scanArgs{}, fmt.Errorf("unknown flag: %s", arg)
			}
			continue
		}

		if posDomainSet {
			return scanArgs{}, fmt.Errorf("unexpected argument: %s", arg)
		}
		posDomain = arg
		posDomainSet = true
	}

	if domainFlagSet && posDomainSet && domainFlag != posDomain {
		return scanArgs{}, fmt.Errorf("conflicting domains: positional %q and --domain %q", posDomain, domainFlag)
	}
	if domainFlagSet {
		out.Domain = domainFlag
	} else if posDomainSet {
		out.Domain = posDomain
	}
	return out, nil
}

func splitFlag(arg string) (name string, value string, hasValue bool) {
	a := strings.TrimLeft(arg, "-")
	if i := strings.IndexByte(a, '='); i >= 0 {
		return a[:i], a[i+1:], true
	}
	return a, "", false
}

func flagValue(args []string, i int, name, value string, hasValue bool) (string, int, error) {
	if hasValue {
		if value == "" {
			return "", i, fmt.Errorf("flag needs a value: --%s", name)
		}
		return value, i, nil
	}
	if i+1 >= len(args) {
		return "", i, fmt.Errorf("flag needs a value: --%s", name)
	}
	if args[i+1] == "" {
		return "", i + 1, fmt.Errorf("flag needs a value: --%s", name)
	}
	return args[i+1], i + 1, nil
}

func (a *App) printScanResult(g GlobalOptions, res tlstypes.ScanResult) {
	fmt.Fprintln(a.Out, "Target:     ", netTarget(res.Target))
	fmt.Fprintln(a.Out, "Engine:     ", res.Engine)
	fmt.Fprintln(a.Out, "Connected:  ", boolStr(res.Connected))
	if res.TLSVersion != "" {
		fmt.Fprintln(a.Out, "TLS:        ", res.TLSVersion)
	}
	if res.CipherSuite != "" {
		fmt.Fprintln(a.Out, "Cipher:     ", res.CipherSuite)
	}
	if res.ALPN != "" {
		fmt.Fprintln(a.Out, "ALPN:       ", res.ALPN)
	}
	if res.ServerName != "" {
		fmt.Fprintln(a.Out, "SNI:        ", res.ServerName)
	}
	if res.PeerCertSubject != "" {
		fmt.Fprintln(a.Out, "Cert Subject:", res.PeerCertSubject)
	}
	if res.PeerCertIssuer != "" {
		fmt.Fprintln(a.Out, "Cert Issuer:", res.PeerCertIssuer)
	}
	if res.PeerCertNotAfter != "" {
		fmt.Fprintln(a.Out, "Cert Expiry:", res.PeerCertNotAfter)
	}
	fmt.Fprintln(a.Out, "Verified:   ", boolStr(res.Verified))
	if res.VerifyError != "" {
		fmt.Fprintln(a.Out, "Verify Err: ", res.VerifyError)
	}
	if res.PQCHint != "" {
		fmt.Fprintln(a.Out, "PQC Hint:   ", res.PQCHint)
	}
	for _, n := range res.Notes {
		fmt.Fprintln(a.Out, "Note:       ", n)
	}
	if res.Error != "" {
		fmt.Fprintln(a.Out, "Error:      ", res.Error)
	}
}

func netTarget(t tlstypes.Target) string {
	return t.Domain + ":" + strconv.Itoa(t.Port)
}

func boolStr(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}
