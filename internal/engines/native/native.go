package native

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/rsdenck/rdktls/internal/core/models"
	"github.com/rsdenck/rdktls/internal/pqc"
	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

// Engine implements TLS assessment using Go crypto/tls.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string { return "native" }

func (e *Engine) computeCapability() pqc.Capability {
	groups, pqcSupported := supportedGroups()
	sigs := supportedSignatureSchemes()
	return pqc.Capability{
		Engine:       e.Name(),
		Available:    true,
		Version:      runtime.Version(),
		Groups:       groups,
		PQCSupported: pqcSupported,
		Signatures:   sigs,
		Notes:        nil,
	}
}

func (e *Engine) Detect(ctx context.Context) (pqc.Capability, error) {
	return e.computeCapability(), nil
}

// DetectWithEvidence returns capability with explicit evidence metadata.
func (e *Engine) DetectWithEvidence(ctx context.Context) (pqc.Capability, models.Evidence) {
	caps := e.computeCapability()
	ev := models.Evidence{
		Method:        "capability_detect",
		Target:        "runtime",
		Engine:        e.Name(),
		EngineVersion: "runtime",
		RawOutput:     "",
		Normalized: map[string]interface{}{
			"go_version":    runtime.Version(),
			"pqc_supported": caps.PQCSupported,
			"groups":        caps.Groups,
			"signatures":    caps.Signatures,
			"limitations":   caps.Notes,
		},
	}
	return caps, ev
}

func (e *Engine) Scan(ctx context.Context, target tlstypes.Target, opts tlstypes.ScanOptions) (tlstypes.ScanResult, error) {
	res := tlstypes.ScanResult{Target: target, Engine: e.Name()}
	cfg := baseTLSConfig(target)
	conn, verifyErr, err := dial(ctx, target, cfg, opts.Timeout)
	if err != nil {
		res.Error = err.Error()
		return res, nil
	}
	defer conn.Close()
	state := conn.ConnectionState()
	res.Connected = true
	res.TLSVersion = tlsVersionName(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	res.ALPN = state.NegotiatedProtocol
	res.ServerName = state.ServerName
	res.Verified = verifyErr == nil
	if verifyErr != nil {
		res.VerifyError = verifyErr.Error()
	}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		res.PeerCertSubject = leaf.Subject.String()
		res.PeerCertIssuer = leaf.Issuer.String()
		res.PeerCertNotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	if state.CurveID != 0 {
		res.PQCHint = curveName(state.CurveID)
		if isPQCCurve(state.CurveID) {
			res.Notes = append(res.Notes, "PQC/hybrid key exchange was negotiated")
		}
	}
	return res, nil
}

func (e *Engine) InspectCertificate(ctx context.Context, target tlstypes.Target, opts tlstypes.ScanOptions) (tlstypes.CertInfo, error) {
	info := tlstypes.CertInfo{Target: target, Engine: e.Name()}
	cfg := baseTLSConfig(target)
	conn, verifyErr, err := dial(ctx, target, cfg, opts.Timeout)
	if err != nil {
		info.Error = err.Error()
		return info, nil
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		info.Error = "no peer certificates presented"
		return info, nil
	}
	leaf := state.PeerCertificates[0]
	parsed := tlstypes.CertFromX509(leaf)
	info.Subject = parsed.Subject
	info.Issuer = parsed.Issuer
	info.SerialNumber = parsed.SerialNumber
	info.NotBefore = parsed.NotBefore
	info.NotAfter = parsed.NotAfter
	info.DNSNames = parsed.DNSNames
	info.SignatureAlg = parsed.SignatureAlg
	info.PublicKeyAlg = parsed.PublicKeyAlg
	info.Version = parsed.Version
	info.IsCA = parsed.IsCA
	info.Verified = verifyErr == nil
	if verifyErr != nil {
		info.VerifyError = verifyErr.Error()
	}
	for _, c := range state.PeerCertificates {
		info.ChainSubjects = append(info.ChainSubjects, c.Subject.String())
	}
	return info, nil
}

func (e *Engine) TestPQC(ctx context.Context, target tlstypes.Target, opts pqc.TestOptions) (pqc.Result, error) {
	res := pqc.Result{
		Domain:     target.Domain,
		Port:       target.Port,
		ServerName: target.ServerName,
		Engine:     e.Name(),
		Group:      opts.Group,
	}
	curveID, ok := curveIDFromName(opts.Group)
	if !ok {
		res.Error = fmt.Sprintf("group %q is not recognized by the native engine", opts.Group)
		res.Notes = append(res.Notes, "Use 'rdktls engines' to inspect available groups")
		return res, nil
	}
	cfg := baseTLSConfig(target)
	cfg.CurvePreferences = []tls.CurveID{curveID}
	cfg.MinVersion = tls.VersionTLS12
	conn, verifyErr, err := dial(ctx, target, cfg, opts.Timeout)
	if err != nil {
		res.Error = err.Error()
		res.Details = "handshake failed; group may be unsupported by runtime or peer"
		return res, nil
	}
	defer conn.Close()
	state := conn.ConnectionState()
	res.Connected = true
	res.TLSVersion = tlsVersionName(state.Version)
	res.Supported = state.CurveID == curveID
	if res.Supported {
		res.Details = fmt.Sprintf("negotiated group %s", curveName(state.CurveID))
	} else {
		res.Details = fmt.Sprintf("connected but negotiated %s instead of %s", curveName(state.CurveID), opts.Group)
	}
	if verifyErr != nil {
		res.Notes = append(res.Notes, "certificate verification warning: "+verifyErr.Error())
	}
	if !isPQCCurve(curveID) {
		res.Notes = append(res.Notes, "requested group is not PQC/hybrid; test validates group negotiation only")
	}
	return res, nil
}

func baseTLSConfig(target tlstypes.Target) *tls.Config {
	sni := target.ServerName
	if sni == "" {
		sni = target.Domain
	}
	// IP SNI is not set.
	if net.ParseIP(sni) != nil {
		sni = ""
	}
	return &tls.Config{
		ServerName: sni,
		MinVersion: tls.VersionTLS12,
		// Verification is performed manually after handshake so scans can report
		// connection and certificate details even when verification fails.
		InsecureSkipVerify: true, // #nosec G402 -- manual verification performed after handshake for diagnostic reporting
	}
}

func dial(ctx context.Context, target tlstypes.Target, cfg *tls.Config, timeout time.Duration) (*tls.Conn, error, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	addr := net.JoinHostPort(target.Domain, fmt.Sprintf("%d", target.Port))
	dialer := &net.Dialer{Timeout: timeout}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(timeout))
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, nil, err
	}
	verifyErr := verifyPeer(conn, cfg.ServerName)
	return conn, verifyErr, nil
}

func verifyPeer(conn *tls.Conn, serverName string) error {
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("no peer certificates")
	}
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	_, err = state.PeerCertificates[0].Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Intermediates: intermediates,
		Roots:         roots,
	})
	return err
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func curveName(id tls.CurveID) string {
	switch id {
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case tls.X25519:
		return "X25519"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	default:
		// Handle newer Go curve IDs by string if available.
		s := id.String()
		if s != "" && !strings.HasPrefix(s, "CurveID(") {
			return s
		}
		return fmt.Sprintf("CurveID(%d)", uint16(id))
	}
}

func curveIDFromName(name string) (tls.CurveID, bool) {
	n := strings.ToUpper(strings.TrimSpace(name))
	switch n {
	case "X25519":
		return tls.X25519, true
	case "P-256", "P256":
		return tls.CurveP256, true
	case "P-384", "P384":
		return tls.CurveP384, true
	case "P-521", "P521":
		return tls.CurveP521, true
	case "X25519MLKEM768":
		return tls.X25519MLKEM768, true
	default:
		// Try to match known PQC names from runtime string representation.
		for _, id := range allKnownCurves() {
			if strings.EqualFold(curveName(id), name) || strings.EqualFold(id.String(), name) {
				return id, true
			}
		}
		return 0, false
	}
}

func isPQCCurve(id tls.CurveID) bool {
	name := strings.ToUpper(curveName(id))
	return strings.Contains(name, "MLKEM") || strings.Contains(name, "KYBER")
}

func supportedGroups() ([]string, bool) {
	ids := allKnownCurves()
	groups := make([]string, 0, len(ids))
	pqc := false
	for _, id := range ids {
		name := curveName(id)
		groups = append(groups, name)
		if isPQCCurve(id) {
			pqc = true
		}
	}
	return groups, pqc
}

func allKnownCurves() []tls.CurveID {
	// Include standard and known PQC IDs; runtime may not support all.
	candidates := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519MLKEM768}
	// Add SecP256r1MLKEM768/SecP384r1MLKEM1024 if present in this Go version via constant names isn't possible dynamically;
	// we probe by checking their String() isn't just CurveID(n) when known IDs are used. Go 1.24 has X25519MLKEM768.
	// Also try common post-quantum curve IDs from newer Go versions.
	for _, id := range []tls.CurveID{tls.CurveID(25497), tls.CurveID(25498)} {
		s := id.String()
		if s != "" && !strings.HasPrefix(s, "CurveID(") {
			candidates = append(candidates, id)
		}
	}
	seen := map[tls.CurveID]bool{}
	out := make([]tls.CurveID, 0, len(candidates))
	for _, id := range candidates {
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func supportedSignatureSchemes() []string {
	// Static informative list; actual support depends on cert/key/runtime.
	return []string{"ECDSAWithP256AndSHA256", "ECDSAWithP384AndSHA384", "ECDSAWithP521AndSHA512", "PSSWithSHA256", "PSSWithSHA384", "PSSWithSHA512", "PKCS1WithSHA256"}
}
