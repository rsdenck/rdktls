package security

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var (
	// domainLabel allows DNS labels; we keep validation strict to avoid argument injection.
	domainLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	groupName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
)

// ValidateDomain validates a domain or IP target. It rejects control chars, spaces, and shell metacharacters.
func ValidateDomain(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("domain is required")
	}
	if hasUnsafeChars(v) {
		return "", fmt.Errorf("domain contains invalid characters")
	}
	if ip := net.ParseIP(v); ip != nil {
		return v, nil
	}
	if strings.HasSuffix(v, ".") {
		v = strings.TrimSuffix(v, ".")
	}
	if len(v) > 253 {
		return "", fmt.Errorf("domain is too long")
	}
	labels := strings.Split(v, ".")
	if len(labels) < 1 {
		return "", fmt.Errorf("invalid domain")
	}
	for _, label := range labels {
		if label == "" || !domainLabel.MatchString(label) {
			return "", fmt.Errorf("invalid domain label %q", label)
		}
	}
	return v, nil
}

// ValidateServerName validates a TLS SNI server name. Empty is allowed (caller may default).
func ValidateServerName(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", nil
	}
	// SNI should be a DNS name; IPs are generally not valid SNI, but we reject unsafe chars regardless.
	if hasUnsafeChars(v) {
		return "", fmt.Errorf("servername contains invalid characters")
	}
	if net.ParseIP(v) != nil {
		return "", fmt.Errorf("servername must be a DNS name")
	}
	d, err := ValidateDomain(v)
	if err != nil {
		return "", fmt.Errorf("invalid servername: %w", err)
	}
	return d, nil
}

// ValidatePort validates a TCP port.
func ValidatePort(value int) (int, error) {
	if value < 1 || value > 65535 {
		return 0, fmt.Errorf("port must be between 1 and 65535")
	}
	return value, nil
}

// ValidatePortString parses and validates a TCP port string.
func ValidatePortString(value string) (int, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return 0, fmt.Errorf("port is required")
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid port: %w", err)
	}
	return ValidatePort(n)
}

// ValidateGroup validates a TLS group name (e.g., X25519MLKEM768).
func ValidateGroup(value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("group is required")
	}
	if !groupName.MatchString(v) {
		return "", fmt.Errorf("invalid group name %q", value)
	}
	return v, nil
}

// ValidateEngine validates an engine selector.
func ValidateEngine(value string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return "native", nil
	}
	switch v {
	case "native", "openssl", "wolfssl":
		return v, nil
	default:
		return "", fmt.Errorf("unsupported engine %q (expected native, openssl, or wolfssl)", value)
	}
}

// SanitizeForLog removes control characters from untrusted strings before logging.
func SanitizeForLog(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > 512 {
		return s[:512] + "...(truncated)"
	}
	return s
}

func hasUnsafeChars(v string) bool {
	for _, r := range v {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
		switch r {
		case ';', '|', '&', '$', '`', '>', '<', '(', ')', '{', '}', '[', ']', '!', '\\', '"', '\'', '*', '?', '~':
			return true
		}
	}
	return false
}
