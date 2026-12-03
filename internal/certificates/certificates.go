package certificates

import (
	"crypto/x509"

	tlstypes "github.com/rsdenck/rdktls/internal/tls"
)

// FromX509 converts an x509 certificate into a normalized CertInfo.
func FromX509(cert *x509.Certificate) tlstypes.CertInfo {
	return tlstypes.CertFromX509(cert)
}
