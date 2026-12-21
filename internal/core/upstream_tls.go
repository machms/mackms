package core

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/machms/mackms/internal/catalog"
)

func (r *Runtime) supportsUpstreamTLSConfig() bool {
	spec, ok := catalog.Protocols[r.Config.Kind]
	if !ok {
		return false
	}
	_, has := spec.Field("upstream_transport")
	return has
}

// PlaintextUpstream is an explicit profile choice, never a handshake fallback.
func (r *Runtime) PlaintextUpstream() bool {
	return r.supportsUpstreamTLSConfig() && r.Config.Values["upstream_transport"] == "plaintext"
}

var errFingerprintMismatch = errors.New("certificate fingerprint mismatch")

func (r *Runtime) TLSConfig(host string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: r.Roots}
	if !r.supportsUpstreamTLSConfig() {
		return cfg
	}
	name := r.Config.Values["tls_server_name"]
	if name != "" {
		cfg.ServerName = name
	}
	pin := r.Config.Values["tls_cert_sha256"]
	if pin == "" {
		return cfg
	}
	pin = strings.ReplaceAll(pin, ":", "")
	// A verified, exact leaf pin supplies the server identity for private
	// certificates without a SAN. An explicit name is still mandatory if set.
	cfg.InsecureSkipVerify = true // Replace the platform verifier with the pin check below.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		certs := cs.PeerCertificates
		if len(certs) == 0 {
			return &tls.CertificateVerificationError{Err: errors.New("missing peer certificate")}
		}
		leaf := certs[0]
		sum := sha256.Sum256(leaf.Raw)
		if !strings.EqualFold(pin, hex.EncodeToString(sum[:])) {
			return &tls.CertificateVerificationError{UnverifiedCertificates: certs, Err: errFingerprintMismatch}
		}
		// Trust only that leaf, retaining validity and server-auth usage checks.
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			return &tls.CertificateVerificationError{UnverifiedCertificates: certs, Err: err}
		}
		return nil
	}
	return cfg
}

// Only fixed categories may reach the client or the diagnostic log.
func certificateCause(err error) string {
	var hostname x509.HostnameError
	var authority x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.Is(err, errFingerprintMismatch):
		return "fingerprint_mismatch"
	case errors.As(err, &hostname):
		return "hostname_mismatch"
	case errors.As(err, &authority):
		return "unknown_authority"
	case errors.As(err, &invalid):
		switch invalid.Reason {
		case x509.Expired:
			if invalid.Cert != nil && time.Now().Before(invalid.Cert.NotBefore) {
				return "not_yet_valid"
			}
			return "expired"
		case x509.IncompatibleUsage:
			return "incompatible_usage"
		}
	}
	return "invalid"
}

func TLSFailureMessage(err error) string {
	var cert *tls.CertificateVerificationError
	var header tls.RecordHeaderError
	switch {
	case errors.As(err, &cert):
		return "upstream TLS certificate verification failed (" + strings.ReplaceAll(certificateCause(cert.Err), "_", " ") + ")"
	case errors.As(err, &header):
		return "invalid upstream TLS record (check upstream transport and port)"
	}
	return ""
}
