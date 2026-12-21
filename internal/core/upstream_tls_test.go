package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestUpstreamTLSDefaults(t *testing.T) {
	for _, kind := range []string{"mysql", "redis", "kafka", "trino", "s3", "aliyun-oss"} {
		values := map[string]string{}
		w := New(Profile{Kind: kind, Values: values})
		defer w.Close()
		for _, mode := range []string{"", "tls", "unknown"} {
			values["upstream_transport"] = mode
			cfg := w.TLSConfig("127.0.0.1")
			if w.PlaintextUpstream() || cfg.InsecureSkipVerify || cfg.ServerName != "127.0.0.1" || cfg.MinVersion < tls.VersionTLS12 {
				t.Fatalf("%s unexpectedly relaxed TLS for %q", kind, mode)
			}
		}
		supportsCustomTLS := kind != "aliyun-oss"
		values["tls_server_name"] = "db.example.test"
		cfg := w.TLSConfig("127.0.0.1")
		if (cfg.ServerName == "db.example.test") != supportsCustomTLS || cfg.InsecureSkipVerify {
			t.Fatalf("%s applied the wrong name policy", kind)
		}
		values["upstream_transport"] = "plaintext"
		if w.PlaintextUpstream() != supportsCustomTLS {
			t.Fatalf("%s applied the wrong transport policy", kind)
		}
	}
}

func TestPinnedCertificateWithoutSAN(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, tc := range []struct {
		name, cause string
		start, end  time.Time
		usage       x509.ExtKeyUsage
	}{
		{"valid", "", now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageServerAuth},
		{"expired", "expired", now.Add(-2 * time.Hour), now.Add(-time.Hour), x509.ExtKeyUsageServerAuth},
		{"future", "not_yet_valid", now.Add(time.Hour), now.Add(2 * time.Hour), x509.ExtKeyUsageServerAuth},
		{"client only", "incompatible_usage", now.Add(-time.Hour), now.Add(time.Hour), x509.ExtKeyUsageClientAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{
				SerialNumber: big.NewInt(1), NotBefore: tc.start, NotAfter: tc.end,
				ExtKeyUsage: []x509.ExtKeyUsage{tc.usage},
			}
			der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			pin := fmt.Sprintf("% X", sha256.Sum256(der))
			w := New(Profile{Kind: "redis", Values: map[string]string{"tls_cert_sha256": strings.ReplaceAll(pin, " ", ":")}})
			defer w.Close()
			cfg := w.TLSConfig("127.0.0.1")
			if cfg.VerifyConnection == nil || cfg.VerifyConnection(tls.ConnectionState{}) == nil {
				t.Fatal("missing certificate accepted")
			}
			err = cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}})
			if tc.cause == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			var cert *tls.CertificateVerificationError
			if !errors.As(err, &cert) || certificateCause(cert.Err) != tc.cause {
				t.Fatalf("expected %s, got %v", tc.cause, err)
			}
		})
	}
}
