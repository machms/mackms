package objectstore

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/signer"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/machms/mackms/internal/core"
)

type localTransport func(*http.Request) (*http.Response, error)

func (fn localTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestNativeSessionSignatures(t *testing.T) {
	for _, kind := range []string{"s3", "aliyun-oss"} {
		for _, fixed := range []bool{false, true} {
			r := core.New(core.Profile{Kind: kind, Access: "session", BucketMode: "alias", Values: map[string]string{"bucket": "true-bucket", "region": "us-east-1"}})
			c, peer := net.Pipe()
			t.Cleanup(func() { r.Close(); peer.Close() })
			id, secret, user := "testing", "secret-for-local", ""
			if fixed {
				user = "mackms"
			}
			if !r.Sessions.Track(c) || !r.Grant(core.Grant{ID: id, Username: user, Secret: secret}) {
				t.Fatal("setup")
			}
			if user == "" {
				user = id
			}
			g, err := New(r, "example.test", "", func(req *http.Request, _ string) error {
				if req.Header.Get("Authorization") != "" || req.Header.Get("X-Amz-Date") != "" || req.Header.Get("X-Oss-Date") != "" || req.Header.Get("X-KMS-Session") != "" {
					t.Error("local credentials left worker")
				}
				req.Header.Set("Authorization", "upstream-signature")
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			g.Transport = localTransport(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("Authorization") != "upstream-signature" {
					t.Error("missing upstream signature")
				}
				return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(http.NoBody)}, nil
			})
			for _, tc := range []string{"valid", "stale", "tampered", "wrong", "legacy", "revoked"} {
				req := httptest.NewRequest("GET", "/files/example%20key", nil)
				req.Host = c.LocalAddr().String()
				req.URL.Scheme, req.URL.Host = "http", req.Host
				date := time.Now()
				if tc == "stale" {
					date = date.Add(-time.Hour)
				}
				sk := secret
				if tc == "wrong" {
					sk = "another-secret"
				}
				if tc == "legacy" {
					req.Header.Set("X-KMS-Session", sk)
				} else if kind == "s3" {
					req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
					err = v4.NewSigner().SignHTTP(req.Context(), aws.Credentials{AccessKeyID: user, SecretAccessKey: sk}, req, "UNSIGNED-PAYLOAD", "s3", "us-east-1", date, func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
				} else {
					bucket, key, product, region := "files", "example key", "oss", "us-east-1"
					auth := credentials.Credentials{AccessKeyID: user, AccessKeySecret: sk}
					err = (&signer.SignerV4{}).Sign(req.Context(), &signer.SigningContext{Request: req, Credentials: &auth, Region: &region, Product: &product, Bucket: &bucket, Key: &key, Time: date})
				}
				if err != nil {
					t.Fatal(err)
				}
				req.URL.Scheme, req.URL.Host = "", ""
				if tc == "tampered" {
					req.URL.Path = "/files/different"
				}
				if tc == "revoked" {
					r.Revoke(id)
				}
				out := httptest.NewRecorder()
				g.ServeHTTP(out, req.WithContext(ConnContext(req.Context(), c)))
				if (tc == "valid" || tc == "legacy") != (out.Code == 200) {
					t.Errorf("%s fixed=%v %s got %d", kind, fixed, tc, out.Code)
				}
			}
		}
	}
}
