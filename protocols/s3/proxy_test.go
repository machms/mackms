package s3

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/protocols/internal/objectstore"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func testS3Gateway(t *testing.T, mode string) (*objectstore.Gateway, net.Conn) {
	t.Helper()
	w := core.New(core.Profile{Kind: "s3", Access: "loopback", BucketMode: mode, Values: map[string]string{
		"endpoint": "https://objects.example:9000", "region": "us-east-1", "bucket": "test-bucket", "ak": "test-ak", "sk": "test-secret",
	}})
	g, err := gateway(w)
	if err != nil {
		t.Fatal(err)
	}
	c, p := net.Pipe()
	t.Cleanup(func() {
		c.Close()
		p.Close()
	})
	w.Sessions.Track(c)
	return g, c
}

func TestS3(t *testing.T) {
	for _, tc := range []struct{ mode, bucket, other string }{
		{"", "test-bucket", "files"},
		{"alias", "files", "test-bucket"},
		{"original", "test-bucket", "files"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			testS3Routes(t, tc.mode, tc.bucket, tc.other)
		})
	}
}

func TestUntilStoppedGrantHonorsSTSExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := core.New(core.Profile{Kind: "s3", Access: "session", Values: map[string]string{
			"endpoint": "objects.example", "region": "us-east-1", "bucket": "test-bucket",
			"ak": "test-ak", "sk": "test-secret", "token": "test-sts",
			"expires": time.Now().Add(time.Hour).Format(time.RFC3339),
		}})
		defer w.Close()
		g, err := gateway(w)
		if err != nil {
			t.Fatal(err)
		}
		c, peer := net.Pipe()
		defer peer.Close()
		if !w.Grant(core.Grant{ID: "local", Secret: "fixed", Expires: 0}) || !w.Sessions.Track(c) {
			t.Fatal("could not start fixed grant")
		}
		hits := 0
		g.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
			hits++
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})
		request := func() int {
			req := httptest.NewRequest("GET", "/test-bucket/item", nil)
			req.Host = c.LocalAddr().String()
			req.Header.Set("X-KMS-Session", "fixed")
			rec := httptest.NewRecorder()
			g.ServeHTTP(rec, req.WithContext(objectstore.ConnContext(req.Context(), c)))
			return rec.Code
		}
		if request() != http.StatusOK {
			t.Fatal("fresh STS rejected")
		}
		time.Sleep(time.Hour)
		if request() != http.StatusForbidden || hits != 1 {
			t.Fatal("expired STS reached upstream despite local grant remaining valid")
		}
		if _, err := gateway(w); err == nil {
			t.Fatal("accepted expired STS on restart")
		}
	})
}

func testS3Routes(t *testing.T, mode, bucket, other string) {
	g, c := testS3Gateway(t, mode)
	object := "one%2Ftwo%2Bthree%3Afour%40%20%25%E4%B8%AD"
	g.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://objects.example:9000/test-bucket/"+object ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-ak/") {
			t.Error("incorrect S3 path or signature")
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	request := func(method, path string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, nil)
		req.Host = c.LocalAddr().String()
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req.WithContext(objectstore.ConnContext(req.Context(), c)))
		if rec.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, rec.Code, want)
		}
	}
	request("HEAD", "/"+bucket+"/"+object, 200)
	request("GET", "/"+other+"?list-type=2", 403)
	request("PUT", "/"+other+"/key", 403)
	request("GET", "/"+bucket+"-extra/key", 403)
	request("GET", "/"+bucket+"%2Fkey", 403)
	request("GET", "/"+bucket+"/%2e%2e/other/key", 403)
}

func TestUploadFraming(t *testing.T) {
	g, c := testS3Gateway(t, "original")
	const payload = "object content\n\x00binary"
	hits := 0
	g.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		hits++
		got, err := io.ReadAll(r.Body)
		if err != nil || sha256.Sum256(got) != sha256.Sum256([]byte(payload)) ||
			r.Header.Get("X-Amz-Content-Sha256") != "UNSIGNED-PAYLOAD" {
			t.Fatal("plain object upload changed")
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	})
	for _, tc := range []struct{ header, value string }{
		{"X-Amz-Content-Sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"},
		{"X-Amz-Content-Sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"},
		{"X-Amz-Trailer", "x-amz-checksum-crc32"},
		{"X-Amz-Decoded-Content-Length", "12"},
		{"Content-Encoding", "aws-chunked"},
		{"", ""},
	} {
		req := httptest.NewRequest("PUT", "/test-bucket/object", strings.NewReader(payload))
		req.Host = c.LocalAddr().String()
		req.TransferEncoding, req.ContentLength = []string{"chunked"}, -1
		req.Header.Add("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		want := 200
		if tc.header != "" {
			req.Header.Add(tc.header, tc.value)
			want = 403
		}
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req.WithContext(objectstore.ConnContext(req.Context(), c)))
		if rec.Code != want {
			t.Errorf("%s: got %d, want %d", tc.header, rec.Code, want)
		}
	}
	if hits != 1 {
		t.Fatal("expected only the plain object to reach upstream", hits)
	}
}

func TestIncompleteAliasList(t *testing.T) {
	g, c := testS3Gateway(t, "alias")
	for _, large := range []bool{false, true} {
		body := "<ListBucketResult>"
		if large {
			body += strings.Repeat("<Contents/>", 600)
		}
		g.Transport = transportFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)),
				Header: http.Header{"Content-Type": {"application/xml"}}}, nil
		})
		req := httptest.NewRequest("GET", "/files?list-type=2", nil)
		req.Host = c.LocalAddr().String()
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				failure := recover()
				if large {
					if failure != http.ErrAbortHandler || rec.Body.Len() == 0 {
						t.Fatal("truncated response was not aborted", failure)
					}
				} else if failure != nil || rec.Code != 502 || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
					t.Fatal("expected an upstream error before the first write", failure, rec.Code)
				}
			}()
			g.ServeHTTP(rec, req.WithContext(objectstore.ConnContext(req.Context(), c)))
		}()
	}
}

func TestListObjectsV2(t *testing.T) {
	const ns = "http://s3.amazonaws.com/doc/2006-03-01/"
	for _, tc := range []struct {
		name, mode, bucket, payload, count, next string
		keys                                     []string
	}{
		{"empty", "alias", "files", "<KeyCount>0</KeyCount>", "0", "", nil},
		{"default", "", "test-bucket", "<KeyCount>0</KeyCount>", "0", "", nil},
		{"page", "alias", "files", `<KeyCount>1</KeyCount><Contents><Key>中文&amp;/a&lt;b</Key></Contents>
			<NextContinuationToken>a+b&amp;c=</NextContinuationToken>`, "1", "a+b&c=", []string{"中文&/a<b"}},
		{"original", "original", "test-bucket", "<KeyCount>0</KeyCount>", "0", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, c := testS3Gateway(t, tc.mode)
			body := `<ListBucketResult xmlns="` + ns + `"><Name>test-bucket</Name><Prefix>中文&amp;/</Prefix>` +
				tc.payload + "</ListBucketResult>"
			wantPath := "/test-bucket/"
			if tc.mode != "alias" {
				wantPath = "/test-bucket"
			}
			g.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != wantPath || r.URL.Query().Get("prefix") != "中文&/" ||
					!strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-ak/") {
					t.Error("incorrect S3 list path, query or signature")
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)),
					Header: http.Header{"Content-Length": {strconv.Itoa(len(body))}}}, nil
			})
			req := httptest.NewRequest("GET", "/"+tc.bucket+"?list-type=2&prefix=中文%26%2F", nil)
			req.Host = c.LocalAddr().String()
			rec := httptest.NewRecorder()
			g.ServeHTTP(rec, req.WithContext(objectstore.ConnContext(req.Context(), c)))
			if rec.Code != 200 {
				t.Fatal("list status", rec.Code)
			}
			if tc.mode != "alias" && (rec.Body.String() != body || rec.Header().Get("Content-Length") != strconv.Itoa(len(body))) {
				t.Fatal("original bucket list changed")
			}
			var got struct {
				XMLName               xml.Name
				Attrs                 []xml.Attr `xml:",any,attr"`
				Name                  string     `xml:"http://s3.amazonaws.com/doc/2006-03-01/ Name"`
				Prefix                string
				KeyCount              string
				NextContinuationToken string
				Keys                  []string `xml:"Contents>Key"`
			}
			if err := xml.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			// encoding/xml accepts duplicate xmlns attributes. Check the root explicitly.
			if got.XMLName != (xml.Name{Space: ns, Local: "ListBucketResult"}) ||
				len(got.Attrs) != 1 || got.Attrs[0] != (xml.Attr{Name: xml.Name{Local: "xmlns"}, Value: ns}) {
				t.Fatalf("unexpected list root or namespace declarations: %v %v", got.XMLName, got.Attrs)
			}
			if got.Name != tc.bucket || got.Prefix != "中文&/" || got.KeyCount != tc.count ||
				got.NextContinuationToken != tc.next || !slices.Equal(got.Keys, tc.keys) {
				t.Fatalf("incorrect list rewrite: %+v", got)
			}
		})
	}
}

func TestS3UpstreamTransport(t *testing.T) {
	doGet := func(t *testing.T, values map[string]string, roots *x509.CertPool) int {
		t.Helper()
		w := core.New(core.Profile{Kind: "s3", Access: "loopback", Values: values})
		w.Roots = roots
		t.Cleanup(w.Close)
		g, err := gateway(w)
		if err != nil {
			t.Fatal(err)
		}
		c, p := net.Pipe()
		t.Cleanup(func() {
			c.Close()
			p.Close()
		})
		w.Sessions.Track(c)
		req := httptest.NewRequest("GET", "/test-bucket/item", nil)
		req.Host = c.LocalAddr().String()
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req.WithContext(objectstore.ConnContext(req.Context(), c)))
		return rec.Code
	}

	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/test-bucket/item" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-ak/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer plainSrv.Close()

	plainAddr := plainSrv.Listener.Addr().String()
	for _, endpoint := range []string{"http://" + plainAddr, "https://" + plainAddr, plainAddr} {
		t.Run("plaintext/"+endpoint, func(t *testing.T) {
			code := doGet(t, map[string]string{
				"endpoint":           endpoint,
				"region":             "us-east-1",
				"bucket":             "test-bucket",
				"ak":                 "test-ak",
				"sk":                 "test-secret",
				"upstream_transport": "plaintext",
			}, nil)
			if code != http.StatusOK {
				t.Fatalf("endpoint %q: got %d, want 200", endpoint, code)
			}
		})
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		DNSNames:     []string{"s3.example.test"},
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	pin := hex.EncodeToString(sum[:])

	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/test-bucket/item" || !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=test-ak/") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	tlsAddr := tlsSrv.Listener.Addr().String()
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	t.Run("tls/untrusted", func(t *testing.T) {
		code := doGet(t, map[string]string{
			"endpoint": tlsAddr,
			"region":   "us-east-1",
			"bucket":   "test-bucket",
			"ak":       "test-ak",
			"sk":       "test-secret",
		}, nil)
		if code != http.StatusBadGateway {
			t.Fatalf("got %d, want 502", code)
		}
	})

	t.Run("tls/pinned", func(t *testing.T) {
		code := doGet(t, map[string]string{
			"endpoint":        tlsAddr,
			"region":          "us-east-1",
			"bucket":          "test-bucket",
			"ak":              "test-ak",
			"sk":              "test-secret",
			"tls_cert_sha256": pin,
		}, nil)
		if code != http.StatusOK {
			t.Fatalf("got %d, want 200", code)
		}
	})

	t.Run("tls/server_name_with_ca", func(t *testing.T) {
		code := doGet(t, map[string]string{
			"endpoint":        tlsAddr,
			"region":          "us-east-1",
			"bucket":          "test-bucket",
			"ak":              "test-ak",
			"sk":              "test-secret",
			"tls_server_name": "s3.example.test",
		}, pool)
		if code != http.StatusOK {
			t.Fatalf("got %d, want 200", code)
		}
	})
}
