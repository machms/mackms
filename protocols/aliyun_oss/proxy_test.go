package aliyun_oss

import (
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/protocols/internal/objectstore"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOSS(t *testing.T) {
	t.Run("default", func(t *testing.T) { testOSS(t, "", "/test-bucket", "/files") })
	t.Run("alias", func(t *testing.T) { testOSS(t, "alias", "/files", "/test-bucket") })
	t.Run("original", func(t *testing.T) { testOSS(t, "original", "/test-bucket", "/files") })
}

func testOSS(t *testing.T, mode, root, other string) {
	w := core.New(core.Profile{Kind: "aliyun-oss", Access: "session", BucketMode: mode, Values: map[string]string{
		"endpoint": "oss-cn-hangzhou.aliyuncs.com", "region": "cn-hangzhou", "bucket": "test-bucket", "ak": "test-ak", "sk": "test-sk",
	}})
	w.Sessions.Grant("one", "local-only")
	g, err := gateway(w)
	if err != nil {
		t.Fatal(err)
	}
	c, p := net.Pipe()
	defer c.Close()
	defer p.Close()
	w.Sessions.Track(c)
	count := 0
	const upstreamList = `<ListBucketResult><Name>test-bucket</Name>
				<Contents><Key>中文&amp;key</Key><Owner><Name>nested</Name></Owner></Contents></ListBucketResult>`
	g.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		count++
		if r.URL.Host != "test-bucket.oss-cn-hangzhou.aliyuncs.com" || r.URL.Scheme != "https" ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "OSS4-HMAC-SHA256 Credential=test-ak/") ||
			r.Header.Get("X-KMS-Session") != "" || r.Header.Get("X-Oss-Security-Token") != "" {
			t.Fatal("upstream must receive a new OSS signature only")
		}
		if r.URL.Path == "/" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(upstreamList))}, nil
		}
		if r.URL.Path != "/a//中文 x+:@" || r.URL.EscapedPath() != "/a%2F/%E4%B8%AD%E6%96%87%20x%2B%3A%40" || r.Header.Get("Range") != "bytes=0-2" {
			t.Fatal("path or range mismatch")
		}
		return &http.Response{StatusCode: 206, Body: io.NopCloser(strings.NewReader("abc"))}, nil
	})
	test := func(path, token string, want int) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Host = c.LocalAddr().String()
		req = req.WithContext(objectstore.ConnContext(req.Context(), c))
		req.Header.Set("Range", "bytes=0-2")
		req.Header.Set("X-KMS-Session", token)
		req.Header.Set("X-Oss-Security-Token", "local")
		req.Header.Set("Authorization", "caller")
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("unexpected result %s %d", path, rec.Code)
		}
		return rec
	}
	test(root+"/item", "wrong", 403)
	test("/other/item", "local-only", 403)
	test(other+"/item", "local-only", 403)
	test(other+"?list-type=2", "local-only", 403)
	test(root+"-extra/item", "local-only", 403)
	test(root+"%2Fitem", "local-only", 403)
	test(root+"/%2e%2e/other/item", "local-only", 403)
	test(root+"/x%5C..%5Cy", "local-only", 403)
	test(root+"/item?acl", "local-only", 403)
	test(root+"/item?Signature=x", "local-only", 403)
	if test(root+"/a%2F/%E4%B8%AD%E6%96%87%20x%2B%3A%40", "local-only", 206).Body.String() != "abc" {
		t.Fatal("body")
	}
	var list struct {
		XMLName xml.Name
		Name    string
		Key     string `xml:"Contents>Key"`
		Owner   string `xml:"Contents>Owner>Name"`
	}
	body := test(root+"/?list-type=2", "local-only", 200).Body
	if mode != "alias" && body.String() != upstreamList {
		t.Fatal("original bucket list changed")
	}
	if err := xml.Unmarshal(body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.XMLName != (xml.Name{Local: "ListBucketResult"}) || "/"+list.Name != root ||
		list.Key != "中文&key" || list.Owner != "nested" {
		t.Fatalf("incorrect OSS list rewrite: %+v", list)
	}
	if count != 2 {
		t.Fatal("forbidden requests escaped")
	}
}

func TestOSSIgnoresPlaintextUpstream(t *testing.T) {
	w := core.New(core.Profile{Kind: "aliyun-oss", Access: "loopback", Values: map[string]string{
		"endpoint":           "oss-cn-hangzhou.aliyuncs.com",
		"region":             "cn-hangzhou",
		"bucket":             "test-bucket",
		"ak":                 "test-ak",
		"sk":                 "test-sk",
		"upstream_transport": "plaintext",
		"tls_server_name":    "other.example.test",
	}})
	defer w.Close()
	if w.PlaintextUpstream() {
		t.Fatal("aliyun-oss unexpectedly allowed plaintext upstream")
	}
	g, err := gateway(w)
	if err != nil {
		t.Fatal(err)
	}
	c, p := net.Pipe()
	defer c.Close()
	defer p.Close()
	w.Sessions.Track(c)
	var gotScheme string
	g.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		gotScheme = r.URL.Scheme
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	})
	req := httptest.NewRequest("GET", "/test-bucket/item", nil)
	req.Host = c.LocalAddr().String()
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req.WithContext(objectstore.ConnContext(req.Context(), c)))
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rec.Code)
	}
	if gotScheme != "https" {
		t.Fatalf("got scheme %q, want https", gotScheme)
	}
}
