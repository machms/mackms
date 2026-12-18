package objectstore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/signer"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

func (g *Gateway) authorize(c net.Conn, r *http.Request) bool {
	if g.worker.Config.Access == "loopback" {
		return g.worker.Sessions.Authorize(c, "", "")
	}
	if tokens := r.Header.Values("X-KMS-Session"); len(tokens) != 0 {
		return len(tokens) == 1 && (g.worker.Sessions.Authorize(c, "", tokens[0]) || g.worker.Sessions.Authorize(c, "mackms", tokens[0]))
	}
	if len(r.Header.Values("Authorization")) != 1 {
		return false
	}
	algorithm, params, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok {
		return false
	}
	parts := map[string]string{}
	for item := range strings.SplitSeq(params, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(item), "=")
		if !ok || v == "" || parts[k] != "" {
			return false
		}
		parts[k] = v
	}
	id, scope, ok := strings.Cut(parts["Credential"], "/")
	if !ok || len(parts["Signature"]) != 64 {
		return false
	}
	secret, ok := g.worker.Sessions.Lookup(id)
	if !ok {
		return false
	}
	region := g.worker.Config.Values["region"]
	clone := r.Clone(r.Context())
	clone.Header.Del("Authorization")
	clone.URL.Host = r.Host
	clone.URL.Scheme = "http"
	// Recompute with the same SDK as an ordinary client. Never reuse the
	// client request, signing scope, token or any signing headers upstream.
	name := "X-Amz-Date"
	if g.worker.Config.Kind == "aliyun-oss" {
		name = "X-Oss-Date"
	}
	when, err := time.Parse("20060102T150405Z", r.Header.Get(name))
	if err != nil || len(r.Header.Values(name)) != 1 || time.Since(when).Abs() > 5*time.Minute {
		return false
	}
	date := when.Format("20060102")
	switch g.worker.Config.Kind {
	case "s3":
		if algorithm != "AWS4-HMAC-SHA256" || scope != date+"/"+region+"/s3/aws4_request" || len(parts) != 3 {
			return false
		}
		signed := strings.Split(parts["SignedHeaders"], ";")
		if !slices.Contains(signed, "host") || !slices.Contains(signed, "x-amz-date") {
			return false
		}
		for k := range clone.Header {
			if !slices.Contains(signed, strings.ToLower(k)) {
				clone.Header.Del(k)
			}
		}
		if !slices.Contains(signed, "content-length") {
			clone.ContentLength = 0
		}
		payload := r.Header.Get("X-Amz-Content-Sha256")
		if len(r.Header.Values("X-Amz-Content-Sha256")) != 1 {
			return false
		}
		if payload != "UNSIGNED-PAYLOAD" {
			digest, e := hex.DecodeString(payload)
			if e != nil || len(digest) != sha256.Size {
				return false
			}
			if r.ContentLength == 0 {
				if !hmac.Equal(sha256.New().Sum(nil), digest) {
					return false
				}
			} else {
				r.Body = &checkedReader{ReadCloser: r.Body, hash: sha256.New(), want: digest, left: r.ContentLength}
			}
		}
		err = v4.NewSigner().SignHTTP(r.Context(), aws.Credentials{AccessKeyID: id, SecretAccessKey: secret}, clone, payload, "s3", region, when, func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	case "aliyun-oss":
		if algorithm != "OSS4-HMAC-SHA256" || scope != date+"/"+region+"/oss/aliyun_v4_request" || r.Header.Get("X-Oss-Content-Sha256") != "UNSIGNED-PAYLOAD" {
			return false
		}
		product, bucket := "oss", g.clientBucket
		key := strings.TrimPrefix(r.URL.Path, "/"+bucket+"/")
		if key == r.URL.Path {
			key = ""
		}
		creds := credentials.Credentials{AccessKeyID: id, AccessKeySecret: secret}
		ctx := signer.SigningContext{Request: clone, Credentials: &creds, Region: &region, Product: &product, Bucket: &bucket, Key: &key, Time: when}
		if extra := parts["AdditionalHeaders"]; extra != "" {
			ctx.AdditionalHeaders = strings.Split(extra, ";")
			if slices.Contains(ctx.AdditionalHeaders, "host") {
				clone.Header.Set("Host", r.Host)
			}
		}
		err = (&signer.SignerV4{}).Sign(r.Context(), &ctx)
	default:
		return false
	}
	expected := strings.ReplaceAll(clone.Header.Get("Authorization"), ", ", ",")
	actual := strings.ReplaceAll(r.Header.Get("Authorization"), ", ", ",")
	if err != nil || !hmac.Equal([]byte(expected), []byte(actual)) {
		return false
	}
	_, ok = g.worker.Sessions.AuthorizeLogin(c, id, secret)
	return ok
}

// Withhold the last block on a mismatched digest. A truncated PUT must
// never complete successfully at the upstream, even with Content-Length.
type checkedReader struct {
	io.ReadCloser
	hash hash.Hash
	want []byte
	left int64
}

func (b *checkedReader) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.hash.Write(p[:n])
	b.left -= int64(n)
	if (b.left == 0 || err == io.EOF) && !hmac.Equal(b.want, b.hash.Sum(nil)) {
		return 0, errors.New("invalid payload hash")
	}
	return n, err
}
