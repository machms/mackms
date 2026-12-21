package catalog

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSharedProtocolFields(t *testing.T) {
	data, err := os.ReadFile("testdata/fields.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Kind, Key, Value string
		Valid            bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		f, ok := Protocols[c.Kind].Field(c.Key)
		if !ok || f.valid(c.Value) != c.Valid {
			t.Errorf("%s.%s %q: expected valid=%v", c.Kind, c.Key, c.Value, c.Valid)
		}
	}
}

func TestUpstreamTransport(t *testing.T) {
	base := map[string]map[string]string{
		"mysql": {"host": "db.example.test", "port": "3306", "username": "test", "password": "sample"},
		"redis": {"host": "cache.example.test", "port": "6379", "password": "sample"},
		"kafka": {"brokers": "a:9092", "mechanism": "PLAIN", "username": "test", "password": "sample"},
		"trino": {"host": "trino.example.test", "port": "8443", "username": "test", "auth": "PASSWORD", "password": "sample"},
		"s3":    {"endpoint": "objects.example.test:9000", "region": "us-east-1", "bucket": "test-bucket", "ak": "test-ak", "sk": "test-sk"},
	}
	for kind, values := range base {
		d := Protocols[kind]
		for _, mode := range []string{"", "tls", "plaintext"} {
			values["upstream_transport"] = mode
			if err := d.Validate(values); err != nil {
				t.Errorf("%s %q: %v", kind, mode, err)
			}
		}
		for key, value := range map[string]string{"tls_server_name": "svc.example.test", "tls_cert_sha256": strings.Repeat("ab", 32)} {
			values[key] = value
			if d.Validate(values) == nil {
				t.Errorf("%s: plaintext accepted with %s", kind, key)
			}
			delete(values, key)
		}
	}
}

func TestKafkaAndTrinoNoAuth(t *testing.T) {
	kafka := Protocols["kafka"]
	if err := kafka.Validate(map[string]string{"brokers": "a:9092", "mechanism": "NONE", "upstream_transport": "plaintext"}); err != nil {
		t.Fatalf("kafka NONE rejected: %v", err)
	}
	for _, bad := range []map[string]string{
		{"brokers": "a:9092", "mechanism": "NONE", "username": "u"},
		{"brokers": "a:9092", "mechanism": "NONE", "password": "p"},
		{"brokers": "a:9092", "mechanism": "PLAIN", "username": "u"},
		{"brokers": "a:9092", "mechanism": "PLAIN", "password": "p"},
	} {
		if kafka.Validate(bad) == nil {
			t.Errorf("kafka accepted invalid auth %v", bad)
		}
	}

	trino := Protocols["trino"]
	if err := trino.Validate(map[string]string{"host": "sql.example.test", "port": "8080", "username": "demo", "auth": "NONE", "upstream_transport": "plaintext"}); err != nil {
		t.Fatalf("trino NONE rejected: %v", err)
	}
	for _, bad := range []map[string]string{
		{"host": "sql.example.test", "port": "8080", "username": "demo", "auth": "NONE", "password": "secret"},
		{"host": "sql.example.test", "port": "8443", "username": "demo", "auth": "PASSWORD"},
		{"host": "sql.example.test", "port": "8443", "username": "demo", "auth": "JWT"},
	} {
		if trino.Validate(bad) == nil {
			t.Errorf("trino accepted invalid auth %v", bad)
		}
	}
}

func TestS3PlaintextEndpoint(t *testing.T) {
	s3 := Protocols["s3"]
	for _, endpoint := range []string{"http://127.0.0.1:9000", "https://objects.example:9000/", "objects.example:9000"} {
		for _, mode := range []string{"", "tls", "plaintext"} {
			v := map[string]string{"endpoint": endpoint, "region": "us-east-1", "bucket": "demo-bucket", "ak": "ak", "sk": "sk", "upstream_transport": mode}
			if err := s3.Validate(v); err != nil {
				t.Errorf("s3 endpoint=%q mode=%q rejected: %v", endpoint, mode, err)
			}
		}
	}
	oss := Protocols["aliyun-oss"]
	if oss.Validate(map[string]string{"endpoint": "http://oss-cn-hangzhou.aliyuncs.com", "region": "cn-hangzhou", "bucket": "demo-bucket", "ak": "ak", "sk": "sk"}) == nil {
		t.Error("aliyun-oss unexpectedly accepted http://")
	}
}

func TestCatalogValidation(t *testing.T) {
	values := map[string]string{"brokers": "a:9092", "mechanism": "PLAIN", "username": "test", "password": "sample"}
	d := Protocols["kafka"]
	if err := d.Validate(values); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{"brokers": "a:9092,,b:9092", "unknown": "value", "password": "", "username": strings.Repeat("x", 4097)} {
		old := values[key]
		values[key] = value
		if d.Validate(values) == nil {
			t.Errorf("unexpectedly accepted %s", key)
		}
		if old == "" {
			delete(values, key)
		} else {
			values[key] = old
		}
	}
}
