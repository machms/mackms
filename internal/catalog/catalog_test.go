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
	for _, kind := range []string{"mysql", "redis"} {
		d := Protocols[kind]
		values := map[string]string{"host": "db.example.test", "port": "1234", "username": "test", "password": "sample"}
		for _, mode := range []string{"", "tls", "plaintext"} {
			values["upstream_transport"] = mode
			if err := d.Validate(values); err != nil {
				t.Errorf("%s %q: %v", kind, mode, err)
			}
		}
		for key, value := range map[string]string{"tls_server_name": "db.example.test", "tls_cert_sha256": strings.Repeat("ab", 32)} {
			values[key] = value
			if d.Validate(values) == nil {
				t.Errorf("%s: plaintext accepted with %s", kind, key)
			}
			delete(values, key)
		}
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
