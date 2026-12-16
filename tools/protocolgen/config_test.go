package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixture = `version: 1
defaults:
  access: session
  access_modes: [session, loopback]
  max_connections: 20
  handshake_timeout: 5s
fields:
  port: {label: Port, type: port, required: true, target: true}
  user: {label: User, type: string, required: true}
local_templates:
  local:
    host: loopback_host
    password: session_secret
protocols:
  example:
    name: Example
    module: example
    default_port: 12345
    env_prefix: DEMO
    local_template: local
    access_modes: [session]
    fields:
      - {ref: port, default: 1234}
      - {ref: user, required: false}
      - {key: password, label: Password, type: password, sensitive: true, required: true}
`

func TestResolve(t *testing.T) {
	c, err := parse([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Protocols[0]
	if p.ID != "example" || len(p.AccessModes) != 1 || len(p.Fields) != 3 || !p.Fields[0].IsRequired() || p.Fields[0].Default != "1234" || !p.Fields[0].Target || p.Fields[1].IsRequired() || p.Local[1].Source != "session_secret" {
		t.Fatal("incorrect expansion or order")
	}
}

func TestInvalidManifest(t *testing.T) {
	_, protocol, _ := strings.Cut(fixture, "protocols:\n")
	duplicate := strings.Replace(protocol, "  example:", "  other:", 1)
	if _, err := parse([]byte(fixture + duplicate)); err == nil || !strings.Contains(err.Error(), "默认端口") {
		t.Fatalf("expected duplicate port rejection, got %v", err)
	}
	for _, tc := range [][2]string{
		{"version: 1", "version: 2"},
		{"version: 1", "version: 1\nunknown: true"},
		{"version: 1", "version: 1\nversion: 1"},
		{"access: session", "access: loopback"},
		{"[session]", "[loopback]"},
		{"20", "0"},
		{"5s", "0s"},
		{"default_port: 12345", "default_port: 80"},
		{"module: example", "module: ../other"},
		{"env_prefix: DEMO", "env_prefix: 'bad-prefix'"},
		{"local_template: local", "local_template: absent"},
		{"password: session_secret", "password: upstream_password"},
		{"password: session_secret", "host: session_secret"},
		{"ref: port", "ref: missing"},
		{"ref: user", "ref: port"},
		{"ref: user", "ref: user, type: port"},
		{"sensitive: true", "sensitive: false"},
		{"sensitive: true", "sensitive: true, default: secret"},
		{"type: password", "type: unknown"},
		{"type: password", "type: password, required_with: missing"},
		{"default: 1234", "default: 99999"},
		{"version: 1", "version: 1\n---\nversion: 1"},
	} {
		bad := strings.Replace(fixture, tc[0], tc[1], 1)
		if _, err := parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", tc[1])
		}
	}
}

func TestSwiftLiteral(t *testing.T) {
	if got := swiftString("名\"\\(x)\x01\u2028"); got != "\"名\\\"\\\\(x)\\u{1}\\u{2028}\"" {
		t.Fatal("invalid Swift literal", got)
	}
}

func TestGenerateAndCheck(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "config"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config/protocols.yaml"), []byte(fixture), 0644); err != nil {
		t.Fatal(err)
	}
	if generate(root, false) == nil {
		t.Fatal("accepted missing module")
	}
	if err := os.MkdirAll(filepath.Join(root, "protocols/example"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := generate(root, false); err != nil {
		t.Fatal(err)
	}
	if err := generate(root, true); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{
		"internal/catalog/protocols_gen.go":      "DEMO",
		"internal/registry/registry_gen.go":      "mod_example.Start",
		"macos/Shared/Protocols.generated.swift": "(\"password\", .session_secret)",
		"docs/protocols.md":                      "DEMO_PASSWORD",
	} {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil || !strings.Contains(string(data), text) {
			t.Fatal(file, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "config/protocols.yaml"), []byte(strings.Replace(fixture, "DEMO", "NEW", 1)), 0644); err != nil {
		t.Fatal(err)
	}
	if generate(root, true) == nil {
		t.Fatal("stale catalog accepted")
	}
}

func TestCheckedInCatalog(t *testing.T) {
	if err := generate("../..", true); err != nil {
		t.Fatal(err)
	}
}
