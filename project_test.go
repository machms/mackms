package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/machms/mackms/internal/catalog"
)

func TestCLIPublicNames(t *testing.T) {
	for _, phrase := range []string{"mkms run -p orders-dev -- python ./xx.py", "MacKMS.app", "kms.yaml", "kms.toml", "kms://", "proxy://"} {
		if !strings.Contains(help, phrase) {
			t.Fatalf("missing usage text %q", phrase)
		}
	}
	if strings.Contains(help, "\n  kms ") || strings.Contains(help, "mkms://") {
		t.Fatal("command and reference names changed inconsistently")
	}
	if err := cli([]string{"bad-command"}, nil); err == nil || !strings.Contains(err.Error(), "mkms help") {
		t.Fatal("wrong help command")
	}
	if _, _, _, err := plan(nil, nil); err == nil || !strings.Contains(err.Error(), "mkms run") {
		t.Fatal("wrong run command")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := os.Stdout
	os.Stdout = w
	err = cli([]string{"version"}, nil)
	os.Stdout = old
	w.Close()
	out, readErr := io.ReadAll(r)
	if err != nil || readErr != nil || string(out) != "mkms "+buildVersion+"\n" {
		t.Fatalf("unexpected version output %q", out)
	}
}

func TestRejectInvalidFieldsBeforePrompt(t *testing.T) {
	for _, list := range []string{"one,one", "one,bad-name", "one," + strings.Repeat("x", 129)} {
		err := edit("secret", "add", []string{"demo", "--fields", list}, nil, func(string) (string, error) {
			t.Fatal("prompted for a secret before validating field names")
			return "", nil
		})
		if err == nil {
			t.Error("accepted invalid field list")
		}
	}
}

func TestConfigInputLimits(t *testing.T) {
	for _, ref := range []string{"kms://-demo/field", "kms://" + strings.Repeat("x", 129) + "/field",
		"proxy://db/" + strings.Repeat("a", 129)} {
		if (references{}).add("KEY", ref) == nil {
			t.Error("accepted invalid alias or field")
		}
	}
	file := filepath.Join(t.TempDir(), "refs")
	if err := os.WriteFile(file, []byte(strings.Repeat("#\n", maxConfigBytes/2+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if (references{}).file(file) == nil {
		t.Error("accepted oversized reference file")
	}
	data := "version: 1\nscripts:\n  app: [test, \"a\\0b\"]"
	if _, err := (references{}).script(strings.NewReader(data), "app", "kms.yaml"); err == nil {
		t.Error("accepted embedded NUL in argv")
	}
}

func TestRunRechecksTargetAfterAuthorization(t *testing.T) {
	for _, retarget := range []bool{false, true} {
		tmp := t.TempDir()
		target, link := filepath.Join(tmp, "a"), filepath.Join(tmp, "cli")
		if err := os.WriteFile(target, nil, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		real, err := filepath.EvalSymlinks(target)
		if err != nil {
			t.Fatal(err)
		}
		err = run([]string{"--env", "DEMO=kms://dev/key", "--", link}, func(q request) (reply, error) {
			if q.Argv[0] != real {
				t.Fatal("prompt must include the actual target", q.Argv[0])
			}
			if retarget {
				// A different name for the same inode must still invalidate the prompt.
				other := filepath.Join(tmp, "other")
				if err := os.Link(target, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(other, link); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Chmod(target, 0500); err != nil {
				t.Fatal(err)
			}
			return reply{Env: map[string]string{"DEMO": "sample"}}, nil
		})
		if err == nil || (!strings.Contains(err.Error(), "授权期间") && !strings.Contains(err.Error(), "during authorization")) {
			t.Fatalf("unexpected result: %v", err)
		}
	}
}

func TestExamples(t *testing.T) {
	file, err := os.Open("docs/examples/kms.toml")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	m := references{}
	argv, err := m.script(file, "dev", "kms.toml")
	if err != nil || !slices.Equal(argv, []string{"go", "run", "."}) {
		t.Fatal("sample script", err)
	}
	plain := references{}
	if err := plain.file("docs/examples/.env.kms.example"); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(m, plain) || len(m) != 9 {
		t.Fatal("example references differ")
	}
}

func TestProxySettingsUpdateAndRestart(t *testing.T) {
	var changes []request
	send := func(q request) (reply, error) {
		if q.Action == "status" {
			return reply{Profiles: []summary{{Name: "cache", Kind: "redis", Version: "current", Access: "session", Port: 16379}}}, nil
		}
		// Check the same JSON the Swift daemon receives, including an empty patch.
		data, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		var decoded request
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		changes = append(changes, decoded)
		return reply{}, nil
	}
	if err := cli([]string{"proxy", "update", "cache", "--access", "loopback"}, send); err != nil {
		t.Fatal(err)
	}
	if err := cli([]string{"proxy", "restart", "cache", "--ttl", "10m"}, send); err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 {
		t.Fatal("expected save and restart")
	}
	update, restart := changes[0], changes[1]
	if update.Values == nil || len(update.Values) != 0 || update.Port != 16379 || update.Access != "loopback" || update.Version != "current" {
		t.Fatal("invalid settings update")
	}
	if restart.Action != "restart" || restart.TTL != 600 || restart.Access != "loopback" {
		t.Fatal("invalid restart")
	}
}

func TestPlan(t *testing.T) {
	t.Chdir(t.TempDir())
	data := `[env]
BILLING_TOKEN = "kms://dev/billing/token"
[proxy.redis]
name = "dev-cache"
prefix = "REDIS"
[scripts]
dev = "go run ."
quoted = ["./app", "a b", "empty="]
`
	if err := os.WriteFile("kms.toml", []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	for script, want := range map[string][]string{"dev": {"go", "run", "."}, "quoted": {"./app", "a b", "empty="}} {
		args, refs, _, err := plan([]string{script}, nil)
		if err != nil || !slices.Equal(args, want) || refs["BILLING_TOKEN"] != "kms://dev/billing/token" || refs["REDIS_PASSWORD"] != "proxy://dev-cache/password" || len(refs) != 5 {
			t.Fatal("script or mapping error", err)
		}
	}
	if err := os.WriteFile(".env.kms", []byte("# refs only\nTOKEN=kms://dev/token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	args, r, _, err := plan([]string{"--env-file", ".env.kms", "--env", "EXTRA=kms://name/key", "--", "./app", "--env", "x"}, []string{"EXISTING=kms://app/stage/key", "X=ok"})
	if err != nil || !slices.Equal(args, []string{"./app", "--env", "x"}) || len(r) != 3 {
		t.Fatal(args, r, err)
	}
	if _, _, _, err = plan([]string{"--env-file", ".env.kms", "--", "x"}, []string{"TOKEN=kms://other/key"}); err == nil {
		t.Fatal("duplicate accepted")
	}
}

func TestBadInput(t *testing.T) {
	for _, bad := range []string{"A=not-a-reference", "1A=kms://a/b", "TOKEN=kms://a/b;anything", "A=kms://a/../key", "X=proxy://a/", "=kms://a/key"} {
		if err := (references{}).line(bad); err == nil || strings.Contains(err.Error(), bad) {
			t.Fatal("invalid input accepted or disclosed")
		}
	}
	for _, s := range []string{
		"[scripts]\nx='echo a && echo b'",
		"[scripts]\nx=['app', 1]",
		"[unknown]\nx='a'",
		"[scripts]\nx='app'\n[env]\nTOKEN='sensitive-string'",
		"[scripts]\nx='app'\n[env]\nTOKEN='sensitive-string",
	} {
		if _, err := (references{}).script(strings.NewReader(s), "x", "kms.toml"); err == nil || strings.Contains(err.Error(), "sensitive-string") {
			t.Fatal("invalid TOML accepted or disclosed")
		}
	}
	if _, err := inject(nil, references{"A": "x"}, map[string]string{"B": "x"}); err == nil {
		t.Fatal("unexpected reply")
	}
	if _, err := inject(nil, references{"A": "x"}, map[string]string{"A": "x\x00x"}); err == nil {
		t.Fatal("NUL")
	}
}

func TestRunSubprocess(t *testing.T) {
	if os.Getenv("KMS_TEST_PROCESS") == "yes" {
		err := run([]string{"--env", "PROBE=kms://dev/probe", "--", "/bin/sh", "-c", `test "$PROBE" = "child value" && /bin/sh -c 'test "$PROBE" = "child value"' && exit 19`}, func(q request) (reply, error) {
			if !reflect.DeepEqual(q.Refs, references{"PROBE": "kms://dev/probe"}) {
				return reply{}, errors.New("refs")
			}
			return reply{Env: map[string]string{"PROBE": "child value"}}, nil
		})
		t.Fatal(err)
	}
	t.Setenv("PROBE", "parent")
	binary, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(binary, "-test.run=^TestRunSubprocess$")
	c.Env = []string{"KMS_TEST_PROCESS=yes", "PROBE=parent"}
	out, err := c.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 19 || os.Getenv("PROBE") != "parent" {
		t.Fatalf("isolation: %s %v", out, err)
	}
}
func TestCLIRejectsPlaintextAndImplicitLoopback(t *testing.T) {
	for _, args := range [][]string{{"proxy", "start", "dev"}, {"secret", "add", "demo", "--value", "a"}, {"secret", "get", "demo"}, {"proxy", "start", "dev", "--access", "loopback", "--ttl", "12h"}} {
		if err := cli(args, func(request) (reply, error) { t.Fatal("invalid request reached agent"); return reply{}, nil }); err == nil {
			t.Fatal("accepted", args)
		}
	}
}

func TestYAMLProject(t *testing.T) {
	data, err := os.ReadFile("docs/examples/kms.yaml")
	if err != nil {
		t.Fatal(err)
	}
	want := references{}
	if err := want.file("docs/examples/.env.kms.example"); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile("kms.yaml", data, 0600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{"dev": {"go", "run", "."}, "server": {"./bin/orders", "--profile", "local development"}} {
		argv, refs, _, err := plan([]string{name}, nil)
		if err != nil || !reflect.DeepEqual(refs, want) || !slices.Equal(argv, args) {
			t.Fatalf("unexpected YAML result for %s: %v", name, err)
		}
	}
	if err := os.WriteFile("kms.toml", []byte("[scripts]\ndev='other'"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := plan([]string{"dev"}, nil); err == nil {
		t.Fatal("ambiguous project command")
	}
	if _, _, _, err := plan([]string{"--env", "TOKEN=kms://dev/billing/token", "--", "./test"}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestYAMLSafeMappings(t *testing.T) {
	const scripts = "version: 1\nscripts: {dev: app}\n"
	m := references{}
	_, err := m.script(strings.NewReader(scripts+"proxies:\n  aliyun-oss: {name: files}\n  kafka: {name: events, prefix: MQ}\n"), "dev", "kms.yaml")
	if err != nil || len(m) != 8 || m["OSS_ACCESS_KEY_ID"] != "proxy://files/access_key_id" || m["OSS_SECRET_ACCESS_KEY"] != "proxy://files/secret_access_key" || m["OSS_SESSION_TOKEN"] != "proxy://files/session_token" || m["MQ_BOOTSTRAP_SERVERS"] != "proxy://events/bootstrap_servers" {
		t.Fatal("bad template or prefix", err)
	}
	for _, bad := range []string{
		"scripts: {dev: app}",
		"version: 2\nscripts: {dev: app}",
		scripts + "---\nversion: 1\n",
		scripts + "env: {TOKEN: private-fixture}\n",
		scripts + "env: {TOKEN: kms://dev/key, TOKEN: kms://dev/key}\n",
		scripts + "env: {REDIS_HOST: kms://dev/key}\nproxies: {redis: {name: cache}}",
		scripts + "proxies: {redis: {name: cache, password: private-fixture}}",
		scripts + "proxies: {redis: {name: cache, host: private-fixture}}",
		scripts + "proxies: {unknown: {name: files}}",
		scripts + "protocols: {redis: {module: private-fixture}}",
		scripts + "proxies: {redis: {name: cache, prefix: '3'}}",
		scripts + "env: {TOKEN: 'private-fixture",
		"version: 1\nscripts: {dev: [app, 42]}",
		"version: 1\nscripts: {dev: 'app && other'}",
		scripts + strings.Repeat(" ", 128<<10),
	} {
		if _, err := (references{}).script(strings.NewReader(bad), "dev", "kms.yaml"); err == nil || strings.Contains(err.Error(), "private-fixture") {
			t.Fatalf("invalid YAML accepted or disclosed: %.80s, %v", bad, err)
		}
	}
}

func TestProxyLifetimeAndRename(t *testing.T) {
	var sent []request
	send := func(q request) (reply, error) {
		if q.Action == "status" {
			return reply{Profiles: []summary{
				{Name: "cache", Kind: "redis", Version: "v1"},
				{Name: "secret", Kind: "env", Version: "v2"},
			}}, nil
		}
		sent = append(sent, q)
		return reply{}, nil
	}
	for _, bad := range []string{
		"proxy rename cache", "proxy rename cache cache", "proxy rename cache new/invalid/",
		"proxy rename secret web", "proxy rename cache new --port 1122",
		"proxy start cache --until-shutdown", "proxy restart cache --ttl 1s --until-shutdown",
		"proxy restart cache --until-shutdown --ttl 1h", "proxy restart cache --until-shutdown --until-shutdown",
		"proxy restart cache --ttl 9h", "proxy restart cache --ttl 0s",
	} {
		if err := cli(strings.Fields(bad), send); err == nil || len(sent) > 0 {
			t.Fatal("accepted", bad)
		}
	}
	for _, test := range []struct {
		args string
		want request
	}{
		{"proxy rename cache dev/cache", request{Action: "rename-proxy", Name: "cache", NewName: "dev/cache", Version: "v1"}},
		{"proxy start cache --access loopback", request{Action: "start", Access: "loopback", Names: []string{"cache"}, TTL: 1800}},
		{"proxy restart cache --ttl 8h", request{Action: "restart", Access: "loopback", Names: []string{"cache"}, TTL: 28800}},
		{"proxy start cache --access loopback --until-shutdown", request{Action: "start", Access: "loopback", Names: []string{"cache"}, UntilShutdown: true}},
		{"proxy restart cache --until-shutdown", request{Action: "restart", Access: "loopback", Names: []string{"cache"}, UntilShutdown: true}},
	} {
		sent = nil
		if err := cli(strings.Fields(test.args), send); err != nil || len(sent) != 1 || !reflect.DeepEqual(sent[0], test.want) {
			t.Fatalf("%s sent %v: %v", test.args, sent, err)
		}
		if test.want.UntilShutdown {
			data, err := json.Marshal(sent[0])
			if err != nil || strings.Contains(string(data), "ttl") || !strings.Contains(string(data), "\"untilShutdown\":true") {
				t.Fatal("ambiguous continuous grant")
			}
		}
	}
	continuous := expiryLabel(runtimeInfo{UntilShutdown: true})
	mixed := expiryLabel(runtimeInfo{UntilShutdown: true, Expires: 123456789})
	if continuous == "-" || strings.Contains(continuous, ":") || !strings.Contains(mixed, continuous) || !strings.Contains(mixed, ":") {
		t.Fatal("unexpected continuous expiry", continuous, mixed)
	}
}

func TestTrinoCLI(t *testing.T) {
	var saved request
	send := func(q request) (reply, error) { saved = q; return reply{}, nil }
	read := func(prompt string) (string, error) {
		key, _, _ := strings.Cut(prompt, " ")
		return map[string]string{
			"host": "sql.example.test", "username": "demo", "auth": "PASSWORD",
			"password": "sample", "catalog": "hive", "schema": "sales",
		}[key], nil
	}
	if err := edit("proxy", "add", []string{"analytics", "--type", "trino"}, send, read); err != nil {
		t.Fatal(err)
	}
	if saved.Kind != "trino" || saved.Port != 18082 || saved.Access != "session" ||
		saved.Values["port"] != "8443" || saved.Values["auth"] != "PASSWORD" ||
		saved.Values["catalog"] != "hive" || saved.Values["schema"] != "sales" {
		t.Fatal("unexpected Trino configuration")
	}
	for _, message := range []string{"代理类型、本地端口或访问策略无效", "Invalid proxy type, local port or access policy."} {
		oldAgent := func(request) (reply, error) { return reply{}, errors.New(message) }
		err := edit("proxy", "add", []string{"analytics", "--type", "trino"}, oldAgent, read)
		if err == nil || !strings.Contains(err.Error(), "MacKMS") {
			t.Fatal("legacy service mismatch should suggest updating the service")
		}
	}
	const project = "version: 1\nscripts: {sql: [python, query.py]}\nproxies: {trino: {name: analytics}}\n"
	refs := references{}
	if _, err := refs.script(strings.NewReader(project), "sql", "kms.yaml"); err != nil {
		t.Fatal(err)
	}
	want := references{}
	for _, field := range []string{"host", "port", "username", "password", "session_token"} {
		want["TRINO_"+strings.ToUpper(field)] = "proxy://analytics/" + field
	}
	if !reflect.DeepEqual(refs, want) {
		t.Fatal("unexpected Trino client references")
	}
}

func TestCLIProtocolInput(t *testing.T) {
	var prompts []string
	var saved request
	read := func(prompt string) (string, error) {
		key, _, _ := strings.Cut(prompt, " ")
		prompts = append(prompts, key)
		return map[string]string{"host": "example.test", "password": "temporary"}[key], nil
	}
	send := func(q request) (reply, error) { saved = q; return reply{}, nil }
	if err := edit("proxy", "add", []string{"cache", "--type", "redis"}, send, read); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(prompts, []string{"host", "port", "username", "password", "db", "upstream_transport", "tls_server_name", "tls_cert_sha256", "local_tls"}) ||
		saved.Values["upstream_transport"] != "" || saved.Values["local_tls"] != "" ||
		saved.Kind != "redis" || saved.Values["port"] != "6379" || saved.Port != 16379 || saved.Access != "session" {
		t.Fatal("CLI did not use generated field order and defaults")
	}
	for _, args := range [][]string{{"cache", "--type", "unknown"}, {"cache", "--type", "redis", "--port", "0"}, {"cache", "--type", "redis", "--access", "bad"}} {
		if err := edit("proxy", "add", args, send, read); err == nil {
			t.Fatal("invalid proxy accepted")
		}
	}
}

func TestProxyBucketMode(t *testing.T) {
	read := func(prompt string) (string, error) {
		key, _, _ := strings.Cut(prompt, " ")
		return map[string]string{
			"endpoint": "oss-cn-hangzhou.aliyuncs.com", "region": "cn-hangzhou",
			"bucket": "sample-private-bucket", "ak": "example-ak", "sk": "example-sk",
		}[key], nil
	}
	for _, kind := range []string{"s3", "aliyun-oss"} {
		var saved request
		send := func(q request) (reply, error) {
			if q.Action == "status" {
				return reply{Profiles: []summary{{
					Name: "files-test", Kind: kind, Port: 19001, Version: "v1", Access: "session", BucketMode: "original",
				}}}, nil
			}
			saved = q
			return reply{}, nil
		}
		for _, mode := range []string{"", "alias", "original"} {
			args := []string{"files-test"}
			want := "original"
			if mode != "" {
				args = append(args, "--bucket-mode", mode)
				want = mode
			}
			if err := edit("proxy", "add", append(args, "--type", kind), send, read); err != nil {
				t.Fatal(err)
			}
			if saved.Action != "save" || saved.BucketMode != want || saved.Values["bucket"] != "sample-private-bucket" {
				t.Fatalf("wrong bucket settings for %s, mode %q", kind, mode)
			}
		}
		if err := cli([]string{"proxy", "update", "files-test", "--bucket-mode", "alias"}, send); err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(saved)
		if err != nil || !strings.Contains(string(data), `"bucketMode":"alias"`) || saved.Action != "save" ||
			saved.Version != "v1" || saved.Port != 19001 || saved.Access != "session" || saved.Values == nil || len(saved.Values) != 0 {
			t.Fatal("invalid mode-only save")
		}
		if err := cli([]string{"proxy", "update", "files-test", "--port", "19100"}, send); err != nil {
			t.Fatal(err)
		}
		data, err = json.Marshal(saved)
		if err != nil || saved.Port != 19100 || strings.Contains(string(data), "bucketMode") {
			t.Fatal("port-only update must omit the bucket mode")
		}
	}
	for _, args := range [][]string{
		{"--type", "redis", "--bucket-mode", "alias"},
		{"--type", "s3", "--bucket-mode", "sample-private-bucket"},
		{"--type", "s3", "--bucket-mode", "original", "--bucket-mode", "alias"},
		{"--type", "aliyun-oss", "--bucket-mode", ""},
		{"--type", "aliyun-oss", "--bucket-mode"},
	} {
		err := cli(append([]string{"proxy", "add", "test"}, args...), func(request) (reply, error) {
			t.Fatal("invalid bucket option sent to daemon")
			return reply{}, nil
		})
		if err == nil || strings.Contains(err.Error(), "sample-private-bucket") {
			t.Fatal("invalid mode accepted or disclosed")
		}
	}
}

func TestProxyPartialUpdateCLI(t *testing.T) {
	statusReply := reply{Profiles: []summary{{
		Name: "cache", Kind: "redis", Version: "v1", Access: "session", Port: 16379,
		Fields: []string{"host", "port", "password"},
	}}}
	var sent []request
	send := func(q request) (reply, error) {
		if q.Action == "status" {
			return statusReply, nil
		}
		sent = append(sent, q)
		return reply{}, nil
	}

	// Single-field update prompts only that field and sends only that key.
	var prompts []string
	err := edit("proxy", "update", []string{"cache", "--fields", "host"}, send, func(prompt string) (string, error) {
		key, _, _ := strings.Cut(prompt, " ")
		prompts = append(prompts, key)
		return "new.example.test", nil
	})
	if err != nil || !slices.Equal(prompts, []string{"host"}) || len(sent) != 1 ||
		!reflect.DeepEqual(sent[0].Values, map[string]string{"host": "new.example.test"}) {
		t.Fatalf("single-field update mismatch: prompts=%v sent=%v err=%v", prompts, sent, err)
	}

	// Multi-field update with empty input explicitly sends "" to clear optional field.
	sent, prompts = nil, nil
	err = edit("proxy", "update", []string{"cache", "--fields", "upstream_transport,tls_server_name"}, send, func(prompt string) (string, error) {
		key, _, _ := strings.Cut(prompt, " ")
		prompts = append(prompts, key)
		if key == "upstream_transport" {
			return "plaintext", nil
		}
		return "", nil
	})
	if err != nil || !slices.Equal(prompts, []string{"upstream_transport", "tls_server_name"}) || len(sent) != 1 ||
		!reflect.DeepEqual(sent[0].Values, map[string]string{"upstream_transport": "plaintext", "tls_server_name": ""}) {
		t.Fatalf("multi-field update mismatch: prompts=%v sent=%v err=%v", prompts, sent, err)
	}

	// Invalid, empty, duplicate, unknown --fields and --fields on proxy add fail before prompting.
	for _, tc := range []struct {
		op   string
		args []string
	}{
		{"update", []string{"cache", "--fields", "unknown_field"}},
		{"update", []string{"cache", "--fields", ""}},
		{"update", []string{"cache", "--fields", "host,"}},
		{"update", []string{"cache", "--fields", "host,host"}},
		{"update", []string{"cache", "--fields", "host", "--fields", "port"}},
		{"add", []string{"cache", "--type", "redis", "--fields", "host"}},
	} {
		sent = nil
		err := edit("proxy", tc.op, tc.args, send, func(prompt string) (string, error) {
			t.Fatalf("unexpected prompt %q for %s %v", prompt, tc.op, tc.args)
			return "", nil
		})
		if err == nil || len(sent) != 0 {
			t.Fatalf("expected pre-prompt error for %s %v, got err=%v sent=%v", tc.op, tc.args, err, sent)
		}
	}

	// Non-empty invalid value on --fields update fails local ValidateField check before save.
	sent = nil
	err = edit("proxy", "update", []string{"cache", "--fields", "upstream_transport"}, send, func(string) (string, error) {
		return "invalid-mode", nil
	})
	if err == nil || len(sent) != 0 {
		t.Fatalf("expected local field validation error, got err=%v sent=%v", err, sent)
	}
	if err := catalog.Protocols["redis"].ValidateField("upstream_transport", "plaintext"); err != nil {
		t.Fatalf("ValidateField rejected valid value: %v", err)
	}
	if err := catalog.Protocols["redis"].ValidateField("tls_server_name", ""); err != nil {
		t.Fatalf("ValidateField rejected empty clear value: %v", err)
	}
	if catalog.Protocols["redis"].ValidateField("unknown_field", "x") == nil {
		t.Fatal("ValidateField accepted unknown field")
	}
	if catalog.Protocols["redis"].ValidateField("host", "bad\x00value") == nil {
		t.Fatal("ValidateField accepted NUL")
	}
	if catalog.Protocols["redis"].ValidateField("host", strings.Repeat("a", 4097)) == nil {
		t.Fatal("ValidateField accepted oversized field")
	}
	if err := catalog.Protocols["ssh"].ValidateField("private_key", strings.Repeat("k", 5000)); err != nil {
		t.Fatalf("ValidateField rejected valid ssh private_key length: %v", err)
	}

	// No-arg update: Return keeps all existing fields (values empty) and marks configured prompts.
	sent = nil
	var fullPrompts []string
	err = edit("proxy", "update", []string{"cache"}, send, func(prompt string) (string, error) {
		fullPrompts = append(fullPrompts, prompt)
		return "", nil
	})
	if err != nil || len(sent) != 1 || sent[0].Values == nil || len(sent[0].Values) != 0 {
		t.Fatalf("no-arg all-return update mismatch: sent=%v err=%v", sent, err)
	}
	if len(fullPrompts) != len(catalog.Protocols["redis"].Fields) {
		t.Fatalf("expected all redis fields prompted, got %v", fullPrompts)
	}
	for _, p := range fullPrompts {
		key, _, _ := strings.Cut(p, " ")
		hasKeep := strings.Contains(p, "回车保留原值") || strings.Contains(p, "press Return to keep")
		wantKeep := key == "host" || key == "port" || key == "password"
		if hasKeep != wantKeep {
			t.Fatalf("prompt %q keep hint=%v want=%v", p, hasKeep, wantKeep)
		}
	}

	// No-arg update: entering only host sends only host.
	sent = nil
	err = edit("proxy", "update", []string{"cache"}, send, func(prompt string) (string, error) {
		if strings.HasPrefix(prompt, "host ") {
			return "next.example.test", nil
		}
		return "", nil
	})
	if err != nil || len(sent) != 1 || !reflect.DeepEqual(sent[0].Values, map[string]string{"host": "next.example.test"}) {
		t.Fatalf("no-arg host-only update mismatch: sent=%v err=%v", sent, err)
	}
}
