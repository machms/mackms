package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/machms/mackms/internal/locale"
)

func TestCLILanguages(t *testing.T) {
	if os.Getenv("MKMS_TEST_LANGUAGE") == "1" {
		locale.ConfigureCLI(systemLanguage)
		fmt.Println(locale.Current())
		if err := cli([]string{"help"}, nil); err != nil {
			t.Fatal(err)
		}
		fmt.Println(cli([]string{"invalid"}, nil))
		fmt.Println(cli([]string{"run"}, nil))
		err := edit("proxy", "add", []string{"demo", "--type", "redis"}, nil, func(prompt string) (string, error) {
			return "", errors.New(prompt)
		})
		fmt.Println(err)
		return
	}
	for _, tc := range []struct {
		language string
		want     []string
	}{
		{"en_US.UTF-8", []string{"en\nmkms · MacKMS local credential manager", "Invalid command", "Usage: mkms run", "host · Upstream Host"}},
		{"zh_CN.UTF-8", []string{"zh-Hans\nmkms · MacKMS 本地凭据管理", "命令或参数无效", "用法为 mkms run", "host · 上游主机"}},
	} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCLILanguages$")
		cmd.Env = []string{"MKMS_TEST_LANGUAGE=1", "LC_ALL=" + tc.language}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("subprocess %v: %s", err, out)
		}
		for _, part := range append(tc.want, "mkms run -p orders-dev -- python ./xx.py", "mkms mcp", "--bucket-mode", "kms://", "proxy://", "help@machms.dev") {
			if !strings.Contains(string(out), part) {
				t.Errorf("%s missing %q: %s", tc.language, part, out)
			}
		}
	}
}
