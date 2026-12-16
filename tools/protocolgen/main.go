// Command protocolgen builds the Go and Swift catalogs and the static proxy registry.
package main

import (
	"bytes"
	"embed"
	"flag"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"text/template"
	"unicode"
)

//go:embed *.tmpl
var templates embed.FS

var outputs = []struct{ template, path string }{
	{"catalog.go.tmpl", "internal/catalog/protocols_gen.go"},
	{"registry.go.tmpl", "internal/registry/registry_gen.go"},
	{"protocols.swift.tmpl", "macos/Shared/Protocols.generated.swift"},
	{"protocols.md.tmpl", "docs/protocols.md"},
}

func modules(protocols []protocol) map[string]string {
	names := map[string]string{}
	for _, p := range protocols {
		names[p.Module] = "mod_" + p.Module
	}
	return names
}

// Swift uses \u{...}, not the \xNN or \uNNNN emitted by Go string quoting.
func swiftString(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch {
		case r == '\\' || r == '"':
			b.WriteByte('\\')
			b.WriteRune(r)
		case !unicode.IsPrint(r):
			fmt.Fprintf(&b, "\\u{%x}", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func swiftList(values []string) string {
	items := make([]string, len(values))
	for i, v := range values {
		items[i] = swiftString(v)
	}
	return strings.Join(items, ", ")
}

func generate(root string, check bool) error {
	data, err := os.ReadFile(filepath.Join(root, "config/protocols.yaml"))
	if err != nil {
		return err
	}
	c, err := parse(data)
	if err != nil {
		return err
	}
	for name := range modules(c.Protocols) {
		dir := filepath.Join(root, "protocols", name)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return fmt.Errorf("找不到协议模块 %s", dir)
		}
	}
	funcs := template.FuncMap{"list": quotedList, "join": strings.Join, "upper": strings.ToUpper,
		"modules": modules, "swift": swiftString, "swiftList": swiftList}
	t, err := template.New("protocolgen").Funcs(funcs).ParseFS(templates, "*.tmpl")
	if err != nil {
		return err
	}
	for _, out := range outputs {
		var buf bytes.Buffer
		if err := t.ExecuteTemplate(&buf, out.template, c); err != nil {
			return err
		}
		code := buf.Bytes()
		if strings.HasSuffix(out.path, ".go") {
			code, err = format.Source(code)
			if err != nil {
				return err
			}
		}
		path := filepath.Join(root, out.path)
		old, err := os.ReadFile(path)
		if err == nil && bytes.Equal(old, code) {
			continue
		}
		if check {
			return fmt.Errorf("%s 与协议配置不一致，请运行 make generate", out.path)
		}
		if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return err
		}
		if err = os.WriteFile(path, code, 0644); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	check := flag.Bool("check", false, "校验生成文件是否最新")
	flag.Parse()
	if err := generate(".", *check); err != nil {
		fmt.Fprintln(os.Stderr, "protocolgen:", err)
		os.Exit(1)
	}
}
