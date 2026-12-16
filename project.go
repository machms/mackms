package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/locale"

	"github.com/pelletier/go-toml/v2"
	"go.yaml.in/yaml/v3"
)

var (
	profileName  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,127}$`)
	envName      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	aliasPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]*(/[A-Za-z0-9_-]+)*$`)
)

const maxConfigBytes = 128 << 10

func validAlias(name string) bool { return len(name) <= 128 && aliasPattern.MatchString(name) }

type project struct {
	Version int               `toml:"-" yaml:"version"`
	Env     map[string]string `toml:"env" yaml:"env"`
	Proxy   map[string]struct {
		Name   string `toml:"name" yaml:"name"`
		Prefix string `toml:"prefix" yaml:"prefix"`
	} `toml:"proxy" yaml:"proxies"`
	Scripts map[string]any `toml:"scripts" yaml:"scripts"`
}

type references map[string]string

func (m references) add(name, ref string) error {
	scheme, path, ok := strings.Cut(ref, "://")
	i := strings.LastIndexByte(path, '/')
	if !ok || (scheme != "kms" && scheme != "proxy") || i < 1 || !validAlias(path[:i]) ||
		!envName.MatchString(name) || !envName.MatchString(path[i+1:]) {
		return errors.New(locale.Text("仅接受 NAME=kms://别名/字段 或 NAME=proxy://别名/字段", "Expected NAME=kms://ALIAS/FIELD or NAME=proxy://ALIAS/FIELD"))
	}
	if _, exists := m[name]; exists {
		return fmt.Errorf(locale.Text("变量 %s 重复声明", "Variable %s is declared more than once"), name)
	}
	m[name] = ref
	return nil
}

func (m references) line(line string) error {
	key, ref, _ := strings.Cut(line, "=")
	return m.add(strings.TrimSpace(key), strings.TrimSpace(ref))
}

func (m references) file(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	limited := &io.LimitedReader{R: file, N: maxConfigBytes + 1}
	sc := bufio.NewScanner(limited)
	for n := 1; sc.Scan(); n++ {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if err := m.line(s); err != nil {
			return fmt.Errorf(locale.Text("引用文件第 %d 行出错，%w", "Reference file line %d: %w"), n, err)
		}
	}
	if limited.N == 0 {
		return errors.New(locale.Text("引用文件不得超过 128 KiB", "The reference file must be at most 128 KiB"))
	}
	return sc.Err()
}

// Never silently switch the command to one from a second project file.
func projectPath() (string, error) {
	var path string
	for _, candidate := range []string{"kms.yaml", "kms.toml"} {
		_, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", errors.New(locale.Text("无法检查项目配置", "Could not check the project configuration"))
		}
		if path != "" {
			return "", errors.New(locale.Text("目录中同时存在 kms.yaml 和 kms.toml，请只保留一份项目配置", "Both kms.yaml and kms.toml exist in this directory. Keep only one"))
		}
		path = candidate
	}
	if path == "" {
		return "", errors.New(locale.Text("当前目录缺少 kms.yaml 或 kms.toml", "No kms.yaml or kms.toml in the current directory"))
	}
	return path, nil
}

// Both formats accept only references, proxy aliases, prefixes and argv.
// Never include parser diagnostics in an error: they can contain file values.
func (m references) script(r io.Reader, name, file string) ([]string, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
	if err != nil || len(data) > maxConfigBytes {
		return nil, errors.New(locale.Text("无法读取项目配置或文件过大", "The project configuration is unreadable or too large"))
	}
	var p project
	switch file {
	case "kms.yaml":
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&p); err != nil || p.Version != 1 || dec.Decode(new(yaml.Node)) != io.EOF {
			return nil, errors.New(locale.Text("kms.yaml 需要 version 1、单个文档及有效配置项", "kms.yaml must contain a single version 1 document with valid settings"))
		}
	case "kms.toml":
		if err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&p); err != nil {
			return nil, errors.New(locale.Text("kms.toml 格式错误或存在未知配置项", "Invalid kms.toml syntax or unknown setting"))
		}
	default:
		return nil, errors.New(locale.Text("不支持的项目配置格式", "Unsupported project configuration format"))
	}
	for k, v := range p.Env {
		if err := m.add(k, v); err != nil {
			return nil, err
		}
	}
	for typ, pr := range p.Proxy {
		spec, ok := catalog.Protocols[typ]
		if file == "kms.yaml" && pr.Prefix == "" {
			pr.Prefix = spec.EnvPrefix
		}
		if !ok || !validAlias(pr.Name) || !envName.MatchString(pr.Prefix) {
			return nil, errors.New(locale.Text("代理类型、别名或变量前缀无效", "Invalid proxy type, alias or variable prefix"))
		}
		for _, f := range spec.LocalFields {
			if err := m.add(pr.Prefix+"_"+strings.ToUpper(f), "proxy://"+pr.Name+"/"+f); err != nil {
				return nil, err
			}
		}
	}
	var argv []string
	switch v := p.Scripts[name].(type) {
	case string:
		if strings.ContainsAny(v, "'\"\\`$;|&<>\n") {
			return nil, errors.New(locale.Text("复杂参数请使用字符串数组", "Use an array of strings for complex arguments"))
		}
		argv = strings.Fields(v)
	case []any:
		for _, a := range v {
			s, ok := a.(string)
			if !ok {
				return nil, errors.New(locale.Text("脚本参数必须是字符串", "Script arguments must be strings"))
			}
			argv = append(argv, s)
		}
	}
	if len(argv) == 0 || argv[0] == "" {
		return nil, errors.New(locale.Text("项目配置中没有对应的可执行脚本", "No matching executable script in the project configuration"))
	}
	for _, arg := range argv {
		if strings.ContainsRune(arg, 0) {
			return nil, errors.New(locale.Text("脚本参数中不能包含空字符", "Script arguments cannot contain null characters"))
		}
	}
	return argv, nil
}

func plan(args, env []string) ([]string, references, string, error) {
	refs := references{}
	for _, s := range env {
		k, v, _ := strings.Cut(s, "=")
		if strings.HasPrefix(v, "kms://") || strings.HasPrefix(v, "proxy://") {
			if err := refs.add(k, v); err != nil {
				return nil, nil, "", err
			}
		}
	}
	if len(args) == 1 && !strings.HasPrefix(args[0], "-") {
		path, err := projectPath()
		if err != nil {
			return nil, nil, "", err
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, nil, "", err
		}
		defer file.Close()
		argv, err := refs.script(file, args[0], path)
		return argv, refs, "", err
	}
	sep := slices.Index(args, "--")
	if sep < 0 || sep == len(args)-1 || sep%2 != 0 {
		return nil, nil, "", errors.New(locale.Text("用法为 mkms run [-p 配置名] [--env NAME=引用] [--env-file 文件] -- 命令 参数… 或 mkms run 脚本名", "Usage: mkms run [-p PROFILE] [--env NAME=REFERENCE] [--env-file FILE] -- COMMAND ARGS… or mkms run SCRIPT"))
	}
	var profile string
	for i := 0; i < sep; i += 2 {
		var err error
		switch args[i] {
		case "-p", "--profile":
			if profile != "" || !profileName.MatchString(args[i+1]) {
				return nil, nil, "", errors.New(locale.Text("请指定一个有效的环境配置名", "Specify a valid profile name"))
			}
			profile = args[i+1]
		case "--env":
			err = refs.line(args[i+1])
		case "--env-file":
			err = refs.file(args[i+1])
		default:
			return nil, nil, "", errors.New(locale.Text("未知的 run 选项", "Unknown run option"))
		}
		if err != nil {
			return nil, nil, "", err
		}
	}
	return args[sep+1:], refs, profile, nil
}

func inject(env []string, refs references, vals map[string]string) ([]string, error) {
	if len(vals) != len(refs) {
		return nil, errors.New(locale.Text("服务未返回完整的授权字段", "The service did not return all authorized fields"))
	}
	out := make([]string, 0, len(env)+len(vals))
	for _, s := range env {
		key, _, _ := strings.Cut(s, "=")
		if _, replace := refs[key]; !replace {
			out = append(out, s)
		}
	}
	for key := range refs {
		value, found := vals[key]
		if !found || strings.ContainsRune(value, 0) {
			return nil, errors.New(locale.Text("注入字段无效", "Invalid injection field"))
		}
		out = append(out, key+"="+value)
	}
	return out, nil
}
