package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

type defaults struct {
	Access           string
	AccessModes      []string      `yaml:"access_modes"`
	MaxConnections   int           `yaml:"max_connections"`
	HandshakeTimeout time.Duration `yaml:"handshake_timeout"`
}

type field struct {
	Ref, Key, Label, Type, Default, Pattern string
	LabelEN                                 string `yaml:"label_en"`
	Required                                *bool
	RequiredWith                            string `yaml:"required_with"`
	Sensitive, Target                       bool
	Options                                 []string
	Min                                     int
	MaxItems                                int `yaml:"max_items"`
}

func (f field) IsRequired() bool { return f.Required != nil && *f.Required }

type localField struct{ Key, Source string }

type protocol struct {
	ID                                        string `yaml:"-"`
	Name, Module, Category, Icon, Description string
	NameEN                                    string       `yaml:"name_en"`
	DescriptionEN                             string       `yaml:"description_en"`
	DefaultPort                               int          `yaml:"default_port"`
	EnvPrefix                                 string       `yaml:"env_prefix"`
	AccessModes                               []string     `yaml:"access_modes"`
	LocalTemplate                             string       `yaml:"local_template"`
	Local                                     []localField `yaml:"-"`
	Fields                                    []field
}

type catalog struct {
	Defaults  defaults
	Protocols []protocol
}

var (
	identifier   = regexp.MustCompile("^[a-z][a-z0-9_]*$")
	kindID       = regexp.MustCompile("^[a-z][a-z0-9_-]*$")
	prefix       = regexp.MustCompile("^[A-Z_][A-Z0-9_]*$")
	localSources = []string{"loopback_host", "listen_port", "session_id", "session_secret", "local_http_endpoint", "local_bucket", "local_address", "application_id"}
)

func validModes(modes []string) bool {
	return slices.Equal(modes, []string{"session"}) || slices.Equal(modes, []string{"session", "loopback"})
}

func readTemplate(n yaml.Node) ([]localField, error) {
	if n.Kind != yaml.MappingNode {
		return nil, errors.New("本地模板必须是字段映射")
	}
	seen := map[string]bool{}
	var fields []localField
	for i := 0; i < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Tag != "!!str" || v.Tag != "!!str" || !identifier.MatchString(k.Value) || seen[k.Value] || !slices.Contains(localSources, v.Value) {
			return nil, fmt.Errorf("第 %d 行的本地字段重复、名称或来源不合法", k.Line)
		}
		seen[k.Value] = true
		fields = append(fields, localField{k.Value, v.Value})
	}
	if len(fields) == 0 {
		return nil, errors.New("本地模板不能为空")
	}
	return fields, nil
}

func (f field) validate() error {
	if !identifier.MatchString(f.Key) || f.Label == "" || f.Ref != "" {
		return errors.New("字段名或标签无效")
	}
	switch f.Type {
	case "string", "port", "integer", "expiry":
	case "password":
		if !f.Sensitive {
			return errors.New("密码字段必须标记 sensitive")
		}
	case "endpoint":
		if f.Pattern == "" || !f.Target {
			return errors.New("endpoint 需要目标校验规则")
		}
	case "select":
		if len(f.Options) == 0 || f.Sensitive {
			return errors.New("下拉框需要非敏感选项")
		}
		seen := map[string]bool{}
		for _, opt := range f.Options {
			if opt == "" || seen[opt] {
				return errors.New("选项重复或为空")
			}
			seen[opt] = true
		}
	case "host_list":
		if !f.Target || f.MaxItems < 1 {
			return errors.New("节点列表需要 target 和 max_items")
		}
	default:
		return fmt.Errorf("未知字段类型 %q", f.Type)
	}
	if f.Type != "select" && len(f.Options) > 0 || f.Type != "integer" && f.Min != 0 || f.Type != "host_list" && f.MaxItems != 0 {
		return errors.New("字段约束与类型不符")
	}
	if f.Pattern != "" {
		if _, err := regexp.Compile("^(?:" + f.Pattern + ")$"); err != nil {
			return err
		}
	}
	if f.Default != "" {
		n, err := strconv.ParseUint(f.Default, 10, 16)
		if f.Type != "port" || f.Sensitive || n == 0 || err != nil {
			return errors.New("只允许非敏感的有效端口默认值")
		}
	}
	return nil
}

func (p *protocol) resolve(shared map[string]field, templates map[string][]localField, d defaults) error {
	if p.AccessModes == nil {
		p.AccessModes = d.AccessModes
	}
	p.Local = templates[p.LocalTemplate]
	if !kindID.MatchString(p.ID) || p.ID == "env" || !identifier.MatchString(p.Module) ||
		p.Name == "" || !prefix.MatchString(p.EnvPrefix) || p.DefaultPort < 1024 || p.DefaultPort > 65535 ||
		!validModes(p.AccessModes) || len(p.Local) == 0 || (len(p.Fields) == 0 && p.ID != "http") {
		return errors.New("协议标识、模块、端口、前缀、访问模式、模板或字段无效")
	}
	keys := map[string]bool{}
	for i, f := range p.Fields {
		if f.Ref != "" {
			base, ok := shared[f.Ref]
			// A reference can override required and the suggested remote port only.
			if !ok || f.Key != "" || f.Label != "" || f.LabelEN != "" || f.Type != "" || f.Target || f.Sensitive || f.Pattern != "" || f.RequiredWith != "" || f.Min != 0 || f.MaxItems != 0 || f.Options != nil {
				return fmt.Errorf("无效的公共字段引用 %q", f.Ref)
			}
			if f.Required != nil {
				base.Required = f.Required
			}
			if f.Default != "" {
				base.Default = f.Default
			}
			f = base
		}
		if keys[f.Key] {
			return fmt.Errorf("重复字段 %q", f.Key)
		}
		if err := f.validate(); err != nil {
			return fmt.Errorf("%s: %w", f.Key, err)
		}
		keys[f.Key] = true
		p.Fields[i] = f
	}
	for _, f := range p.Fields {
		if f.RequiredWith != "" && (!keys[f.RequiredWith] || f.RequiredWith == f.Key) {
			return fmt.Errorf("%s 的 required_with 无效", f.Key)
		}
	}
	return nil
}

func parse(data []byte) (catalog, error) {
	var cfg struct {
		Version        int
		Defaults       defaults
		Fields         map[string]field
		LocalTemplates map[string]yaml.Node `yaml:"local_templates"`
		Protocols      map[string]protocol
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return catalog{}, err
	}
	if dec.Decode(new(yaml.Node)) != io.EOF {
		return catalog{}, errors.New("只允许一个 YAML 文档")
	}
	d := cfg.Defaults
	if cfg.Version != 1 || d.Access != "session" || !validModes(d.AccessModes) || d.MaxConnections < 1 ||
		d.HandshakeTimeout <= 0 || len(cfg.Protocols) == 0 {
		return catalog{}, errors.New("版本、默认策略或协议列表无效")
	}
	for key, f := range cfg.Fields {
		if f.Key != "" {
			return catalog{}, fmt.Errorf("公共字段 %s 不应重复定义 key", key)
		}
		f.Key = key
		if err := f.validate(); err != nil {
			return catalog{}, fmt.Errorf("%s: %w", key, err)
		}
		cfg.Fields[key] = f
	}
	templates := map[string][]localField{}
	for name, node := range cfg.LocalTemplates {
		fields, err := readTemplate(node)
		if err != nil {
			return catalog{}, fmt.Errorf("%s: %w", name, err)
		}
		templates[name] = fields
	}

	// Read mapping order separately so strict KnownFields still applies to every protocol.
	var nodes map[string]yaml.Node
	if err := yaml.Unmarshal(data, &nodes); err != nil {
		return catalog{}, err
	}
	list := nodes["protocols"]
	if list.Kind != yaml.MappingNode {
		return catalog{}, errors.New("protocols 必须是映射")
	}
	out := catalog{Defaults: d}
	ports := make(map[int]string)
	for i := 0; i < len(list.Content); i += 2 {
		id := list.Content[i].Value
		p := cfg.Protocols[id]
		p.ID = id
		if err := p.resolve(cfg.Fields, templates, d); err != nil {
			return catalog{}, fmt.Errorf("%s: %w", id, err)
		}
		if previous, ok := ports[p.DefaultPort]; ok {
			return catalog{}, fmt.Errorf("%s 和 %s 的默认端口 %d 重复", previous, id, p.DefaultPort)
		}
		ports[p.DefaultPort] = id
		out.Protocols = append(out.Protocols, p)
	}
	return out, nil
}

func quotedList(values []string) string {
	items := make([]string, len(values))
	for i, v := range values {
		items[i] = strconv.Quote(v)
	}
	return strings.Join(items, ", ")
}
