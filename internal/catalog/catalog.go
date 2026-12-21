// Package catalog describes the built-in protocols without linking their handlers into the CLI.
package catalog

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/machms/mackms/internal/locale"
)

type Field struct {
	Key, Label, LabelEN, Default, Pattern, RequiredWith, Type string
	Required                                                  bool
	Options                                                   []string
	Min, MaxItems                                             int
}

func (f Field) DisplayLabel() string {
	if f.LabelEN == "" {
		return f.Label
	}
	return locale.Text(f.Label, f.LabelEN)
}

type Definition struct {
	ID, Name, EnvPrefix string
	DefaultPort         int
	AccessModes         []string
	Fields              []Field
	LocalFields         []string
}

func (d Definition) Supports(access string) bool { return slices.Contains(d.AccessModes, access) }

func (d Definition) Field(key string) (Field, bool) {
	for _, f := range d.Fields {
		if f.Key == key {
			return f, true
		}
	}
	return Field{}, false
}

// ValidateField checks a single field key and value without requiring companion fields.
func (d Definition) ValidateField(key, value string) error {
	f, ok := d.Field(key)
	limit := 4096
	if key == "jump_hosts" || key == "private_key" || key == "certificate" {
		limit = 65536
	}
	if !ok || len(value) > limit || strings.ContainsRune(value, 0) {
		return errors.New(locale.Text("代理字段无效", "Invalid proxy field"))
	}
	if value != "" && !f.valid(value) {
		return errors.New(locale.Text("请检查上游字段 ", "Check the upstream field ") + f.DisplayLabel())
	}
	return nil
}

// Validate is also applied in the worker before binding any local port. No
// errors here may contain values provided in the profile.
func (d Definition) Validate(values map[string]string) error {
	if values["upstream_transport"] == "plaintext" && (values["tls_server_name"] != "" || values["tls_cert_sha256"] != "") {
		return errors.New(locale.Text("明文上游不能设置 TLS 证书域名或指纹", "Plaintext upstreams cannot use a TLS server name or certificate fingerprint"))
	}
	for key, value := range values {
		limit := 4096
		if key == "jump_hosts" || key == "private_key" || key == "certificate" {
			limit = 65536
		}
		if _, ok := d.Field(key); !ok || len(value) > limit || strings.ContainsRune(value, 0) {
			return errors.New(locale.Text("代理字段无效", "Invalid proxy field"))
		}
	}
	for _, f := range d.Fields {
		value := values[f.Key]
		if value == "" {
			if f.Required || values[f.RequiredWith] != "" {
				return errors.New(locale.Text("缺少上游必填字段", "A required upstream field is missing"))
			}
			continue
		}
		if !f.valid(value) {
			return errors.New(locale.Text("请检查上游字段 ", "Check the upstream field ") + f.DisplayLabel())
		}
	}
	if d.ID == "kafka" {
		if values["mechanism"] == "NONE" {
			if values["username"] != "" || values["password"] != "" {
				return errors.New(locale.Text("无 SASL 认证时不能填写用户名或密码", "Leave username and password empty when SASL mechanism is NONE"))
			}
		} else if values["username"] == "" || values["password"] == "" {
			return errors.New(locale.Text("缺少上游必填字段", "A required upstream field is missing"))
		}
	}
	if d.ID == "trino" {
		if values["auth"] == "NONE" {
			if values["password"] != "" {
				return errors.New(locale.Text("无密码认证时不能填写密码或 JWT", "Leave password empty when authentication is NONE"))
			}
		} else if values["password"] == "" {
			return errors.New(locale.Text("缺少上游必填字段", "A required upstream field is missing"))
		}
	}
	return nil
}

func validPort(value string) bool {
	n, err := strconv.ParseUint(value, 10, 16)
	return err == nil && n > 0
}

var brokerHost = regexp.MustCompile("^[a-z0-9._-]+$")

// BrokerAddress gives the configuration and Kafka metadata one lookup key.
func BrokerAddress(address string) (string, bool) {
	address = strings.ToLower(strings.Trim(address, " \t"))
	host, port, err := net.SplitHostPort(address)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || n == 0 || len(port) > 5 || len(host) > 253 {
		return "", false
	}
	if strings.HasPrefix(address, "[") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", false
		}
		host = ip.String()
	} else if !brokerHost.MatchString(host) {
		return "", false
	}
	return net.JoinHostPort(host, strconv.Itoa(int(n))), true
}

func (f Field) valid(value string) bool {
	if f.Pattern != "" {
		if ok, err := regexp.MatchString("^(?:"+f.Pattern+")$", value); err != nil || !ok {
			return false
		}
	}
	switch f.Type {
	case "string", "password":
		return true
	case "port":
		return validPort(value)
	case "integer":
		n, err := strconv.Atoi(value)
		return err == nil && n >= f.Min
	case "select":
		return slices.Contains(f.Options, value)
	case "host_list":
		seen := make(map[string]bool)
		for entry := range strings.SplitSeq(value, ",") {
			address, ok := BrokerAddress(entry)
			if !ok || seen[address] || len(seen) >= f.MaxItems {
				return false
			}
			seen[address] = true
		}
		return true
	case "endpoint":
		endpoint := strings.TrimPrefix(strings.TrimPrefix(value, "https://"), "http://")
		endpoint = strings.TrimSuffix(endpoint, "/")
		host, port, hasPort := strings.Cut(endpoint, ":")
		return len(host) <= 253 && (!hasPort || validPort(port))
	case "expiry":
		date, err := time.Parse(time.RFC3339, value)
		return err == nil && date.After(time.Now())
	default:
		return false
	}
}
