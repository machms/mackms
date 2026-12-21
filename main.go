// Command mkms manages local credentials through the signed macOS agent.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/machms/mackms/internal/catalog"
	"github.com/machms/mackms/internal/locale"
)

var buildVersion = "0.0.0-beta-dev"

const help = `mkms · MacKMS 本地凭据管理

  mkms ssh 别名 [命令…]
  mkms run -p 配置名 -- 命令 参数…             使用环境配置，-p 等同于 --profile
  mkms run -p orders-dev -- python ./xx.py
  mkms run [--env NAME=kms://别名/字段] [--env-file .env.kms] -- 命令 参数…
  mkms run 脚本名                             读取当前目录的 kms.yaml 或 kms.toml
  mkms secret add 别名 [--fields token,secret]
  mkms secret list | info 别名 | update 别名 [--fields 字段] | remove 别名
  mkms proxy add 别名 --type 类型 [--port 端口] [--access session|loopback] [--bucket-mode alias|original]
  mkms proxy update 别名 [--port 端口] [--access session|loopback] [--bucket-mode alias|original] [--fields 字段]
  mkms proxy list | info 别名 | remove 别名
  mkms proxy rename 旧别名 新别名
  mkms proxy start 别名… --access loopback [--ttl 30m | --until-shutdown]
  mkms proxy restart 别名 [--ttl 30m | --until-shutdown]
  mkms proxy status | stop 别名 | stop --all
  mkms session list | revoke 会话ID
  mkms mcp                                     通过 stdio 离线编写和测试拦截脚本
  mkms status | lock | unlock | open | version

新建 S3 和阿里云 OSS 代理默认使用上游桶名（original）。--bucket-mode alias 将本地桶名替换为 files（实验性）。
更新时省略 --bucket-mode 会保留原设置。旧配置未记录模式时继续使用 files。
在 MacKMS.app 中管理环境配置和 HTTP 代理。凭据只在隐藏输入提示中录入。会话模式用 proxy://别名/字段 申请本地连接。
技术支持  help@machms.dev`

const helpEnglish = `mkms · MacKMS local credential manager

  mkms run -p PROFILE -- COMMAND ARGS…         Use a profile (-p or --profile)
  mkms run -p orders-dev -- python ./xx.py
  mkms run [--env NAME=kms://ALIAS/FIELD] [--env-file .env.kms] -- COMMAND ARGS…
  mkms run SCRIPT                             Read kms.yaml or kms.toml in this directory
  mkms secret add ALIAS [--fields token,secret]
  mkms secret list | info ALIAS | update ALIAS [--fields FIELDS] | remove ALIAS
  mkms ssh ALIAS [COMMAND...]
  mkms proxy add ALIAS --type TYPE [--port PORT] [--access session|loopback] [--bucket-mode alias|original]
  mkms proxy update ALIAS [--port PORT] [--access session|loopback] [--bucket-mode alias|original] [--fields FIELDS]
  mkms proxy list | info ALIAS | remove ALIAS
  mkms proxy rename OLD_ALIAS NEW_ALIAS
  mkms proxy start ALIAS… --access loopback [--ttl 30m | --until-shutdown]
  mkms proxy restart ALIAS [--ttl 30m | --until-shutdown]
  mkms proxy status | stop ALIAS | stop --all
  mkms session list | revoke SESSION_ID
  mkms mcp                                     Author and test interceptors offline over stdio
  mkms status | lock | unlock | open | version

New S3 and Alibaba Cloud OSS proxies use the upstream bucket name (original) by default.
Use --bucket-mode alias for the experimental local name files. Omit it on update to keep
the existing mode. Older configurations without a mode continue to use files.
Manage profiles and HTTP proxies in MacKMS.app. Enter credentials only at hidden prompts.
Use proxy://ALIAS/FIELD for a local connection in session mode.
Support  help@machms.dev`

type request struct {
	Language      string            `json:"language,omitempty"`
	Action        string            `json:"action"`
	Name          string            `json:"name,omitempty"`
	Kind          string            `json:"kind,omitempty"`
	Version       string            `json:"version,omitempty"`
	Values        map[string]string `json:"values"`
	Refs          references        `json:"refs,omitempty"`
	Argv          []string          `json:"argv,omitempty"`
	Cwd           string            `json:"cwd,omitempty"`
	Port          int               `json:"port,omitempty"`
	Access        string            `json:"access,omitempty"`
	BucketMode    string            `json:"bucketMode,omitempty"`
	Names         []string          `json:"names,omitempty"`
	TTL           int               `json:"ttl,omitempty"`
	NewName       string            `json:"newName,omitempty"`
	UntilShutdown bool              `json:"untilShutdown,omitempty"`
}
type summary struct {
	Name, Kind, Version, Access, Group, BucketMode string
	Port                                           int
	Fields                                         []string
}
type runtimeInfo struct {
	ID, Name, Kind, Access, Source string
	Port, Connections              int
	Expires                        int64
	UntilShutdown                  bool
	Sessions                       []string
}
type reply struct {
	SSHPublicKey      []byte
	Error             string
	Profiles          []summary
	ProfileRefs       references
	Running           []runtimeInfo
	Locked            bool
	HasRunningProxies bool
	Env               map[string]string
}
type client func(request) (reply, error)

func main() {
	locale.ConfigureCLI(systemLanguage)
	if err := cli(os.Args[1:], call); err != nil {
		var status *exec.ExitError
		if errors.As(err, &status) && status.ExitCode() > 0 {
			os.Exit(status.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "mkms:", err)
		os.Exit(1)
	}
}

func cli(args []string, send client) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(locale.Text(help, helpEnglish))
		return nil
	}
	if args[0] == "ssh" {
		return sshCommand(args[1:], send)
	}
	if args[0] == "run" {
		return run(args[1:], send)
	}
	usage := errors.New(locale.Text("命令或参数无效，请查看 mkms help", "Invalid command or arguments. See mkms help"))
	if len(args) == 1 {
		switch args[0] {
		case "mcp":
			return serveScripts()
		case "version":
			fmt.Println("mkms", buildVersion)
			return nil
		case "open":
			path, err := os.Executable()
			if err != nil {
				return err
			}
			path, err = filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			app := filepath.Clean(filepath.Join(filepath.Dir(path), "../.."))
			if filepath.Ext(app) != ".app" {
				return errors.New(locale.Text("请使用签名版 MacKMS.app 中的 mkms", "Use mkms from a signed copy of MacKMS.app"))
			}
			return exec.Command("/usr/bin/open", app).Run()
		case "lock", "unlock":
			_, err := send(request{Action: args[0]})
			if err == nil {
				if args[0] == "lock" {
					fmt.Println(locale.Text("MacKMS 已锁定", "MacKMS is locked"))
				} else {
					fmt.Println(locale.Text("MacKMS 已解锁", "MacKMS is unlocked"))
				}
			}
			return err
		case "status":
			return status("status", "", send)
		default:
			return usage
		}
	}
	domain, op, rest := args[0], args[1], args[2:]
	switch domain + " " + op {
	case "proxy status", "proxy list", "secret list", "session list":
		if len(rest) == 0 {
			return status(domain+" "+op, "", send)
		}
	case "proxy info", "secret info":
		if len(rest) == 1 {
			return status(domain+" "+op, rest[0], send)
		}
	case "secret add", "secret update", "secret remove", "proxy add", "proxy update", "proxy remove", "proxy rename":
		if len(rest) > 0 {
			return edit(domain, op, rest, send, readHidden)
		}
	case "proxy start", "proxy restart":
		q := request{Action: op, TTL: 1800}
		durationSet := false
		if op == "restart" {
			q.Access = "loopback"
		}
		for i := 0; i < len(rest); i++ {
			if !strings.HasPrefix(rest[i], "-") {
				q.Names = append(q.Names, rest[i])
				continue
			}
			if rest[i] == "--ttl" || rest[i] == "--until-shutdown" {
				if durationSet {
					return errors.New(locale.Text("请只指定一次 --ttl 或 --until-shutdown", "Specify --ttl or --until-shutdown only once"))
				}
				durationSet = true
				if rest[i] == "--until-shutdown" {
					q.TTL, q.UntilShutdown = 0, true
					continue
				}
			}
			if i+1 >= len(rest) {
				return usage
			}
			switch rest[i] {
			case "--access":
				q.Access = rest[i+1]
			case "--ttl":
				d, err := time.ParseDuration(rest[i+1])
				if err != nil || d < time.Second || d > 8*time.Hour {
					return errors.New(locale.Text("有效期范围为 1s 至 8h", "Set the duration between 1s and 8h"))
				}
				q.TTL = int(d / time.Second)
			default:
				return usage
			}
			i++
		}
		if op == "restart" && len(q.Names) != 1 {
			return errors.New(locale.Text("请指定一个正在运行的免密代理", "Specify one running passwordless proxy"))
		}
		if q.Access != "loopback" || len(q.Names) == 0 {
			return errors.New(locale.Text("免密启动需指定别名和 --access loopback，会话代理请用 mkms run", "Specify an alias and --access loopback for passwordless access. Use mkms run for session proxies"))
		}
		if _, err := send(q); err != nil {
			return err
		}
		return status("proxy status", "", send)
	case "proxy stop", "session revoke":
		if len(rest) == 1 {
			_, err := send(request{Action: op, Name: rest[0]})
			if err == nil {
				fmt.Println(locale.Text("操作完成", "Done"))
			}
			return err
		}
	}
	return usage
}

func expiryLabel(p runtimeInfo) string {
	continuous := locale.Text("持续运行", "Continuous")
	if p.Expires == 0 {
		if p.UntilShutdown {
			return continuous
		}
		return "-"
	}
	end := time.Unix(p.Expires, 0).Local().Format("15:04:05")
	if p.UntilShutdown {
		return continuous + locale.Text(" · 最早到期 ", " · First expiry ") + end
	}
	return end
}

func status(view, name string, send client) error {
	r, err := send(request{Action: "status"})
	if err != nil {
		return err
	}
	if r.Locked {
		if view != "status" {
			return errors.New(locale.Text("服务已锁定，请先执行 mkms unlock", "The service is locked. Run mkms unlock first"))
		}
		fmt.Println(locale.Text("MacKMS 已锁定", "MacKMS is locked"))
		if r.HasRunningProxies {
			fmt.Println(locale.Text("代理仍在运行。执行 mkms lock 可停止全部代理。", "Proxies are still running. Use mkms lock to stop all proxies."))
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	switch view {
	case "status", "proxy status", "session list":
		if view == "status" {
			fmt.Fprintf(w, locale.Text("MacKMS 运行中，%d 份配置，%d 个运行中的代理\n", "MacKMS is running. Configurations: %d, active proxies: %d\n"), len(r.Profiles), len(r.Running))
		}
		if view == "session list" {
			fmt.Fprintln(w, locale.Text("会话\t代理", "SESSION\tPROXY"))
		} else {
			fmt.Fprintln(w, locale.Text("名称\t类型\t监听地址\t访问策略\t来源\t连接数\t到期时间", "NAME\tTYPE\tLISTEN\tACCESS\tSOURCE\tCONNS\tEXPIRES"))
		}
		for _, p := range r.Running {
			if view == "session list" {
				for _, id := range p.Sessions {
					fmt.Fprintf(w, "%s\t%s\n", id, p.Name)
				}
			} else {
				fmt.Fprintf(w, "%s\t%s\t127.0.0.1:%d\t%s\t%s\t%d\t%s\n", p.Name, p.Kind, p.Port, p.Access, p.Source, p.Connections, expiryLabel(p))
			}
		}
	default:
		found := false
		if name == "" {
			fmt.Fprintln(w, locale.Text("名称\t类型\t端口\t访问策略\t字段", "NAME\tTYPE\tPORT\tACCESS\tFIELDS"))
		}
		for _, p := range r.Profiles {
			if (p.Kind == "env") != strings.HasPrefix(view, "secret") || (name != "" && name != p.Name) {
				continue
			}
			found = true
			port := "-"
			if p.Port > 0 {
				port = strconv.Itoa(p.Port)
			}
			if name != "" {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, p.Kind, port, p.Access)
				if p.Kind == "s3" || p.Kind == "aliyun-oss" {
					switch p.BucketMode {
					case "", "alias":
						fmt.Fprintln(w, locale.Text("桶名模式  alias（替换为 files，实验性）", "Bucket mode  alias (use files locally, experimental)"))
					case "original":
						fmt.Fprintln(w, locale.Text("桶名模式  original（上游桶名）", "Bucket mode  original (upstream bucket name)"))
					default:
						return errors.New(locale.Text("未知桶名模式", "Unknown bucket mode"))
					}
				}
				if p.Access == "loopback" {
					fmt.Fprintf(w, locale.Text("127.0.0.1:%d（仅在免密代理运行时可用）\n", "127.0.0.1:%d (available only while the passwordless proxy is running)\n"), p.Port)
					continue
				}
				scheme, fields := "kms", p.Fields
				if p.Kind != "env" {
					scheme, fields = "proxy", catalog.Protocols[p.Kind].LocalFields
				}
				for _, f := range fields {
					if f == "app_id" && p.Kind == "http" && p.Group == "" {
						continue
					}
					fmt.Fprintf(w, "%s://%s/%s\n", scheme, p.Name, f)
				}
			} else {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.Name, p.Kind, port, p.Access, strings.Join(p.Fields, ","))
			}
		}
		if name != "" && !found {
			return errors.New(locale.Text("没有对应配置", "Configuration not found"))
		}
	}
	return w.Flush()
}

func edit(domain, op string, args []string, send client, read func(string) (string, error)) error {
	q := request{Action: "save", Name: args[0], Kind: "env", Values: map[string]string{}}
	if !validAlias(q.Name) {
		return errors.New(locale.Text("无效别名", "Invalid alias"))
	}
	if op == "rename" && (domain != "proxy" || len(args) != 2 || !validAlias(args[1]) || args[1] == q.Name) {
		return errors.New(locale.Text("请指定旧别名和不同的新别名", "Specify the old alias and a different new alias"))
	}
	fields := []string{"token"}
	var existing map[string]bool
	var selectedFields []string
	if op != "add" {
		r, err := send(request{Action: "status"})
		if err != nil {
			return err
		}
		if r.Locked {
			return errors.New(locale.Text("请先执行 mkms unlock", "Run mkms unlock first"))
		}
		for _, p := range r.Profiles {
			if p.Name == q.Name && (p.Kind == "env") == (domain == "secret") {
				q.Version, q.Kind, q.Access, q.Port = p.Version, p.Kind, p.Access, p.Port
				fields = p.Fields
				existing = make(map[string]bool, len(p.Fields))
				for _, f := range p.Fields {
					existing[f] = true
				}
			}
		}
		if q.Version == "" {
			return errors.New(locale.Text("没有对应配置", "Configuration not found"))
		}
	}
	if op == "rename" {
		_, err := send(request{Action: "rename-proxy", Name: q.Name, NewName: args[1], Version: q.Version})
		if err == nil {
			fmt.Println(locale.Text("已重命名", "Renamed"), q.Name, "→", args[1])
			fmt.Println(locale.Text("请同步更新项目配置和 proxy:// 引用。", "Update project files and proxy:// references."))
		}
		return err
	}
	if op == "remove" {
		if len(args) != 1 {
			return errors.New(locale.Text("删除时只指定别名", "Specify only an alias when removing an entry"))
		}
		_, err := send(request{Action: "remove", Name: q.Name, Version: q.Version})
		if err == nil {
			fmt.Println(locale.Text("已删除", "Removed"), q.Name)
		}
		return err
	}
	for i := 1; i < len(args); i += 2 {
		if i+1 >= len(args) {
			return errors.New(locale.Text("选项缺少值", "Missing option value"))
		}
		k, v := args[i], args[i+1]
		switch {
		case domain == "secret" && k == "--fields":
			fields = strings.Split(v, ",")
		case domain == "proxy" && op == "update" && k == "--fields":
			if selectedFields != nil {
				return errors.New(locale.Text("--fields 只能指定一次", "Specify --fields only once"))
			}
			if v == "" {
				return errors.New(locale.Text("--fields 不能为空", "--fields cannot be empty"))
			}
			parts := strings.Split(v, ",")
			for _, part := range parts {
				if part == "" {
					return errors.New(locale.Text("字段名无效", "Invalid field name"))
				}
			}
			selectedFields = parts
		case domain == "proxy" && k == "--port":
			port, err := strconv.Atoi(v)
			if err != nil || port < 1024 || port > 65535 {
				return errors.New(locale.Text("本地端口无效", "Invalid local port"))
			}
			q.Port = port
		case domain == "proxy" && k == "--access":
			q.Access = v
		case domain == "proxy" && k == "--bucket-mode":
			if q.BucketMode != "" || (v != "alias" && v != "original") {
				return errors.New(locale.Text("--bucket-mode 只能指定一次，值为 alias 或 original", "Specify --bucket-mode once, with alias or original"))
			}
			q.BucketMode = v
		case domain == "proxy" && k == "--type" && op == "add":
			q.Kind = v
		default:
			return errors.New(locale.Text("不支持该选项", "Unsupported option"))
		}
	}
	if domain == "proxy" {
		if q.Kind == "s3" || q.Kind == "aliyun-oss" {
			if op == "add" && q.BucketMode == "" {
				q.BucketMode = "original"
			}
		} else if q.BucketMode != "" {
			return errors.New(locale.Text("--bucket-mode 仅适用于 S3 和阿里云 OSS 代理", "--bucket-mode is only available for S3 and Alibaba Cloud OSS proxies"))
		}
		if q.Kind == "http" {
			return errors.New(locale.Text("请在 MacKMS.app 的代理配置中编辑 HTTP 应用", "Edit HTTP apps in the proxy settings in MacKMS.app"))
		}
		spec, ok := catalog.Protocols[q.Kind]
		if q.Access == "" {
			q.Access = catalog.DefaultAccess
		}
		if op == "add" && q.Port == 0 {
			q.Port = spec.DefaultPort
		}
		if !ok {
			return errors.New(locale.Text("请用 --type 指定支持的代理类型", "Specify a supported proxy type with --type"))
		}
		if q.Port < 1024 || q.Port > 65535 {
			return errors.New(locale.Text("本地端口应为 1024 到 65535", "Enter a local port from 1024 to 65535"))
		}
		if !spec.Supports(q.Access) {
			return errors.New(locale.Text("此代理不支持所选访问策略", "This proxy does not support the selected access policy"))
		}
		// Policy-only updates keep the existing upstream values in the daemon.
		fields = nil
		if op == "add" || (op == "update" && len(args) == 1) {
			for _, f := range spec.Fields {
				fields = append(fields, f.Key)
			}
		} else if op == "update" && len(selectedFields) > 0 {
			seen := make(map[string]bool, len(selectedFields))
			for _, key := range selectedFields {
				if _, ok := spec.Field(key); !ok {
					return errors.New(locale.Text("不支持该上游字段", "Unsupported upstream field"))
				}
				if seen[key] {
					return errors.New(locale.Text("字段重复", "Duplicate field"))
				}
				seen[key] = true
			}
			fields = selectedFields
		}
	}
	// Validate the whole list before asking for the first secret.
	for _, field := range fields {
		if !envName.MatchString(field) {
			return errors.New(locale.Text("字段名无效", "Invalid field name"))
		}
		if _, dup := q.Values[field]; dup {
			return errors.New(locale.Text("字段重复", "Duplicate field"))
		}
		q.Values[field] = ""
	}
	keepOnEmpty := domain == "proxy" && op == "update" && len(selectedFields) == 0
	if keepOnEmpty && len(args) == 1 && len(fields) > 0 {
		fmt.Println(locale.Text(
			"直接回车保留已配置项；如需清空可选字段请使用 --fields 字段名 并回车留空。",
			"Press Return to keep configured fields. To clear an optional field, use --fields FIELD and press Return.",
		))
	}
	for _, field := range fields {
		prompt := field
		f, known := catalog.Protocols[q.Kind].Field(field)
		if known {
			prompt += " · " + f.DisplayLabel()
			if f.RequiredWith != "" {
				prompt += fmt.Sprintf(locale.Text("（填写 %s 时必填）", " (required with %s)"), f.RequiredWith)
			} else if !f.Required {
				prompt += locale.Text("（可选）", " (optional)")
			}
			if len(f.Options) > 0 {
				prompt += " [" + strings.Join(f.Options, ", ") + "]"
			}
			if op == "add" && f.Default != "" {
				prompt += fmt.Sprintf(locale.Text("（回车使用 %s）", " (press Return for %s)"), f.Default)
			} else if keepOnEmpty && existing[field] {
				prompt += locale.Text("（回车保留原值）", " (press Return to keep)")
			}
		}
		s, err := read(prompt)
		if err != nil {
			return err
		}
		if s == "" {
			if op == "add" {
				s = f.Default
			} else if keepOnEmpty {
				delete(q.Values, field)
				continue
			}
		}
		q.Values[field] = s
	}
	if domain == "proxy" && len(fields) > 0 {
		spec := catalog.Protocols[q.Kind]
		if op == "add" {
			if err := spec.Validate(q.Values); err != nil {
				return err
			}
		} else {
			for _, key := range fields {
				value, ok := q.Values[key]
				if !ok || value == "" {
					continue
				}
				if err := spec.ValidateField(key, value); err != nil {
					return err
				}
			}
		}
	}
	_, err := send(q)
	// Older agents report one combined error even after all three local checks passed.
	if domain == "proxy" && err != nil {
		switch err.Error() {
		case "代理类型、本地端口或访问策略无效", "Invalid proxy type, local port or access policy.":
			return errors.New(locale.Text("请打开 MacKMS，更新后台服务后重试", "Open MacKMS, update the background service and retry"))
		}
	}
	if err == nil {
		fmt.Println(locale.Text("已保存", "Saved"), q.Name)
	}
	return err
}

func run(args []string, send client) error {
	base := os.Environ()
	argv, refs, profile, err := plan(args, base)
	if err != nil {
		return err
	}
	if len(refs) == 0 && profile == "" {
		return errors.New(locale.Text("未声明任何密钥或代理引用", "No secret or proxy references specified"))
	}
	command, err := exec.LookPath(argv[0])
	if err != nil {
		return errors.New(locale.Text("找不到目标程序，或目标不可执行", "The target program was not found or is not executable"))
	}
	requested, err := filepath.Abs(command)
	if err != nil {
		return err
	}
	path, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return err
	}
	before, err := os.Stat(path)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	q := request{Action: "run", Refs: refs, Argv: append([]string{path}, argv[1:]...), Cwd: cwd}
	// Old agents must reject the entire operation, even when there are explicit refs.
	if profile != "" {
		q.Action, q.Name = "run-profile", profile
	}
	r, err := send(q)
	if err != nil {
		return err
	}
	if profile != "" {
		if len(r.ProfileRefs) == 0 {
			return errors.New(locale.Text("服务未返回环境配置", "The service did not return the profile"))
		}
		for name, ref := range r.ProfileRefs {
			if !strings.HasPrefix(ref, "kms://") || refs.add(name, ref) != nil {
				return errors.New(locale.Text("环境配置包含无效或重复的引用", "The profile contains invalid or duplicate references"))
			}
		}
	}
	env, err := inject(base, refs, r.Env)
	if err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(requested)
	if err != nil || resolved != path {
		return errors.New(locale.Text("授权期间目标路径已变更", "The target path changed during authorization"))
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() ||
		before.ModTime() != after.ModTime() || before.Size() != after.Size() ||
		before.Sys().(*syscall.Stat_t).Ctimespec != after.Sys().(*syscall.Stat_t).Ctimespec {
		return errors.New(locale.Text("授权期间目标程序已变更", "The target program changed during authorization"))
	}
	return syscall.Exec(path, argv, env)
}
