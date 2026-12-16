package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
	"slices"
	"sync"

	"github.com/machms/mackms/internal/locale"
	"github.com/machms/mackms/internal/scriptlab"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// One stdio process serves one client. No CLI dispatch, XPC or remote transport.
func serveScripts() error {
	account, err := user.Current()
	if err != nil {
		return errors.New(locale.Text("无法确定当前用户目录", "Cannot determine the account's home directory."))
	}
	server := scriptServer(account.HomeDir, previewInterceptor)
	if err := server.Run(context.Background(), &mcp.StdioTransport{MaxLineLength: 4 << 20}); err != nil {
		return errors.New(locale.Text("MCP 通信中断，请重新连接", "MCP transport error. Reconnect to the server."))
	}
	return nil
}

type previewFunc func(context.Context, scriptlab.Request) (scriptlab.Response, error)

type snapshot struct{ protocol, source, hash string }

type scriptTools struct {
	home    string
	preview previewFunc
	slots   chan struct{}
	mu      sync.Mutex
	tested  snapshot // Only the last passing batch can be saved.
}

type protocolInput struct {
	Protocol string `json:"protocol" jsonschema:"Protocol ID from list_protocols"`
}

type analyzeInput struct {
	Protocol string `json:"protocol"`
	SQL      string `json:"sql" jsonschema:"Synthetic SQL only. Never send production queries or credentials."`
	Catalog  string `json:"catalog,omitempty" jsonschema:"Effective default catalog for unqualified names"`
	Schema   string `json:"schema,omitempty" jsonschema:"Effective default schema for unqualified names"`
}

type testInput struct {
	Protocol string           `json:"protocol"`
	Source   string           `json:"source" jsonschema:"Complete Python source, up to 64 KiB"`
	Cases    []scriptlab.Case `json:"cases" jsonschema:"1 to 16 synthetic cases, each with expect set to allow or deny. Include positive and negative cases."`
}

type caseResult struct {
	scriptlab.Result
	Expect string `json:"expect"`
	Passed bool   `json:"passed"`
}

type testReport struct {
	Passed  bool         `json:"passed"`
	Results []caseResult `json:"results"`
	SHA256  string       `json:"sha256,omitempty"`
}

type saveInput struct {
	Protocol string `json:"protocol"`
	Filename string `json:"filename" jsonschema:"New filename only, e.g. reports_reader.py. No paths."`
	SHA256   string `json:"sha256" jsonschema:"Digest from the last successful test_script in this process"`
}

type savedDraft struct {
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Enabled  bool   `json:"enabled"`
	Next     string `json:"next"`
}

func scriptServer(home string, preview previewFunc) *mcp.Server {
	lab := &scriptTools{home: home, preview: preview, slots: make(chan struct{}, 4)}
	server := mcp.NewServer(&mcp.Implementation{Name: "mackms", Version: buildVersion}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		Instructions: locale.Text(
			"只使用模拟输入。先查脚本规范，再测试应放行和应拒绝的样例。保存只会创建草稿，用户在 MacKMS 中确认后生效。",
			"Use synthetic inputs only. Read the script spec and test allowed and denied cases. Saving creates a draft. The user enables it in MacKMS."),
	})
	registerScriptTool(server, "list_protocols", locale.Text("列出支持离线拦截测试的协议。", "List protocols supporting offline interceptor tests."), true,
		func(context.Context, struct{}) (map[string][]string, error) {
			return map[string][]string{"protocols": slices.Sorted(maps.Keys(scriptSpecs))}, nil
		})
	registerScriptTool(server, "get_script_spec", locale.Text("获取拦截入口、上下文字段和执行限制。", "Get the interceptor contract, context fields and runtime limits."), true,
		func(_ context.Context, in protocolInput) (scriptSpec, error) {
			desc, ok := scriptSpecs[in.Protocol]
			if !ok {
				return scriptSpec{}, unknownProtocol()
			}
			return desc.spec(), nil
		})
	registerScriptTool(server, "get_script_examples", locale.Text("读取应用内置的脚本模板。", "Get bundled example scripts."), true,
		func(_ context.Context, in protocolInput) (map[string]string, error) {
			desc, ok := scriptSpecs[in.Protocol]
			if !ok {
				return nil, unknownProtocol()
			}
			return desc.examples, nil
		})
	registerScriptTool(server, "analyze_request", locale.Text("解析模拟 SQL，查看脚本将收到的上下文。", "Parse synthetic SQL to inspect the interceptor context."), true, lab.analyze)
	registerScriptTool(server, "test_script", locale.Text("离线测试脚本。解析失败和脚本错误均不计为规则拒绝。", "Run synthetic cases offline. Unsupported SQL and script errors never count as a policy denial."), true, lab.test)
	registerScriptTool(server, "save_script", locale.Text("将最近通过测试的脚本另存为新草稿。不会覆盖文件或启用脚本。", "Save the last passing script as a new draft. Never overwrites files or enables scripts."), false, lab.save)
	return server
}

func registerScriptTool[In, Out any](s *mcp.Server, name, description string, readOnly bool, handle func(context.Context, In) (Out, error)) {
	no := false
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: description,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: readOnly, DestructiveHint: &no, OpenWorldHint: &no},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
		out, err := handle(ctx, in)
		return nil, out, err
	})
}

func unknownProtocol() error {
	return errors.New(locale.Text("协议不支持，请先调用 list_protocols", "Unsupported protocol. Call list_protocols first."))
}

func (lab *scriptTools) evaluate(ctx context.Context, q scriptlab.Request) ([]scriptlab.Result, error) {
	if _, ok := scriptSpecs[q.Protocol]; !ok {
		return nil, unknownProtocol()
	}
	select {
	case lab.slots <- struct{}{}:
		defer func() { <-lab.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	response, err := lab.preview(ctx, q)
	if err != nil {
		return nil, err
	}
	switch response.Error {
	case "":
		if len(response.Results) == len(q.Cases) {
			return response.Results, nil
		}
	case "invalid_script":
		msg := locale.Text("脚本无效，请检查 Python 语法和入口函数 def intercept(ctx)", "Invalid Python source. Check syntax and def intercept(ctx).")
		if response.Line > 0 {
			msg += fmt.Sprintf(locale.Text("（第 %d 行）", " (line %d)"), response.Line)
		}
		return nil, errors.New(msg)
	case "invalid_request", "response_too_large":
		return nil, errors.New(locale.Text("请检查输入或缩小测试批次", "Check inputs or use a smaller batch."))
	case "unsupported_protocol":
		return nil, unknownProtocol()
	}
	return nil, errors.New(locale.Text("离线测试未完成，请检查应用内置的解释器和代理程序", "Offline evaluation failed. Check the bundled interpreter and proxy."))
}

func (lab *scriptTools) analyze(ctx context.Context, in analyzeInput) (scriptlab.Result, error) {
	cases := []scriptlab.Case{{SQL: in.SQL, Catalog: in.Catalog, Schema: in.Schema}}
	results, err := lab.evaluate(ctx, scriptlab.Request{Protocol: in.Protocol, Cases: cases})
	if err != nil {
		return scriptlab.Result{}, err
	}
	return results[0], nil
}

func (lab *scriptTools) test(ctx context.Context, in testInput) (testReport, error) {
	lab.mu.Lock()
	defer lab.mu.Unlock()
	lab.tested = snapshot{}
	if len(in.Source) == 0 || len(in.Source) > scriptlab.MaxSource || len(in.Cases) == 0 || len(in.Cases) > scriptlab.MaxCases {
		return testReport{}, errors.New(locale.Text("请提供不超过 64 KiB 的非空脚本和 1–16 条测试样例", "Provide nonempty source up to 64 KiB and 1–16 cases."))
	}
	for _, c := range in.Cases {
		if c.Expect != "allow" && c.Expect != "deny" {
			return testReport{}, errors.New(locale.Text("每个样例的 expect 必须为 allow 或 deny", "Every case must specify expect as allow or deny."))
		}
	}
	results, err := lab.evaluate(ctx, scriptlab.Request{Protocol: in.Protocol, Source: in.Source, Cases: in.Cases})
	if err != nil {
		return testReport{}, err
	}
	report := testReport{Passed: true}
	for i, v := range results {
		expected := in.Cases[i].Expect
		passed := v.Status == expected
		report.Results = append(report.Results, caseResult{v, expected, passed})
		report.Passed = report.Passed && passed
	}
	if report.Passed && ctx.Err() == nil {
		report.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(in.Source)))
		lab.tested = snapshot{in.Protocol, in.Source, report.SHA256}
	}
	return report, ctx.Err()
}

func (lab *scriptTools) save(ctx context.Context, in saveInput) (savedDraft, error) {
	lab.mu.Lock()
	defer lab.mu.Unlock()
	if ctx.Err() != nil {
		return savedDraft{}, ctx.Err()
	}
	if in.SHA256 == "" || in.SHA256 != lab.tested.hash || in.Protocol != lab.tested.protocol {
		return savedDraft{}, errors.New(locale.Text("请在当前连接重新测试并使用最新通过的 SHA-256", "Run test_script in this connection and use the latest passing SHA-256."))
	}
	err := scriptlab.SaveDraft(lab.home, in.Protocol, in.Filename, lab.tested.source)
	if errors.Is(err, os.ErrExist) {
		return savedDraft{}, errors.New(locale.Text("同名文件已存在，请换一个文件名", "File already exists. Choose a new filename."))
	}
	if err != nil {
		return savedDraft{}, errors.New(locale.Text("无法创建草稿，请检查文件名和目录权限", "Cannot create draft. Check the filename and directory permissions."))
	}
	lab.tested = snapshot{}
	return savedDraft{Filename: in.Filename, SHA256: in.SHA256, Enabled: false,
		Next: locale.Text("在 MacKMS 的连接参数中选择并核对脚本，保存后重启代理。", "Review and select the script in MacKMS Connection Settings, save, then restart the proxy.")}, nil
}
