package main

import (
	_ "embed"

	"github.com/machms/mackms/internal/locale"
	"github.com/machms/mackms/internal/scriptlab"
)

// Embed the very same templates installed by the GUI. No MCP argument is
// ever treated as a template path or used to read a user's scripts.
//
//go:embed macos/Resources/Interceptors/read_only.py
var readOnlySource string

//go:embed macos/Resources/Interceptors/allowlist.py
var allowlistSource string

type scriptSpec struct {
	Protocol        string            `json:"protocol"`
	Entry           string            `json:"entry"`
	Context         map[string]string `json:"context"`
	Rules           []string          `json:"rules"`
	MaxSourceBytes  int               `json:"max_source_bytes"`
	MaxSQLBytes     int               `json:"max_sql_bytes,omitempty"`
	MaxRequestBytes int               `json:"max_request_bytes"`
	MaxCases        int               `json:"max_cases"`
	Filename        string            `json:"filename"`
}

var scriptSpecs = map[string]struct {
	spec     func() scriptSpec
	examples map[string]string
}{
	"trino": {trinoSpec, map[string]string{"read_only.py": readOnlySource, "allowlist.py": allowlistSource}},
}

func trinoSpec() scriptSpec {
	l := locale.Text
	return scriptSpec{
		Protocol: "trino", Entry: "def intercept(ctx) -> bool",
		MaxSourceBytes: scriptlab.MaxSource, MaxCases: scriptlab.MaxCases,
		MaxSQLBytes: scriptlab.TrinoMaxSQL, MaxRequestBytes: scriptlab.MaxRequest,
		Filename: `^[A-Za-z0-9_-]{1,64}\.py$`,
		Context: map[string]string{
			"protocol":  "trino",
			"sql":       l("原始 SQL。优先使用解析结果判断操作和表名。", "Original SQL. Prefer the parsed operation and objects."),
			"operation": "select | insert | update | delete | merge | ddl",
			"catalog":   l("当前 Catalog，未指定时为空字符串", "Effective catalog or empty string"),
			"schema":    l("当前 Schema，未指定时为空字符串", "Effective schema or empty string"),
			"tables":    l("所有显式表和视图的小写全名列表，包含写入目标、JOIN、子查询和 CTE 来源。", "All explicit lowercase catalog.schema.table names, including write targets, JOINs, subqueries and CTE sources."),
			"targets":   l("写入或变更的表和视图全名列表，可能为空。", "List of modified tables or views, possibly empty."),
			"schemas":   l("涉及的 catalog.schema 列表，包括不引用表的 Schema DDL。", "List of catalog.schema names, including schema-only DDL."),
		},
		Rules: []string{
			l("使用独立的 Python 沙箱。仅返回 True 放行，False 拒绝。禁止文件、网络、子进程和密钥访问。每次调用限 2 秒。", "Use a self-contained Python function. Return True to allow or False to deny. No files, network, subprocesses or secrets. Each isolated call has 2 seconds."),
			l("先判断操作，再检查所有对象。SELECT 1 和部分 DDL 的 tables 为空。无法展开视图或函数内部访问。", "Check operation first, then every object. SELECT 1 and some DDL have empty tables. Views and function internals are not expanded."),
			l("每个样例传入模拟 sql，未限定的表需要提供 catalog 和 schema。多语句、预处理、动态 SQL、递归 CTE 和无法解析的语句会在调用前拒绝。", "Pass synthetic sql and supply catalog and schema for unqualified names. Multiple statements, prepared or dynamic SQL, recursive CTEs and unresolved statements are blocked before execution."),
			l("每个样例的 expect 填 allow 或 deny。unsupported 表示 SQL 无法解析，error 表示脚本执行失败，两者均不符合预期。", "Use allow or deny for each expect. An unsupported SQL statement (unsupported) or a script failure (error) fails the case."),
			l("全部样例通过后，用同一连接中最新的 sha256 调用 save_script。启用前请核对脚本。", "Once all cases pass, call save_script with the latest sha256 in this connection. Review the script before enabling it."),
		},
	}
}
