package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/machms/mackms/internal/scriptlab"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Use real MCP sessions without requiring signing keys or writing a user file.
func labSession(t *testing.T, home string, preview previewFunc) *mcp.ClientSession {
	t.Helper()
	left, right := mcp.NewInMemoryTransports()
	server, err := scriptServer(home, preview).Connect(t.Context(), left, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	client := mcp.NewClient(&mcp.Implementation{Name: "mackms-tests", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), right, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func invokeTool(t *testing.T, session *mcp.ClientSession, name string, input, output any) {
	t.Helper()
	answer, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: input})
	if err != nil {
		t.Fatal(err)
	}
	if output == nil {
		if !answer.IsError {
			t.Fatalf("expected error calling %s, got %v", name, answer.StructuredContent)
		}
		return
	}
	if answer.IsError || answer.StructuredContent == nil || len(answer.Content) == 0 {
		t.Fatalf("%s returned no data: %+v", name, answer)
	}
	b, err := json.Marshal(answer.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, output); err != nil {
		t.Fatal(err)
	}
}

func TestMCPSurface(t *testing.T) {
	session := labSession(t, t.TempDir(), nil)
	list, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tool := range list.Tools {
		names = append(names, tool.Name)
		a := tool.Annotations
		if a == nil || a.ReadOnlyHint != (tool.Name != "save_script") || a.OpenWorldHint == nil || *a.OpenWorldHint {
			t.Fatalf("unsafe hints on %s: %+v", tool.Name, a)
		}
	}
	slices.Sort(names)
	if strings.Join(names, ",") != "analyze_request,get_script_examples,get_script_spec,list_protocols,save_script,test_script" {
		t.Fatalf("unexpected agent capabilities: %v", names)
	}
	var protocols map[string][]string
	invokeTool(t, session, "list_protocols", struct{}{}, &protocols)
	if !slices.Equal(protocols["protocols"], []string{"trino"}) {
		t.Fatal(protocols)
	}
	var spec scriptSpec
	invokeTool(t, session, "get_script_spec", protocolInput{"trino"}, &spec)
	if len(spec.Context) != 8 || spec.MaxCases != 16 || spec.MaxSourceBytes != 65536 {
		t.Fatal(spec)
	}
	var examples map[string]string
	invokeTool(t, session, "get_script_examples", protocolInput{"trino"}, &examples)
	if len(examples) != 2 || examples["read_only.py"] != readOnlySource || examples["allowlist.py"] != allowlistSource {
		t.Fatal(examples)
	}
	invokeTool(t, session, "get_script_examples", protocolInput{"../trino"}, nil)
	invokeTool(t, session, "analyze_request", analyzeInput{Protocol: "mysql", SQL: "select 1"}, nil)
	if err := cli([]string{"mcp", "extra"}, nil); err == nil {
		t.Fatal("unexpected argument accepted")
	}
}

func TestMCPSaveOnlyTestedBytes(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	preview := func(_ context.Context, q scriptlab.Request) (scriptlab.Response, error) {
		var r scriptlab.Response
		for _, c := range q.Cases {
			r.Results = append(r.Results, scriptlab.Result{Status: c.SQL})
		}
		return r, nil
	}
	session := labSession(t, home, preview)
	src := "# 只读\n" + readOnlySource
	latest := fmt.Sprintf("%x", sha256.Sum256([]byte(src)))
	save := saveInput{"trino", "reports.py", latest}
	invokeTool(t, session, "save_script", save, nil)
	passing := testInput{"trino", src, []scriptlab.Case{{SQL: "allow", Expect: "allow"}, {SQL: "deny", Expect: "deny"}}}
	for _, status := range []string{"unsupported", "error", "allow"} {
		var report testReport
		invokeTool(t, session, "test_script", passing, &report)
		if !report.Passed || report.SHA256 != latest {
			t.Fatal(report)
		}
		bad := testInput{"trino", src, []scriptlab.Case{{SQL: status, Expect: "deny"}}}
		var failed testReport
		invokeTool(t, session, "test_script", bad, &failed)
		if failed.Passed || failed.SHA256 != "" || failed.Results[0].Passed {
			t.Fatal(failed)
		}
		invokeTool(t, session, "save_script", save, nil)
	}
	var report testReport
	invokeTool(t, session, "test_script", passing, &report)
	invokeTool(t, labSession(t, home, preview), "save_script", save, nil)
	invokeTool(t, session, "save_script", saveInput{"mysql", save.Filename, latest}, nil)
	invokeTool(t, session, "save_script", saveInput{"trino", "../reports.py", latest}, nil)
	invokeTool(t, session, "save_script", saveInput{"trino", save.Filename, strings.Repeat("0", 64)}, nil)
	var saved savedDraft
	invokeTool(t, session, "save_script", save, &saved)
	if saved.Enabled || saved.Filename != save.Filename || saved.SHA256 != latest {
		t.Fatal(saved)
	}
	invokeTool(t, session, "save_script", saveInput{"trino", "another.py", latest}, nil)
	passing.Source = allowlistSource
	invokeTool(t, session, "test_script", passing, &report)
	save.SHA256 = report.SHA256
	invokeTool(t, session, "save_script", save, nil)
	path := filepath.Join(home, "Library", "Application Support", "MacKMS", "Interceptors", "trino", save.Filename)
	got, err := os.ReadFile(path)
	if err != nil || string(got) != src {
		t.Fatalf("saved draft changed: %v", err)
	}
}

func TestMCPInvalidCases(t *testing.T) {
	session := labSession(t, t.TempDir(), nil)
	for _, in := range []testInput{
		{"trino", readOnlySource, nil},
		{"trino", readOnlySource, make([]scriptlab.Case, scriptlab.MaxCases+1)},
		{"trino", strings.Repeat("x", scriptlab.MaxSource+1), []scriptlab.Case{{SQL: "select 1", Expect: "allow"}}},
		{"trino", "", []scriptlab.Case{{SQL: "select 1", Expect: "allow"}}},
		{"trino", readOnlySource, []scriptlab.Case{{SQL: "select 1", Expect: "error"}}},
	} {
		invokeTool(t, session, "test_script", in, nil)
	}
}
