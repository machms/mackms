package trino

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// TRINO_TEST_PYTHON=python uv run --isolated --no-project --with trino==0.340.0 go test -count=1 -run TestPythonClient ./protocols/trino
func TestPythonClient(t *testing.T) {
	python := os.Getenv("TRINO_TEST_PYTHON")
	if python == "" {
		t.Skip("set TRINO_TEST_PYTHON to a Python interpreter with trino >= 0.340.0")
	}
	for _, mode := range []string{"basic", "session", "policy"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			var policy policyFunc
			if mode == "policy" {
				policy = func(_ context.Context, input any) (bool, error) {
					info := input.(statementInfo)
					return info.Operation == "select" && (len(info.Tables) == 0 ||
						len(info.Tables) == 1 && info.Tables[0] == "hive.sales.订单"), nil
				}
			}
			f := startProxyWithPolicy(t, "PASSWORD", true, policy, func(w http.ResponseWriter, req *http.Request) {
				servePythonQuery(t, w, req, calls.Add(1))
			})
			if mode == "policy" {
				f.debug(t, "detail")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, python, "-I", "-B", "testdata/client.py", strconv.Itoa(f.r.Config.Port), mode)
			cmd.Env = []string{"TZ=UTC"}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Python client failed after %d coordinator requests: %v\n%s", calls.Load(), err, out)
			}
			if calls.Load() != 7 {
				t.Fatalf("got %d coordinator requests, want 7", calls.Load())
			}
		})
	}
}

// A direct-protocol coordinator. The real driver follows nextUri for each
// result batch and uses the most recent one for cancellation.
func servePythonQuery(t *testing.T, w http.ResponseWriter, req *http.Request, step int32) {
	t.Helper()
	const (
		first  = "/v1/statement/queued/read/xremote/1"
		second = "/v1/statement/executing/read/xremote/2?maxWait=1s"
		queued = "/v1/statement/queued/stop/xremote/1"
		cancel = "/v1/statement/executing/stop/xremote/2"
	)
	user, pass, ok := req.BasicAuth()
	if !ok || user != "analyst" || pass != "upstream-secret" || req.Header.Get("X-Trino-User") != "analyst" {
		t.Error("unexpected upstream authentication")
	}
	origin := "https://" + req.Host
	result := map[string]any{"id": "read", "stats": map[string]string{"state": "RUNNING"}}
	row := func(n int64) {
		result["columns"] = json.RawMessage(`[{"name":"id","type":"bigint","typeSignature":{"rawType":"bigint","arguments":[]}}]`)
		result["data"] = [][]int64{{n}}
	}
	wantMethod, wantURI, wantSQL := "POST", "/v1/statement", ""
	switch step {
	case 1:
		if req.Header.Get("X-Trino-Catalog") != "hive" || req.Header.Get("X-Trino-Schema") != "sales" {
			t.Error("missing default catalog or schema")
		}
		wantSQL = `SELECT id FROM "订单" ORDER BY id`
		result["nextUri"] = origin + first
	case 2:
		wantMethod, wantURI = "GET", first
		row(1)
		result["nextUri"] = origin + second
	case 3:
		wantMethod, wantURI = "GET", second
		row(9007199254740993)
		result["stats"] = map[string]string{"state": "FINISHED"}
		w.Header().Set("X-Trino-Set-Schema", "warehouse")
	case 4:
		if req.Header.Get("X-Trino-Schema") != "warehouse" {
			t.Error("the client lost the schema update from the final page")
		}
		wantSQL = "SELECT 3"
		result["id"], result["nextUri"] = "stop", origin+queued
	case 5:
		wantMethod, wantURI = "GET", queued
		result["id"], result["nextUri"] = "stop", origin+cancel
		row(3)
	case 6:
		wantMethod, wantURI = "DELETE", cancel
	case 7:
		wantSQL = "SELECT missing"
		result["id"] = "failed"
		result["stats"] = map[string]string{"state": "FAILED"}
		result["error"] = map[string]any{"errorType": "USER_ERROR", "errorName": "COLUMN_NOT_FOUND", "errorCode": 47, "message": "Unknown column"}
	default:
		t.Errorf("unexpected coordinator request %d", step)
		return
	}
	body, err := io.ReadAll(req.Body)
	if err != nil || req.Method != wantMethod || req.RequestURI != wantURI || string(body) != wantSQL {
		t.Errorf("coordinator request %d: %s %s %q, error %v", step, req.Method, req.RequestURI, body, err)
	}
	if wantMethod == "DELETE" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	result["infoUri"] = origin + "/ui/query.html?" + result["id"].(string)
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		t.Error(err)
	}
}
