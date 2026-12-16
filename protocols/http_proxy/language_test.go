package http_proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The helper selects its language once, including package-level errors.
func TestHTTPEnglish(t *testing.T) {
	if os.Getenv("MACKMS_LANGUAGE") != "en" {
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestHTTPEnglish$")
		cmd.Env = []string{"MACKMS_LANGUAGE=en"}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("English worker: %v\n%s", err, output)
		}
		return
	}

	preview := func(q previewInput) report {
		t.Helper()
		input, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		Preview(bytes.NewReader(input), &buf)
		var out report
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	q := previewInput{Action: "validate", Config: sample()}
	q.Config.Hosts[0].Routes[0].Path = "("
	if got := preview(q).Error; got != "Rule 1 · Invalid path regex" {
		t.Fatal(got)
	}

	q = previewInput{Action: "pre", Config: sample(), Host: "orders.test", Method: "POST", Path: "/eu/orders/42", Headers: "Content-Type: application/json", Body: "{"}
	if got := preview(q).Error; got != "Invalid placeholder format, position or content" {
		t.Fatal(got)
	}
	q.Body = `{"items":[{"id":"[[kms:USER]]"}]}`
	q.Variables = "USER=订单"
	out := preview(q)
	if out.Error != "" || out.Match == nil || out.Match.Rule != q.Config.Hosts[0].Routes[1].Name ||
		out.Match.ID != "confirm" || !strings.HasSuffix(out.Output, `{"items":[{"id":"订单"}]}`) {
		t.Fatal("localization changed user data or route identity", out)
	}

	w := httptest.NewRecorder()
	(&gateway{}).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	var msg message
	if w.Code != http.StatusOK || w.Header().Get("X-KMS-Error") != "41001" ||
		json.Unmarshal(w.Body.Bytes(), &msg) != nil || msg.Code != 41001 ||
		msg.Message != "Invalid local app or session" || msg.Data != nil {
		t.Fatal("unexpected localized gateway response", w.Body.String())
	}
}
