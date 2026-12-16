package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/machms/mackms/internal/scriptlab"
)

func TestInterceptorPreviewPipe(t *testing.T) {
	const request = `{"protocol":"trino","cases":[{"sql":"SELECT * FROM orders","catalog":"Hive","schema":"Sales"},{"sql":"SELECT 1; SELECT 2"}]}`
	var out bytes.Buffer
	previewInterceptor(strings.NewReader(request), &out)
	var response scriptlab.Response
	if err := json.Unmarshal(out.Bytes(), &response); err != nil || response.Error != "" || len(response.Results) != 2 {
		t.Fatalf("unexpected preview response: %s", out.String())
	}
	first, second := response.Results[0], response.Results[1]
	if first.Status != "analyzed" || !bytes.Contains(out.Bytes(), []byte(`"tables":["hive.sales.orders"]`)) ||
		second.Status != "unsupported" || second.Context != nil {
		t.Fatalf("incorrect offline results: %s", out.String())
	}
}

func TestInterceptorPreviewRejectsInvalidFrames(t *testing.T) {
	const valid = `{"protocol":"trino","cases":[{"sql":"SELECT 1"}]}`
	for _, input := range []string{
		"", "null", valid + valid, valid + "private", valid + "\xff",
		`{"protocol":"trino","cases":[]}`,
		`{"protocol":"trino","cases":[` + strings.Repeat(`{},`, scriptlab.MaxCases) + `{}]}`,
		`{"protocol":"trino","source":"` + strings.Repeat("x", scriptlab.MaxSource+1) + `","cases":[{}]}`,
		`{"protocol":"trino","cases":[{"sql":"SELECT 1","helper":"private"}]}`,
		`{"kind":"trino","values":{"password":"private"},"access":"session","port":1234}`,
		valid + strings.Repeat(" ", scriptlab.MaxRequest),
	} {
		var out bytes.Buffer
		previewInterceptor(strings.NewReader(input), &out)
		if strings.TrimSpace(out.String()) != `{"error":"invalid_request"}` {
			t.Errorf("unexpected response for invalid frame of %d bytes: %s", len(input), out.String())
		}
	}
	if out := evaluatePreview(strings.NewReader(`{"protocol":"redis","cases":[{}]}`)); out.Error != "unsupported_protocol" {
		t.Fatal("unsupported proxy type reached the evaluator", out)
	}
}
