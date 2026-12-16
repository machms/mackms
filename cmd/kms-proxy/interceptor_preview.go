package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"unicode/utf8"

	"github.com/machms/mackms/internal/scriptlab"
	"github.com/machms/mackms/protocols/trino"
)

// Only protocols with an offline evaluator are reachable here. No profile,
// proxy listener, or upstream credentials enter this one-shot process.
var interceptorPreviews = map[string]func(context.Context, scriptlab.Request) scriptlab.Response{
	"trino": trino.PreviewInterceptor,
}

func previewInterceptor(in io.Reader, out io.Writer) {
	answer := evaluatePreview(in)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(answer) != nil || buf.Len() > scriptlab.MaxResponse {
		json.NewEncoder(out).Encode(scriptlab.Response{Error: "response_too_large"})
		return
	}
	buf.WriteTo(out)
}

func evaluatePreview(in io.Reader) scriptlab.Response {
	invalid := scriptlab.Response{Error: "invalid_request"}
	raw, err := io.ReadAll(io.LimitReader(in, scriptlab.MaxRequest+1))
	if err != nil || len(raw) > scriptlab.MaxRequest || !utf8.Valid(raw) {
		return invalid
	}
	var q scriptlab.Request
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.Protocol == "" ||
		len(q.Cases) == 0 || len(q.Cases) > scriptlab.MaxCases || len(q.Source) > scriptlab.MaxSource {
		return invalid
	}
	preview := interceptorPreviews[q.Protocol]
	if preview == nil {
		return scriptlab.Response{Error: "unsupported_protocol"}
	}
	return preview(context.Background(), q)
}
