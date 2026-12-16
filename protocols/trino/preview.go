package trino

import (
	"context"

	"github.com/machms/mackms/internal/scriptlab"
	"github.com/machms/mackms/protocols/internal/interceptor"
)

// PreviewInterceptor uses the same parser and sandbox as inspect. Each case
// supplies its own effective catalog and schema, with no live proxy defaults.
func PreviewInterceptor(ctx context.Context, q scriptlab.Request) scriptlab.Response {
	var policy policyFunc
	if q.Source != "" {
		plugin, err := interceptor.CompilePreview(ctx, q.Source)
		if failure, ok := err.(*interceptor.PreviewError); ok {
			return scriptlab.Response{Error: "invalid_script", Line: failure.Line}
		}
		if err != nil {
			return scriptlab.Response{Error: "runner_unavailable"}
		}
		policy = plugin.Allow
	}
	var response scriptlab.Response
	for _, sample := range q.Cases {
		response.Results = append(response.Results, previewCase(ctx, sample, policy))
	}
	return response
}

func previewCase(ctx context.Context, sample scriptlab.Case, policy policyFunc) scriptlab.Result {
	info, ok := analyzeSQL(sample.SQL, sample.Catalog, sample.Schema)
	if !ok {
		return scriptlab.Result{Status: "unsupported"}
	}
	result := scriptlab.Result{Status: "analyzed", Context: info}
	if policy != nil {
		allow, err := policy(ctx, info)
		switch {
		case err != nil || ctx.Err() != nil:
			result.Status = "error"
			if failure, ok := err.(*interceptor.PreviewError); ok {
				result.Line = failure.Line
			}
		case allow:
			result.Status = "allow"
		default:
			result.Status = "deny"
		}
	}
	return result
}
