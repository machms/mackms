package trino

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/machms/mackms/internal/scriptlab"
	"github.com/machms/mackms/protocols/internal/interceptor"
)

func TestPreviewUsesEffectiveStatement(t *testing.T) {
	sample := scriptlab.Case{
		SQL:     "WITH a AS (SELECT * FROM orders) SELECT * FROM a JOIN private.users ON TRUE",
		Catalog: "Hive", Schema: "Sales",
	}
	want := statementInfo{
		SQL: sample.SQL, Protocol: "trino", Operation: "select", Catalog: "hive", Schema: "sales",
		Tables: []string{"hive.sales.orders", "hive.private.users"}, Targets: []string{},
		Schemas: []string{"hive.sales", "hive.private"},
	}
	for _, tc := range []struct {
		allow  bool
		err    error
		status string
		line   int
	}{
		{true, nil, "allow", 0},
		{false, nil, "deny", 0},
		{true, errors.New("not a policy decision"), "error", 0},
		{false, &interceptor.PreviewError{Line: 2}, "error", 2},
	} {
		got := previewCase(t.Context(), sample, func(_ context.Context, statement any) (bool, error) {
			if !reflect.DeepEqual(want, statement) {
				t.Errorf("policy received %+v", statement)
			}
			return tc.allow, tc.err
		})
		if got.Status != tc.status || got.Line != tc.line || !reflect.DeepEqual(want, got.Context) {
			t.Errorf("unexpected preview result %+v", got)
		}
	}
}

func TestPreviewUnsupportedSkipsPolicy(t *testing.T) {
	for _, sql := range []string{"SELECT * FROM unqualified", "SELECT 1; SELECT 2", "EXECUTE IMMEDIATE 'SELECT 1'"} {
		got := previewCase(t.Context(), scriptlab.Case{SQL: sql}, func(context.Context, any) (bool, error) {
			t.Fatal("policy ran on an unsupported statement")
			return true, nil
		})
		if got.Status != "unsupported" || got.Context != nil {
			t.Errorf("unexpected result: %+v", got)
		}
	}
}
