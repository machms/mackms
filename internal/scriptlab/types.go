// Package scriptlab defines the private one-shot interface between the MCP
// tools in mkms and the offline script evaluator in kms-proxy.
package scriptlab

const (
	MaxCases    = 16
	TrinoMaxSQL = 256 << 10
	MaxSource   = 64 << 10
	MaxRequest  = 2 << 20
	MaxResponse = 8 << 20
)

type Request struct {
	Protocol string `json:"protocol"`
	Source   string `json:"source,omitempty"`
	Cases    []Case `json:"cases"`
}

type Case struct {
	SQL     string `json:"sql"`
	Catalog string `json:"catalog,omitempty"`
	Schema  string `json:"schema,omitempty"`
	Expect  string `json:"expect" jsonschema:"Expected policy decision: allow or deny"`
}

type Response struct {
	Error   string   `json:"error,omitempty"`
	Line    int      `json:"line,omitempty"`
	Results []Result `json:"results,omitempty"`
}

type Result struct {
	Status  string `json:"status"`
	Context any    `json:"context,omitempty"`
	Line    int    `json:"line,omitempty"`
}
