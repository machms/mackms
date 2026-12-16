package trino

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/antlr4-go/antlr/v4"
	parser "github.com/bytebase/parser/trino"
	"github.com/machms/mackms/internal/scriptlab"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

// A script sees the effective namespace and explicit relations, never HTTP
// headers, the coordinator credentials or the session grant.
type statementInfo struct {
	Protocol  string   `json:"protocol"`
	SQL       string   `json:"sql"`
	Operation string   `json:"operation"`
	Catalog   string   `json:"catalog"`
	Schema    string   `json:"schema"`
	Tables    []string `json:"tables"`  // includes write targets
	Targets   []string `json:"targets"` // table or view destinations
	Schemas   []string `json:"schemas"`
}

const maxSQL = scriptlab.TrinoMaxSQL

type syntaxErrors struct {
	*antlr.DefaultErrorListener
	invalid bool
}

func (e *syntaxErrors) SyntaxError(antlr.Recognizer, any, int, int, string, antlr.RecognitionException) {
	e.invalid = true
}

// Inspect one complete statement. Never evaluate a recovered tree or accept
// an unparsed suffix. The unfiltered forwarding path doesn't invoke ANTLR.
func analyzeSQL(sql, catalog, schema string) (info statementInfo, ok bool) {
	if len(sql) == 0 || len(sql) > maxSQL || !utf8.ValidString(sql) || strings.ContainsRune(sql, 0) ||
		catalog != "" && !validPart(catalog) || schema != "" && !validPart(schema) {
		return statementInfo{}, false
	}
	// A parser failure must neither terminate the worker nor forward the SQL.
	defer func() {
		if recover() != nil {
			info, ok = statementInfo{}, false
		}
	}()
	issues := &syntaxErrors{DefaultErrorListener: antlr.NewDefaultErrorListener()}
	lexer := parser.NewTrinoLexer(antlr.NewInputStream(sql))
	lexer.RemoveErrorListeners()
	lexer.AddErrorListener(issues)
	tokens := antlr.NewCommonTokenStream(lexer, antlr.TokenDefaultChannel)
	// Bound parser work independently of the byte limit (including hidden tokens).
	tokens.Sync(8192)
	if tokens.Size() > 8192 || issues.invalid {
		return statementInfo{}, false
	}
	depth := 0
	for _, token := range tokens.GetAllTokens() {
		switch token.GetTokenType() {
		case parser.TrinoLexerUNRECOGNIZED_, parser.TrinoLexerBACKQUOTED_IDENTIFIER_:
			return statementInfo{}, false
		case parser.TrinoLexerLPAREN_, parser.TrinoLexerLSQUARE_:
			depth++
			if depth > 64 {
				return statementInfo{}, false
			}
		case parser.TrinoLexerRPAREN_, parser.TrinoLexerRSQUARE_:
			depth--
		}
	}
	p := parser.NewTrinoParser(tokens)
	p.RemoveErrorListeners()
	p.AddErrorListener(issues)
	root := p.Statement()
	if tokens.LA(1) == parser.TrinoParserSEMICOLON_ {
		tokens.Consume()
	}
	if issues.invalid || tokens.LA(1) != antlr.TokenEOF {
		return statementInfo{}, false
	}
	info = statementInfo{
		Protocol: "trino", SQL: sql, Catalog: cases.Lower(language.English).String(catalog), Schema: cases.Lower(language.English).String(schema),
		Tables: []string{}, Targets: []string{}, Schemas: []string{},
	}
	if !info.classify(root) || !info.relations(root, nil) {
		return statementInfo{}, false
	}
	return info, true
}

func (s *statementInfo) classify(root parser.IStatementContext) bool {
	switch n := root.(type) {
	case *parser.StatementDefaultContext:
		s.Operation = "select"
		return true
	case *parser.InsertIntoContext:
		s.Operation = "insert"
	case *parser.UpdateContext:
		s.Operation = "update"
	case *parser.DeleteContext:
		s.Operation = "delete"
	case *parser.MergeContext:
		s.Operation = "merge"
	case *parser.CreateTableContext, *parser.CreateTableAsSelectContext,
		*parser.DropTableContext, *parser.TruncateTableContext, *parser.AddColumnContext,
		*parser.CreateViewContext, *parser.DropViewContext,
		*parser.CreateMaterializedViewContext, *parser.DropMaterializedViewContext:
		s.Operation = "ddl"
	case *parser.DropColumnContext, *parser.RenameColumnContext, *parser.SetColumnTypeContext:
		s.Operation = "ddl"
		return s.table(n.(interface {
			GetTableName() parser.IQualifiedNameContext
		}).GetTableName(), nil, true)
	case *parser.CreateSchemaContext, *parser.DropSchemaContext:
		s.Operation = "ddl"
		parts := identifiers(n.(interface {
			QualifiedName() parser.IQualifiedNameContext
		}).QualifiedName())
		if len(parts) == 1 && s.Catalog != "" {
			parts = []string{s.Catalog, parts[0]}
		}
		if len(parts) != 2 {
			return false
		}
		s.Schemas = append(s.Schemas, strings.Join(parts, "."))
		return true
	default:
		// In particular, no dynamic SQL, PREPARE, CALL, or EXPLAIN ANALYZE.
		return false
	}
	return s.table(root.(interface {
		QualifiedName() parser.IQualifiedNameContext
	}).QualifiedName(), nil, true)
}

// WITH bindings are visible to later siblings and the query body, never to
// earlier siblings, their own definition, or the enclosing query.
func (s *statementInfo) relations(node antlr.Tree, aliases []string) bool {
	switch n := node.(type) {
	case *parser.QueryContext:
		if with := n.With(); with != nil {
			if with.RECURSIVE_() != nil {
				return false
			}
			for _, named := range with.AllNamedQuery() {
				alias := identifier(named.GetName())
				if alias == "" || !s.relations(named.Query(), aliases) {
					return false
				}
				aliases = append(aliases, alias)
			}
		}
		return s.relations(n.QueryNoWith(), aliases)
	case *parser.TableNameContext:
		if !s.table(n.QualifiedName(), aliases, false) {
			return false
		}
	case *parser.TableContext:
		return s.table(n.QualifiedName(), aliases, false)
	case *parser.LikeClauseContext:
		return s.table(n.QualifiedName(), nil, false)
	case *parser.WithFunctionContext, *parser.TableFunctionInvocationContext:
		return false
	case *parser.FunctionCallContext:
		// Connector functions may execute opaque queries outside this tree.
		if len(n.QualifiedName().AllIdentifier()) != 1 {
			return false
		}
	}
	for _, child := range node.GetChildren() {
		if !s.relations(child, aliases) {
			return false
		}
	}
	return true
}

func (s *statementInfo) table(name parser.IQualifiedNameContext, aliases []string, write bool) bool {
	parts := identifiers(name)
	switch len(parts) {
	case 1:
		if slices.Contains(aliases, parts[0]) {
			return true
		}
		parts = []string{s.Catalog, s.Schema, parts[0]}
	case 2:
		parts = []string{s.Catalog, parts[0], parts[1]}
	case 3:
	default:
		return false
	}
	if parts[0] == "" || parts[1] == "" {
		return false
	}
	schema := strings.Join(parts[:2], ".")
	table := schema + "." + parts[2]
	if write {
		s.Targets = append(s.Targets, table)
	}
	if !slices.Contains(s.Schemas, schema) {
		s.Schemas = append(s.Schemas, schema)
	}
	if !slices.Contains(s.Tables, table) {
		s.Tables = append(s.Tables, table)
	}
	return true
}

func identifiers(name parser.IQualifiedNameContext) []string {
	var parts []string
	for _, id := range name.AllIdentifier() {
		part := identifier(id)
		if part == "" {
			return nil
		}
		parts = append(parts, part)
	}
	return parts
}

func identifier(id parser.IIdentifierContext) string {
	part := id.GetText()
	if strings.HasPrefix(part, `"`) {
		part = strings.ReplaceAll(part[1:len(part)-1], `""`, `"`)
	}
	if !validPart(part) {
		return ""
	}
	return cases.Lower(language.English).String(part)
}

// Keep dotted names unambiguous even for quoted identifiers and client defaults.
func validPart(part string) bool {
	return part != "" && len(part) <= 256 && utf8.ValidString(part) &&
		!strings.ContainsAny(part, ".,") && strings.TrimSpace(part) == part &&
		strings.IndexFunc(part, unicode.IsControl) == -1
}
