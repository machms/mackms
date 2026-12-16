package trino

import (
	"strings"
	"testing"
)

func TestSQLRelations(t *testing.T) {
	for _, tt := range []struct{ sql, op, tables, targets, schemas string }{
		{"select 1", "select", "", "", ""},
		{"/*delete*/ WITH x AS (SELECT * FROM t), y AS (SELECT * FROM x JOIN other.u ON TRUE) SELECT 'delete' FROM y JOIN ice.sales.v ON true", "select", "hive.sales.t,hive.other.u,ice.sales.v", "", "hive.sales,hive.other,ice.sales"},
		{"WITH x AS (SELECT * FROM x) SELECT * FROM x JOIN hive.other.x ON true", "select", "hive.sales.x,hive.other.x", "", "hive.sales,hive.other"},
		{"SELECT * FROM (WITH x AS (SELECT * FROM a) SELECT * FROM x) UNION ALL SELECT * FROM x", "select", "hive.sales.a,hive.sales.x", "", "hive.sales"},
		{"SELECT count(*) FROM \"Hive\".\"Sales\".\"Orders\" WHERE id IN (SELECT id FROM private.users) ; -- trailing", "select", "hive.sales.orders,hive.private.users", "", "hive.sales,hive.private"},
		{"TABLE t", "select", "hive.sales.t", "", "hive.sales"},
		{"UPDATE t SET id = 1 WHERE EXISTS(SELECT * FROM u)", "update", "hive.sales.t,hive.sales.u", "hive.sales.t", "hive.sales"},
		{"DELETE FROM t WHERE a = ';'", "delete", "hive.sales.t", "hive.sales.t", "hive.sales"},
		{"INSERT INTO t SELECT * FROM u", "insert", "hive.sales.t,hive.sales.u", "hive.sales.t", "hive.sales"},
		{"MERGE INTO t USING u ON t.a=u.a WHEN MATCHED THEN DELETE", "merge", "hive.sales.t,hive.sales.u", "hive.sales.t", "hive.sales"},
		{"CREATE TABLE t AS SELECT * FROM u", "ddl", "hive.sales.t,hive.sales.u", "hive.sales.t", "hive.sales"},
		{"CREATE TABLE t (LIKE other.u)", "ddl", "hive.sales.t,hive.other.u", "hive.sales.t", "hive.sales,hive.other"},
		{"ALTER TABLE t DROP COLUMN id", "ddl", "hive.sales.t", "hive.sales.t", "hive.sales"},
		{"TRUNCATE TABLE t", "ddl", "hive.sales.t", "hive.sales.t", "hive.sales"},
		{"DROP TABLE t", "ddl", "hive.sales.t", "hive.sales.t", "hive.sales"},
		{"DROP SCHEMA archived", "ddl", "", "", "hive.archived"},
	} {
		t.Run(tt.sql, func(t *testing.T) {
			v, ok := analyzeSQL(tt.sql, "Hive", "Sales")
			if !ok || v.SQL != tt.sql || v.Operation != tt.op || strings.Join(v.Tables, ",") != tt.tables ||
				strings.Join(v.Targets, ",") != tt.targets || strings.Join(v.Schemas, ",") != tt.schemas {
				t.Fatalf("statement analysis = %+v, %v", v, ok)
			}
		})
	}
}

func TestUnknownSQLRejected(t *testing.T) {
	for _, sql := range []string{
		"", "SELECT", "SELECT * FROM", "SELECT 1; DROP TABLE t", "SELECT 1;;", "SELECT 1 @",
		"SELECT 1 /*", "SELECT '\x00'", "SELECT '\xff'", "SELECT * FROM a.b.c.d", "select * from \"a.b\"",
		"EXPLAIN ANALYZE DELETE FROM t", "CALL system.execute('delete from t')", "EXECUTE stmt",
		"PREPARE stmt FROM DELETE FROM t", "EXECUTE IMMEDIATE 'delete from t'", "SET ROLE admin",
		"SELECT * FROM TABLE(system.query(query => 'select * from private'))", "select remote.query('sql')",
		"WITH RECURSIVE t AS (SELECT 1) SELECT * FROM t", "SELECT " + strings.Repeat("(", 65) + "1" + strings.Repeat(")", 65),
		"SELECT " + strings.Repeat("1+", 5000) + "1", "SELECT '" + strings.Repeat("x", maxSQL) + "'",
	} {
		if _, ok := analyzeSQL(sql, "hive", "sales"); ok {
			t.Errorf("accepted unsupported statement: %.80s", sql)
		}
	}
	for _, defaults := range [][2]string{{"", "sales"}, {"hive", ""}, {"hive,other", "sales"}, {"hi.ve", "sales"}} {
		if _, ok := analyzeSQL("select * from t", defaults[0], defaults[1]); ok {
			t.Fatalf("unresolved table with defaults %v", defaults)
		}
	}
	if _, ok := analyzeSQL("select * from hive.sales.t", "", ""); !ok {
		t.Fatal("fully qualified table needs no defaults")
	}
}
