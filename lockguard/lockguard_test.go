package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSQLLineNumbersAndConstructs(t *testing.T) {
	sql := strings.Join([]string{
		"-- Leading header comment",
		"/* Nested /* block",
		"   comment */ end */",
		"CREATE TABLE notes (",
		"    id BIGINT PRIMARY KEY,",
		"    body TEXT DEFAULT 'semi; colon''s inside'",
		");",
		"",
		"DO $$",
		"BEGIN",
		"    PERFORM 'ignored; inside; dollar';",
		"END;",
		"$$;",
		"",
		"-- lockguard:ignore LG001",
		"CREATE INDEX idx_notes_body ON notes(body);",
		"",
		"SELECT $fn$a; b;$fn$, \"col;name\"; -- lockguard:ignore",
		"DROP INDEX idx_notes_body;",
	}, "\n")

	stmts := ParseSQL("migrations/001.sql", sql)
	if len(stmts) != 5 {
		t.Fatalf("expected 5 statements, got %d: %#v", len(stmts), stmts)
	}

	wantLines := []int{4, 9, 16, 18, 19}
	for i, want := range wantLines {
		if stmts[i].StartLine != want {
			t.Errorf("stmt[%d] StartLine = %d, want %d (SQL: %q)", i, stmts[i].StartLine, want, stmts[i].SQL)
		}
	}

	if !stmts[2].ShouldIgnore("LG001") {
		t.Errorf("expected stmt[2] to ignore LG001")
	}
	if stmts[2].ShouldIgnore("LG002") {
		t.Errorf("expected stmt[2] NOT to ignore LG002")
	}
	if !stmts[3].IgnoreAll {
		t.Errorf("expected stmt[3] to have IgnoreAll=true from inline comment")
	}
	if stmts[4].IgnoreAll {
		t.Errorf("expected stmt[4] NOT to inherit inline ignore from stmt[3]")
	}
}

func TestParseSQLCRLF(t *testing.T) {
	sql := "-- line 1\r\n-- line 2\r\nCREATE INDEX idx_a ON a(b);\r\n"
	stmts := ParseSQL("crlf.sql", sql)
	if len(stmts) != 1 {
		t.Fatalf("expected 1 statement, got %d", len(stmts))
	}
	if stmts[0].StartLine != 3 {
		t.Errorf("StartLine = %d, want 3", stmts[0].StartLine)
	}
}

func TestHazardRulesTableDriven(t *testing.T) {
	tests := []struct {
		name         string
		sql          string
		wantRuleIDs  []string
		wantSeverity string
	}{
		{
			name:         "LG001 CREATE INDEX without CONCURRENTLY",
			sql:          "CREATE INDEX idx_orders_user ON orders(user_id);",
			wantRuleIDs:  []string{"LG001"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG001 CREATE UNIQUE INDEX without CONCURRENTLY",
			sql:          "CREATE UNIQUE INDEX idx_users_email ON users(email);",
			wantRuleIDs:  []string{"LG001"},
			wantSeverity: SeverityError,
		},
		{
			name:        "Safe CREATE INDEX CONCURRENTLY",
			sql:         "CREATE INDEX CONCURRENTLY idx_orders_user ON orders(user_id);",
			wantRuleIDs: nil,
		},
		{
			name:         "LG002 DROP INDEX without CONCURRENTLY",
			sql:          "DROP INDEX idx_orders_user;",
			wantRuleIDs:  []string{"LG002"},
			wantSeverity: SeverityError,
		},
		{
			name:        "Safe DROP INDEX CONCURRENTLY",
			sql:         "DROP INDEX CONCURRENTLY IF EXISTS idx_orders_user;",
			wantRuleIDs: nil,
		},
		{
			name:         "LG003 ALTER COLUMN TYPE",
			sql:          "ALTER TABLE orders ALTER COLUMN amount_cents TYPE BIGINT;",
			wantRuleIDs:  []string{"LG003"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG004 ADD CONSTRAINT CHECK without NOT VALID",
			sql:          "ALTER TABLE orders ADD CONSTRAINT chk_positive CHECK (amount_cents > 0);",
			wantRuleIDs:  []string{"LG004"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG004 ADD FOREIGN KEY without NOT VALID",
			sql:          "ALTER TABLE orders ADD CONSTRAINT fk_user FOREIGN KEY (user_id) REFERENCES users(id);",
			wantRuleIDs:  []string{"LG004"},
			wantSeverity: SeverityError,
		},
		{
			name:        "Safe ADD CONSTRAINT NOT VALID",
			sql:         "ALTER TABLE orders ADD CONSTRAINT chk_positive CHECK (amount_cents > 0) NOT VALID;",
			wantRuleIDs: nil,
		},
		{
			name:         "LG005 SET NOT NULL",
			sql:          "ALTER TABLE users ALTER COLUMN email SET NOT NULL;",
			wantRuleIDs:  []string{"LG005"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG006 ADD COLUMN with volatile DEFAULT random()",
			sql:          "ALTER TABLE orders ADD COLUMN token DOUBLE PRECISION DEFAULT random();",
			wantRuleIDs:  []string{"LG006"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG006 ADD COLUMN with volatile DEFAULT clock_timestamp()",
			sql:          "ALTER TABLE orders ADD COLUMN seen_at TIMESTAMPTZ DEFAULT clock_timestamp();",
			wantRuleIDs:  []string{"LG006"},
			wantSeverity: SeverityError,
		},
		{
			name:        "Safe ADD COLUMN with constant DEFAULT",
			sql:         "ALTER TABLE orders ADD COLUMN currency TEXT NOT NULL DEFAULT 'USD';",
			wantRuleIDs: nil,
		},
		{
			name:         "LG007 LOCK TABLE",
			sql:          "LOCK TABLE orders IN ACCESS EXCLUSIVE MODE;",
			wantRuleIDs:  []string{"LG007"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG007 VACUUM FULL",
			sql:          "VACUUM FULL orders;",
			wantRuleIDs:  []string{"LG007"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG007 CLUSTER",
			sql:          "CLUSTER orders USING idx_orders_user;",
			wantRuleIDs:  []string{"LG007"},
			wantSeverity: SeverityError,
		},
		{
			name:         "LG008 DROP TABLE warning",
			sql:          "DROP TABLE legacy_orders;",
			wantRuleIDs:  []string{"LG008"},
			wantSeverity: SeverityWarn,
		},
		{
			name:         "LG008 DROP COLUMN warning",
			sql:          "ALTER TABLE orders DROP COLUMN legacy_flag;",
			wantRuleIDs:  []string{"LG008"},
			wantSeverity: SeverityWarn,
		},
		{
			name:        "Chained ignore suppresses matching rule",
			sql:         "-- lockguard:ignore LG001\nCREATE INDEX idx_orders_user ON orders(user_id);",
			wantRuleIDs: nil,
		},
		{
			name:         "Chained ALTER TABLE catches multiple hazards",
			sql:          "ALTER TABLE orders ALTER COLUMN amount_cents TYPE BIGINT, ADD COLUMN token DOUBLE PRECISION DEFAULT random();",
			wantRuleIDs:  []string{"LG003", "LG006"},
			wantSeverity: SeverityError,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stmts := ParseSQL("demo/002_change.sql", tc.sql)
			findings := AnalyzeStatements(stmts)
			if len(findings) != len(tc.wantRuleIDs) {
				t.Fatalf("got %d findings (%+v), want %d (%v)", len(findings), findings, len(tc.wantRuleIDs), tc.wantRuleIDs)
			}
			for i, wantID := range tc.wantRuleIDs {
				if findings[i].RuleID != wantID {
					t.Errorf("finding[%d].RuleID = %s, want %s", i, findings[i].RuleID, wantID)
				}
				if tc.wantSeverity != "" && findings[i].Severity != tc.wantSeverity {
					t.Errorf("finding[%d].Severity = %s, want %s", i, findings[i].Severity, tc.wantSeverity)
				}
				if findings[i].FixSQL == "" {
					t.Errorf("finding[%d] missing FixSQL", i)
				}
			}
		})
	}
}

func TestIsTargetSQLPath(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"demo-app/migrations/001_init.sql", true},
		{"db/migrations/20260128_add_idx.SQL", true},
		{"migrations/001_init.down.sql", false},
		{"migrations/001_init_down.sql", false},
		{"migrations/rollback_001.sql", false},
		{"tests/fixtures/bad.sql", false},
		{"testdata/sample.sql", false},
		{"src/main.go", false},
		{"README.md", false},
	}
	for _, c := range cases {
		if got := isTargetSQLPath(c.path); got != c.want {
			t.Errorf("isTargetSQLPath(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func TestRunGitDiffIntegration(t *testing.T) {
	tmp := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = tmp
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	mustGit("init", "-b", "main")
	mustGit("config", "user.email", "test@example.com")
	mustGit("config", "user.name", "Test User")

	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(tmp, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Base commit
	write("README.md", "# test\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "init")

	// Branch 1: non-SQL change -> exit 0 no-op
	mustGit("checkout", "-b", "no-sql")
	write("README.md", "# updated\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "docs only")

	var out, errBuf bytes.Buffer
	code := run(tmp, "main", nil, false, true, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 on non-SQL PR, got %d; stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "no SQL migrations changed; passing.") {
		t.Errorf("unexpected stdout for no-op: %s", out.String())
	}

	// Branch 2: unsafe SQL migration + ignored down migration -> exit 1 with inline annotation
	mustGit("checkout", "-b", "bad-migration", "main")
	write("migrations/002_bad.sql", "-- comment line 1\nCREATE INDEX idx_orders_user ON orders(user_id);\n")
	write("migrations/002_bad.down.sql", "DROP INDEX idx_orders_user;\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "add bad migration")

	out.Reset()
	errBuf.Reset()
	code = run(tmp, "main", nil, false, true, &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1 on unsafe SQL PR, got %d; stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	stdout := out.String()
	wantAnn := "::error file=migrations/002_bad.sql,line=2::[LG001]"
	if !strings.Contains(stdout, wantAnn) {
		t.Errorf("stdout missing expected annotation %q:\n%s", wantAnn, stdout)
	}
	if strings.Contains(stdout, "002_bad.down.sql") {
		t.Errorf("down migration should have been ignored:\n%s", stdout)
	}
	if !strings.Contains(stdout, "CREATE INDEX CONCURRENTLY") {
		t.Errorf("stdout missing remediation SQL:\n%s", stdout)
	}
}
