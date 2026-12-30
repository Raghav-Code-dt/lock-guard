package main

import (
	"fmt"
	"regexp"
	"strings"
)

// Severity levels emitted by Lock Guard.
const (
	SeverityError = "ERROR"
	SeverityWarn  = "WARN"
)

// Finding represents a single detected migration lock or rewrite hazard.
type Finding struct {
	RuleID       string
	Severity     string
	File         string
	Line         int
	Hazard       string
	LockProof    string
	TableRewrite string
	Why          string
	FixSummary   string
	FixSQL       string
	Snippet      string
}

var (
	// LG001: CREATE [UNIQUE] INDEX [IF NOT EXISTS] ... (without CONCURRENTLY)
	reCreateIndex = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b`)
	reConcurrently = regexp.MustCompile(`(?i)\bCONCURRENTLY\b`)
	reCreateIndexName = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?("?[A-Za-z0-9_."]+"?)?\s*ON\s+(?:ONLY\s+)?("?[A-Za-z0-9_."]+"?)`)

	// LG002: DROP INDEX ... (without CONCURRENTLY)
	reDropIndex = regexp.MustCompile(`(?i)^\s*DROP\s+INDEX\b`)

	// ALTER TABLE prefix
	reAlterTable = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?("?[A-Za-z0-9_."]+"?)\s+(.+)$`)

	// LG003: ALTER [COLUMN] <col> [SET DATA] TYPE <type>
	reAlterColType = regexp.MustCompile(`(?i)^ALTER\s+(?:COLUMN\s+)?("?[A-Za-z0-9_]+"?)\s+(?:SET\s+DATA\s+)?TYPE\s+(.+)$`)

	// LG004: ADD [CONSTRAINT <name>] CHECK|FOREIGN KEY ... (without NOT VALID)
	reAddConstraint = regexp.MustCompile(`(?i)^ADD\s+(?:CONSTRAINT\s+("?[A-Za-z0-9_]+"?)\s+)?(CHECK|FOREIGN\s+KEY)\b`)
	reNotValid      = regexp.MustCompile(`(?i)\bNOT\s+VALID\b`)

	// LG005: ALTER [COLUMN] <col> SET NOT NULL
	reSetNotNull = regexp.MustCompile(`(?i)^ALTER\s+(?:COLUMN\s+)?("?[A-Za-z0-9_]+"?)\s+SET\s+NOT\s+NULL\b`)

	// LG006: ADD [COLUMN] <col> <type> ... DEFAULT <volatile>
	reAddColumnDefault = regexp.MustCompile(`(?i)^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?("?[A-Za-z0-9_]+"?)\s+.+\bDEFAULT\s+(.+)$`)
	reVolatileFunc     = regexp.MustCompile(`(?i)\b(random|clock_timestamp|timeofday|uuid_generate_v1|uuid_generate_v1mc|uuid_generate_v4|gen_random_uuid|nextval|txid_current|pg_current_xact_id|statement_timestamp|setval)\s*\(`)

	// LG007: LOCK [TABLE] / VACUUM FULL / CLUSTER
	reLockTable  = regexp.MustCompile(`(?i)^\s*LOCK\s+(?:TABLE\s+)?\S`)
	reVacuumFull = regexp.MustCompile(`(?i)^\s*VACUUM\s*\([^)]*\bFULL\b|\s*VACUUM\s+FULL\b`)
	reCluster    = regexp.MustCompile(`(?i)^\s*CLUSTER\b`)

	// LG008: DROP TABLE / ALTER TABLE ... DROP [COLUMN]
	reDropTable  = regexp.MustCompile(`(?i)^\s*DROP\s+TABLE\b`)
	reDropColumn = regexp.MustCompile(`(?i)^DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?("?[A-Za-z0-9_]+"?)\b`)
	reDropConstraint = regexp.MustCompile(`(?i)^DROP\s+CONSTRAINT\b`)
)

// AnalyzeStatements runs all deterministic static hazard rules (Layer 2) on parsed statements.
func AnalyzeStatements(stmts []Statement) []Finding {
	var findings []Finding
	for _, st := range stmts {
		findings = append(findings, analyzeStatement(st)...)
	}
	return findings
}

func analyzeStatement(st Statement) []Finding {
	sql := st.CleanSQL
	if sql == "" {
		return nil
	}

	var out []Finding
	add := func(f Finding) {
		if st.ShouldIgnore(f.RuleID) {
			return
		}
		f.File = st.File
		f.Line = st.StartLine
		f.Snippet = compactSnippet(st.SQL, 240)
		out = append(out, f)
	}

	// LG001: CREATE [UNIQUE] INDEX without CONCURRENTLY
	if reCreateIndex.MatchString(sql) && !reConcurrently.MatchString(sql) {
		table := "<table>"
		if m := reCreateIndexName.FindStringSubmatch(sql); m != nil && m[2] != "" {
			table = m[2]
		}
		fixSQL := injectConcurrently(sql, "CREATE")
		add(Finding{
			RuleID:     "LG001",
			Severity:   SeverityError,
			Hazard:     "CREATE INDEX without CONCURRENTLY",
			LockProof:  fmt.Sprintf("ShareLock on table %s (blocks concurrent writes)", table),
			Why:        "Non-concurrent index builds block INSERT, UPDATE, and DELETE on the target table until index creation completes.",
			FixSummary: "Use CREATE INDEX CONCURRENTLY (outside a transaction block).",
			FixSQL:     fixSQL + ";",
		})
		return out
	}

	// LG002: DROP INDEX without CONCURRENTLY
	if reDropIndex.MatchString(sql) && !reConcurrently.MatchString(sql) {
		fixSQL := injectConcurrently(sql, "DROP")
		add(Finding{
			RuleID:     "LG002",
			Severity:   SeverityError,
			Hazard:     "DROP INDEX without CONCURRENTLY",
			LockProof:  "AccessExclusiveLock on target table (blocks reads and writes)",
			Why:        "Dropping an index without CONCURRENTLY acquires an AccessExclusiveLock, blocking all reads and writes.",
			FixSummary: "Use DROP INDEX CONCURRENTLY (outside a transaction block).",
			FixSQL:     fixSQL + ";",
		})
		return out
	}

	// LG007: LOCK TABLE / VACUUM FULL / CLUSTER
	if reLockTable.MatchString(sql) {
		add(Finding{
			RuleID:     "LG007",
			Severity:   SeverityError,
			Hazard:     "Explicit LOCK TABLE statement",
			LockProof:  "AccessExclusiveLock / blocking table lock",
			Why:        "Explicit table locks halt concurrent application queries and risk cascading connection pool exhaustion.",
			FixSummary: "Remove explicit LOCK TABLE and use row-level locking or batched updates.",
			FixSQL:     "-- Remove LOCK TABLE and process rows in small batches instead.",
		})
		return out
	}
	if reVacuumFull.MatchString(sql) {
		add(Finding{
			RuleID:       "LG007",
			Severity:     SeverityError,
			Hazard:       "VACUUM FULL rewrites entire table",
			LockProof:    "AccessExclusiveLock + full table rewrite",
			TableRewrite: "yes (VACUUM FULL copies the entire table)",
			Why:          "VACUUM FULL locks the table against all reads and writes while rewriting it on disk.",
			FixSummary:   "Use online maintenance (pg_repack or regular VACUUM) instead of VACUUM FULL.",
			FixSQL:       "-- Use regular VACUUM or pg_repack outside blocking migrations:\nVACUUM ANALYZE;",
		})
		return out
	}
	if reCluster.MatchString(sql) {
		add(Finding{
			RuleID:       "LG007",
			Severity:     SeverityError,
			Hazard:       "CLUSTER rewrites entire table",
			LockProof:    "AccessExclusiveLock + full table rewrite",
			TableRewrite: "yes (CLUSTER physically reorders and rewrites the table)",
			Why:          "CLUSTER holds an AccessExclusiveLock for the full duration of the table rewrite.",
			FixSummary:   "Avoid CLUSTER in migrations; use pg_repack for online clustering.",
			FixSQL:       "-- Avoid CLUSTER in migrations; run pg_repack during maintenance if needed.",
		})
		return out
	}

	// LG008: DROP TABLE
	if reDropTable.MatchString(sql) {
		add(Finding{
			RuleID:     "LG008",
			Severity:   SeverityWarn,
			Hazard:     "Destructive DROP TABLE",
			LockProof:  "AccessExclusiveLock + irreversible data loss risk",
			Why:        "Dropping a table acquires AccessExclusiveLock and permanently deletes data while older app instances may still query it.",
			FixSummary: "Stop reading/writing the table in app code first, then drop in a follow-up PR.",
			FixSQL:     "-- 1. Deploy code that no longer references this table.\n-- 2. In a follow-up migration, drop it with:\n-- lockguard:ignore LG008\n" + st.SQL + ";",
		})
		return out
	}

	// ALTER TABLE actions (supports comma-separated sub-commands)
	if m := reAlterTable.FindStringSubmatch(sql); m != nil {
		table := m[1]
		actions := splitTopLevelCommas(m[2])
		for _, rawAction := range actions {
			action := strings.TrimSpace(rawAction)
			if action == "" {
				continue
			}

			// LG003: ALTER COLUMN ... TYPE ...
			if cm := reAlterColType.FindStringSubmatch(action); cm != nil {
				col := cm[1]
				newType := cm[2]
				add(Finding{
					RuleID:       "LG003",
					Severity:     SeverityError,
					Hazard:       fmt.Sprintf("ALTER TABLE %s ALTER COLUMN %s TYPE", table, col),
					LockProof:    fmt.Sprintf("AccessExclusiveLock on table %s + table rewrite", table),
					TableRewrite: "yes (column type change typically rewrites table)",
					Why:          "Changing a column type holds an AccessExclusiveLock while PostgreSQL scans and rewrites the table.",
					FixSummary:   "Expand-and-contract: add a new column, backfill in batches, swap, then drop old column.",
					FixSQL: fmt.Sprintf(
						"-- Step 1: Add new column\nALTER TABLE %s ADD COLUMN %s_new %s;\n-- Step 2: Backfill in small batches in application/worker code\n-- Step 3: Swap reads/writes to %s_new, then drop %s in a follow-up PR",
						table, stripQuotes(col), newType, stripQuotes(col), col,
					),
				})
				continue
			}

			// LG004: ADD [CONSTRAINT] CHECK / FOREIGN KEY without NOT VALID
			if cm := reAddConstraint.FindStringSubmatch(action); cm != nil && !reNotValid.MatchString(action) {
				constraintName := cm[1]
				if constraintName == "" {
					constraintName = "<constraint_name>"
				}
				constraintType := strings.ToUpper(strings.Join(strings.Fields(cm[2]), " "))
				lockMode := "AccessExclusiveLock"
				if constraintType == "FOREIGN KEY" {
					lockMode = "ShareRowExclusiveLock"
				}
				add(Finding{
					RuleID:     "LG004",
					Severity:   SeverityError,
					Hazard:     fmt.Sprintf("ADD %s constraint without NOT VALID on %s", constraintType, table),
					LockProof:  fmt.Sprintf("%s on table %s (full table scan)", lockMode, table),
					Why:        fmt.Sprintf("Validating a %s constraint inline holds a blocking lock while scanning every existing row.", constraintType),
					FixSummary: "Add constraint with NOT VALID, then run VALIDATE CONSTRAINT.",
					FixSQL: fmt.Sprintf(
						"ALTER TABLE %s %s NOT VALID;\nALTER TABLE %s VALIDATE CONSTRAINT %s;",
						table, action, table, constraintName,
					),
				})
				continue
			}

			// LG005: ALTER COLUMN ... SET NOT NULL
			if cm := reSetNotNull.FindStringSubmatch(action); cm != nil {
				col := cm[1]
				chkName := fmt.Sprintf("%s_%s_not_null", sanitizeIdent(table), sanitizeIdent(col))
				add(Finding{
					RuleID:     "LG005",
					Severity:   SeverityError,
					Hazard:     fmt.Sprintf("SET NOT NULL on %s.%s", table, col),
					LockProof:  fmt.Sprintf("AccessExclusiveLock on table %s (full table scan)", table),
					Why:        "SET NOT NULL acquires AccessExclusiveLock while scanning the entire table unless a validated CHECK (col IS NOT NULL) constraint already exists.",
					FixSummary: "Add CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT, then SET NOT NULL.",
					FixSQL: fmt.Sprintf(
						"ALTER TABLE %s ADD CONSTRAINT %s CHECK (%s IS NOT NULL) NOT VALID;\nALTER TABLE %s VALIDATE CONSTRAINT %s;\nALTER TABLE %s ALTER COLUMN %s SET NOT NULL;\nALTER TABLE %s DROP CONSTRAINT %s;",
						table, chkName, col,
						table, chkName,
						table, col,
						table, chkName,
					),
				})
				continue
			}

			// LG006: ADD COLUMN ... DEFAULT <volatile>
			if cm := reAddColumnDefault.FindStringSubmatch(action); cm != nil {
				col := cm[1]
				defaultExpr := cm[2]
				if vm := reVolatileFunc.FindStringSubmatch(defaultExpr); vm != nil {
					add(Finding{
						RuleID:       "LG006",
						Severity:     SeverityError,
						Hazard:       fmt.Sprintf("ADD COLUMN %s with volatile DEFAULT (%s()) on %s", col, vm[1], table),
						LockProof:    fmt.Sprintf("AccessExclusiveLock on table %s + table rewrite", table),
						TableRewrite: "yes (volatile DEFAULT requires per-row evaluation and rewrite)",
						Why:          fmt.Sprintf("PostgreSQL cannot optimize volatile default %s() as a metadata-only change; it rewrites the entire table under AccessExclusiveLock.", vm[1]),
						FixSummary:   "Add nullable column first, set DEFAULT for new rows, backfill in batches, then apply constraints.",
						FixSQL: fmt.Sprintf(
							"ALTER TABLE %s ADD COLUMN %s <type>;\nALTER TABLE %s ALTER COLUMN %s SET DEFAULT %s;\n-- Backfill existing rows in small batches before adding NOT NULL.",
							table, col, table, col, defaultExpr,
						),
					})
					continue
				}
			}

			// LG008: DROP [COLUMN] (not DROP CONSTRAINT)
			if !reDropConstraint.MatchString(action) {
				if cm := reDropColumn.FindStringSubmatch(action); cm != nil {
					col := cm[1]
					add(Finding{
						RuleID:     "LG008",
						Severity:   SeverityWarn,
						Hazard:     fmt.Sprintf("Destructive DROP COLUMN %s on %s", col, table),
						LockProof:  fmt.Sprintf("AccessExclusiveLock on table %s + data loss risk", table),
						Why:        "Dropping a column acquires AccessExclusiveLock and breaks running application instances that still select or insert that column.",
						FixSummary: "Stop referencing the column in app code first, then drop in a follow-up PR.",
						FixSQL:     fmt.Sprintf("-- 1. Remove all references to %s.%s in application code.\n-- 2. In a follow-up PR:\n-- lockguard:ignore LG008\nALTER TABLE %s DROP COLUMN %s;", table, col, table, col),
					})
				}
			}
		}
	}

	return out
}

func injectConcurrently(sql, verb string) string {
	re := regexp.MustCompile(`(?i)\b` + verb + `\s+(UNIQUE\s+)?INDEX\b`)
	loc := re.FindStringIndex(sql)
	if loc == nil {
		return sql
	}
	return sql[:loc[1]] + " CONCURRENTLY" + sql[loc[1]:]
}

// splitTopLevelCommas splits a string by commas that are outside parentheses and quotes.
func splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	inSingle := false
	inDouble := false
	start := 0

	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			if inSingle && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			if inDouble && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			inDouble = !inDouble
			continue
		}
		if inSingle || inDouble {
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func stripQuotes(ident string) string {
	return strings.Trim(ident, `"`)
}

func sanitizeIdent(ident string) string {
	s := stripQuotes(ident)
	s = strings.ReplaceAll(s, ".", "_")
	return strings.ToLower(s)
}

func compactSnippet(sql string, maxLen int) string {
	s := normalizeWhitespace(sql)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
