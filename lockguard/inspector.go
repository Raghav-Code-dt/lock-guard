package main

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ObservedLock records a blocking lock captured live from pg_locks.
type ObservedLock struct {
	Table string
	Mode  string
}

// TableRewrite records a physical pg_class.relfilenode change on a user table.
type TableRewrite struct {
	Table  string
	Before int64
	After  int64
}

// InspectionResult captures ground-truth runtime evidence from ephemeral Postgres.
type InspectionResult struct {
	Locks       []ObservedLock
	Rewrites    []TableRewrite
	CheckedLive bool
	SkippedTx   bool
	ExecErr     string
}

const (
	relfilenodeQuery = `
SELECT n.nspname || '.' || c.relname, c.relfilenode
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
ORDER BY 1;`

	blockingLocksQuery = `
SELECT DISTINCT n.nspname || '.' || c.relname, l.mode
FROM pg_locks l
JOIN pg_class c ON c.oid = l.relation
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE l.pid = pg_backend_pid()
  AND l.granted
  AND c.relkind = 'r'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND l.mode IN ('AccessExclusiveLock', 'ShareLock', 'ShareRowExclusiveLock')
ORDER BY 1, 2;`
)

var (
	reNonTxStmt     = regexp.MustCompile(`(?i)^\s*(?:CREATE\s+(?:UNIQUE\s+)?INDEX\s+CONCURRENTLY|DROP\s+INDEX\s+CONCURRENTLY|VACUUM|CLUSTER)\b`)
	reCreateTable   = regexp.MustCompile(`(?i)^\s*CREATE\s+TABLE\b`)
	reAddColumnOnly = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:"?[A-Za-z0-9_."]+"?)\s+ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:"?[A-Za-z0-9_]+"?)\s+`)
)

// ListBaselineSQLFiles returns sorted baseline .sql files present on baseRef,
// excluding down-migrations, fixtures, and files already modified in the PR.
func ListBaselineSQLFiles(repoDir, baseRef string, excluded map[string]bool) ([]string, error) {
	if baseRef == "" {
		return nil, nil
	}
	out, err := runGit(repoDir, "ls-tree", "-r", "--name-only", baseRef)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, line := range strings.Split(string(out), "\n") {
		p := toSlashClean(strings.TrimSpace(line))
		if p == "" || !isTargetSQLPath(p) {
			continue
		}
		if excluded[p] {
			continue
		}
		files = append(files, p)
	}
	sort.Strings(files)
	return files, nil
}

// ReplayBaseline loads and executes each baseline SQL file from baseRef into the ephemeral DB.
func ReplayBaseline(pg *EphemeralPG, repoDir, baseRef string, files []string) error {
	for _, rel := range files {
		data, err := runGit(repoDir, "show", baseRef+":"+rel)
		if err != nil {
			return fmt.Errorf("read baseline %s from %s: %w", rel, baseRef, err)
		}
		if strings.TrimSpace(string(data)) == "" {
			continue
		}
		if _, err := pg.ExecSQL(pg.DBName, string(data)); err != nil {
			return fmt.Errorf("replay baseline %s failed: %w", rel, err)
		}
	}
	return nil
}

// SnapshotRelfilenodes queries pg_class.relfilenode for all user tables.
func SnapshotRelfilenodes(pg *EphemeralPG) (map[string]int64, error) {
	out, err := pg.ExecSQL(pg.DBName, relfilenodeQuery)
	if err != nil {
		return nil, err
	}
	return parseRelfilenodes(out), nil
}

func parseRelfilenodes(out string) map[string]int64 {
	res := make(map[string]int64)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 2 {
			continue
		}
		if node, ok := parseInt64Safe(parts[1]); ok {
			res[parts[0]] = node
		}
	}
	return res
}

func parseObservedLocks(out string) []ObservedLock {
	var locks []ObservedLock
	seen := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) != 2 {
			continue
		}
		key := parts[0] + "|" + parts[1]
		if seen[key] {
			continue
		}
		seen[key] = true
		locks = append(locks, ObservedLock{Table: parts[0], Mode: parts[1]})
	}
	return locks
}

func diffRelfilenodes(before, after map[string]int64) []TableRewrite {
	var rewrites []TableRewrite
	for table, beforeNode := range before {
		afterNode, exists := after[table]
		if exists && afterNode != beforeNode {
			rewrites = append(rewrites, TableRewrite{
				Table:  table,
				Before: beforeNode,
				After:  afterNode,
			})
		}
	}
	sort.Slice(rewrites, func(i, j int) bool {
		return rewrites[i].Table < rewrites[j].Table
	})
	return rewrites
}

// InspectStatement executes a single statement against the ephemeral Postgres cluster,
// recording live pg_locks and any physical table rewrites (relfilenode changes).
func InspectStatement(pg *EphemeralPG, st Statement) InspectionResult {
	sql := st.CleanSQL
	if sql == "" {
		return InspectionResult{}
	}

	// Non-transactional statements (CONCURRENTLY, VACUUM, CLUSTER) cannot run inside BEGIN/COMMIT.
	if reNonTxStmt.MatchString(sql) {
		_, err := pg.ExecSQL(pg.DBName, sql+";")
		res := InspectionResult{CheckedLive: err == nil, SkippedTx: true}
		if err != nil {
			res.ExecErr = err.Error()
		}
		return res
	}

	before, err := SnapshotRelfilenodes(pg)
	if err != nil {
		return InspectionResult{ExecErr: err.Error()}
	}

	// Execute the statement inside a transaction and inspect pg_locks held by this backend before COMMIT.
	script := fmt.Sprintf("BEGIN;\n%s;\n%s\nCOMMIT;\n", st.SQL, blockingLocksQuery)
	out, execErr := pg.ExecSQL(pg.DBName, script)
	if execErr != nil {
		return InspectionResult{ExecErr: execErr.Error()}
	}

	after, err := SnapshotRelfilenodes(pg)
	if err != nil {
		return InspectionResult{
			Locks:       parseObservedLocks(out),
			CheckedLive: true,
			ExecErr:     err.Error(),
		}
	}

	return InspectionResult{
		Locks:       parseObservedLocks(out),
		Rewrites:    diffRelfilenodes(before, after),
		CheckedLive: true,
	}
}

// MergeFindings combines Layer 2 static findings with Layer 1 live Postgres evidence.
// It enriches findings with observed lock/rewrite proof and suppresses false-positive
// rewrite findings when live Postgres proves no rewrite occurred.
func MergeFindings(st Statement, staticFindings []Finding, res InspectionResult) []Finding {
	if !res.CheckedLive || res.SkippedTx {
		return staticFindings
	}

	lockDesc := formatLocks(res.Locks)
	rewriteDesc := formatRewrites(res.Rewrites)
	hasRewrite := len(res.Rewrites) > 0

	var merged []Finding
	for _, f := range staticFindings {
		// Suppress rewrite-only false positives (e.g., LG006) when live PG proves no rewrite happened.
		if f.RuleID == "LG006" && !hasRewrite {
			continue
		}

		if lockDesc != "" {
			f.LockProof = "Observed lock: " + lockDesc
		}
		if hasRewrite {
			f.TableRewrite = "yes (" + rewriteDesc + ")"
		} else if f.RuleID == "LG003" || f.TableRewrite != "" {
			f.TableRewrite = "no (relfilenode unchanged)"
		}
		merged = append(merged, f)
	}

	// If no static rule fired, report unexpected live blocking rewrites (skipping CREATE TABLE).
	if len(merged) == 0 && !reCreateTable.MatchString(st.CleanSQL) && !st.ShouldIgnore("LG099") {
		if hasRewrite {
			merged = append(merged, Finding{
				RuleID:       "LG099",
				Severity:     SeverityError,
				File:         st.File,
				Line:         st.StartLine,
				Hazard:       "Live PostgreSQL detected physical table rewrite",
				LockProof:    defaultIfEmpty(lockDesc, "AccessExclusiveLock"),
				TableRewrite: "yes (" + rewriteDesc + ")",
				Why:          "PostgreSQL rewrote the table's physical storage file (relfilenode changed), which blocks production traffic on large tables.",
				FixSummary:   "Use an expand-and-contract migration or batched backfill instead of rewriting the table in place.",
				FixSQL:       "-- Rewrite detected at runtime: split into add-column, batched backfill, and swap steps.",
				Snippet:      compactSnippet(st.SQL, 240),
			})
		} else if len(res.Locks) > 0 && !isSafeMetadataAlter(st.CleanSQL) {
			// Avoid noisy reports on safe metadata-only statements that have no rewrite.
			// Keep LG099 focused on unexpected runtime rewrites.
			_ = reAddColumnOnly
		}
	}

	return merged
}

func isSafeMetadataAlter(cleanSQL string) bool {
	return reAddColumnOnly.MatchString(cleanSQL)
}

func formatLocks(locks []ObservedLock) string {
	if len(locks) == 0 {
		return ""
	}
	parts := make([]string, 0, len(locks))
	for _, l := range locks {
		parts = append(parts, fmt.Sprintf("%s on %s", l.Mode, l.Table))
	}
	return strings.Join(parts, ", ")
}

func formatRewrites(rewrites []TableRewrite) string {
	if len(rewrites) == 0 {
		return ""
	}
	parts := make([]string, 0, len(rewrites))
	for _, r := range rewrites {
		parts = append(parts, fmt.Sprintf("%s relfilenode %d -> %d", r.Table, r.Before, r.After))
	}
	return strings.Join(parts, ", ")
}

func defaultIfEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
