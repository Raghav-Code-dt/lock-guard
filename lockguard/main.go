package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	baseRef := flag.String("base", "", "Git base ref to diff against (auto-detected if empty)")
	repoDir := flag.String("repo", ".", "Path to repository root")
	filesFlag := flag.String("files", "", "Comma-separated SQL file paths to analyze (bypasses git diff)")
	strictWarnings := flag.Bool("strict-warnings", false, "Fail on WARN-level findings as well as ERROR")
	staticOnly := flag.Bool("static-only", false, "Skip live ephemeral PostgreSQL verification and run static rules only")
	flag.Parse()

	code := run(*repoDir, *baseRef, parseFilesFlag(*filesFlag, flag.Args()), *strictWarnings, *staticOnly, os.Stdout, os.Stderr)
	os.Exit(code)
}

func parseFilesFlag(filesFlag string, args []string) []string {
	var files []string
	if strings.TrimSpace(filesFlag) != "" {
		for _, part := range strings.Split(filesFlag, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				files = append(files, p)
			}
		}
	}
	for _, a := range args {
		a = strings.TrimSpace(a)
		if a != "" {
			files = append(files, a)
		}
	}
	return files
}

func run(repoDir, baseRef string, explicitFiles []string, strictWarnings, staticOnly bool, stdout, stderr io.Writer) int {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		fmt.Fprintf(stderr, "lockguard: failed to resolve repo directory %q: %v\n", repoDir, err)
		return 1
	}

	resolvedBase := resolveBaseRef(absRepo, baseRef)
	var files []string
	if len(explicitFiles) > 0 {
		for _, f := range explicitFiles {
			files = append(files, toSlashClean(f))
		}
	} else {
		files, err = discoverChangedSQLFiles(absRepo, resolvedBase)
		if err != nil {
			fmt.Fprintf(stderr, "lockguard: warning: git diff discovery failed (%v); treating as no SQL changes.\n", err)
			fmt.Fprintln(stdout, "Lock Guard: no SQL migrations changed; passing.")
			return 0
		}
	}

	if len(files) == 0 {
		fmt.Fprintln(stdout, "Lock Guard: no SQL migrations changed; passing.")
		return 0
	}

	sort.Strings(files)

	// Layer 1: Try booting ephemeral PostgreSQL and replaying baseline migrations.
	// If unavailable or baseline replay fails, degrade cleanly to Layer 2 static analysis.
	var pg *EphemeralPG
	if staticOnly {
		fmt.Fprintln(stdout, "Lock Guard mode: Layer 2 (Static Fallback) — reason: --static-only flag set")
	} else {
		pg, err = StartEphemeralPG()
		if err != nil {
			fmt.Fprintf(stdout, "Lock Guard mode: Layer 2 (Static Fallback) — reason: %v\n", err)
		} else {
			defer pg.Close()
			changedSet := make(map[string]bool, len(files))
			for _, f := range files {
				changedSet[f] = true
			}
			baselineFiles, bErr := ListBaselineSQLFiles(absRepo, resolvedBase, changedSet)
			if bErr != nil {
				fmt.Fprintf(stdout, "Lock Guard mode: Layer 2 (Static Fallback) — reason: could not list baseline migrations (%v)\n", bErr)
				pg.Close()
				pg = nil
			} else if len(baselineFiles) > 0 {
				if rErr := ReplayBaseline(pg, absRepo, resolvedBase, baselineFiles); rErr != nil {
					fmt.Fprintf(stdout, "Lock Guard mode: Layer 2 (Static Fallback) — reason: baseline replay failed (%v)\n", rErr)
					pg.Close()
					pg = nil
				} else {
					fmt.Fprintf(stdout, "Lock Guard mode: Layer 1 (Live Postgres) — %d baseline migration(s) replayed\n", len(baselineFiles))
				}
			} else {
				fmt.Fprintln(stdout, "Lock Guard mode: Layer 1 (Live Postgres) — no prior baseline migrations")
			}
		}
	}

	var allFindings []Finding
	for _, relPath := range files {
		fullPath := relPath
		if !filepath.IsAbs(relPath) {
			fullPath = filepath.Join(absRepo, filepath.FromSlash(relPath))
		}
		data, readErr := os.ReadFile(fullPath)
		if readErr != nil {
			// Skip files deleted or unavailable after diff listing.
			if os.IsNotExist(readErr) {
				continue
			}
			fmt.Fprintf(stderr, "lockguard: failed to read %s: %v\n", relPath, readErr)
			return 1
		}
		stmts := ParseSQL(toSlashClean(relPath), string(data))
		for _, st := range stmts {
			staticFindings := analyzeStatement(st)
			if pg != nil {
				res := InspectStatement(pg, st)
				allFindings = append(allFindings, MergeFindings(st, staticFindings, res)...)
			} else {
				allFindings = append(allFindings, staticFindings...)
			}
		}
	}

	modeLabel := "static"
	if pg != nil {
		modeLabel = "live+static"
	}

	if len(allFindings) == 0 {
		fmt.Fprintf(stdout, "Lock Guard (%s): checked %d SQL file(s) — no blocking locks or rewrites detected.\n", modeLabel, len(files))
		return 0
	}

	errorCount := 0
	warnCount := 0
	for _, f := range allFindings {
		if f.Severity == SeverityError {
			errorCount++
		} else {
			warnCount++
		}
		fmt.Fprintln(stdout, formatAnnotation(f))
		fmt.Fprintln(stdout, formatRemediationBlock(f))
	}

	fmt.Fprintf(stdout, "Lock Guard (%s): checked %d SQL file(s) — %d error(s), %d warning(s).\n", modeLabel, len(files), errorCount, warnCount)
	if errorCount > 0 || (strictWarnings && warnCount > 0) {
		return 1
	}
	return 0
}

func formatAnnotation(f Finding) string {
	level := "error"
	if f.Severity == SeverityWarn {
		level = "warning"
	}
	proof := f.LockProof
	if f.TableRewrite != "" {
		proof += "; Table rewrite: " + f.TableRewrite
	}
	return fmt.Sprintf("::%s file=%s,line=%d::[%s] %s (%s) — Fix: %s",
		level, f.File, f.Line, f.RuleID, f.Hazard, proof, f.FixSummary)
}

func formatRemediationBlock(f Finding) string {
	var b strings.Builder
	b.WriteString(strings.Repeat("-", 72) + "\n")
	fmt.Fprintf(&b, "[%s] %s — %s:%d\n", f.RuleID, f.Severity, f.File, f.Line)
	fmt.Fprintf(&b, "Hazard:   %s\n", f.Hazard)
	fmt.Fprintf(&b, "Proof:    %s\n", f.LockProof)
	if f.TableRewrite != "" {
		fmt.Fprintf(&b, "Rewrite:  %s\n", f.TableRewrite)
	}
	fmt.Fprintf(&b, "Why:      %s\n", f.Why)
	fmt.Fprintf(&b, "SQL:      %s\n", f.Snippet)
	b.WriteString("Suggested zero-downtime replacement:\n")
	for _, line := range strings.Split(f.FixSQL, "\n") {
		fmt.Fprintf(&b, "  %s\n", line)
	}
	fmt.Fprintf(&b, "Escape hatch: add `-- lockguard:ignore %s` immediately above this statement.\n", f.RuleID)
	return b.String()
}

func discoverChangedSQLFiles(repoDir, explicitBase string) ([]string, error) {
	base := resolveBaseRef(repoDir, explicitBase)

	var out []byte
	var err error
	if base != "" {
		// Preferred: merge-base three-dot diff against base ref.
		out, err = runGit(repoDir, "diff", "--name-only", "--diff-filter=ACMR", base+"...HEAD")
		if err != nil {
			// Fallback: direct two-dot diff (e.g., shallow clone without merge-base).
			out, err = runGit(repoDir, "diff", "--name-only", "--diff-filter=ACMR", base, "HEAD")
		}
	} else {
		// Single-commit repo fallback: inspect files touched by HEAD.
		out, err = runGit(repoDir, "diff-tree", "--no-commit-id", "--name-only", "--diff-filter=ACMR", "-r", "HEAD")
	}
	if err != nil {
		return nil, err
	}

	var files []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(out), "\n") {
		p := toSlashClean(strings.TrimSpace(line))
		if p == "" || seen[p] {
			continue
		}
		if !isTargetSQLPath(p) {
			continue
		}
		seen[p] = true
		files = append(files, p)
	}
	return files, nil
}

func resolveBaseRef(repoDir, explicitBase string) string {
	candidates := []string{}
	if strings.TrimSpace(explicitBase) != "" {
		candidates = append(candidates, strings.TrimSpace(explicitBase))
	}
	if ghBase := strings.TrimSpace(os.Getenv("GITHUB_BASE_REF")); ghBase != "" {
		candidates = append(candidates, "origin/"+ghBase, ghBase)
	}
	candidates = append(candidates, "origin/main", "origin/master", "main", "master", "HEAD~1")

	for _, ref := range candidates {
		if refExists(repoDir, ref) {
			return ref
		}
	}
	return ""
}

func refExists(repoDir, ref string) bool {
	_, err := runGit(repoDir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	return err == nil
}

func runGit(repoDir string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = repoDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.Bytes(), nil
}

func isTargetSQLPath(p string) bool {
	lower := strings.ToLower(toSlashClean(p))
	if !strings.HasSuffix(lower, ".sql") {
		return false
	}
	base := lower[strings.LastIndex(lower, "/")+1:]
	if strings.HasSuffix(base, ".down.sql") ||
		strings.HasSuffix(base, "_down.sql") ||
		strings.HasPrefix(base, "rollback") {
		return false
	}
	if strings.Contains(lower, "/fixtures/") ||
		strings.HasPrefix(lower, "fixtures/") ||
		strings.Contains(lower, "/testdata/") ||
		strings.HasPrefix(lower, "testdata/") {
		return false
	}
	return true
}

func toSlashClean(p string) string {
	cleaned := filepath.ToSlash(filepath.Clean(p))
	cleaned = strings.TrimPrefix(cleaned, "./")
	return cleaned
}
