package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPGDataDir = "/tmp/lockguard-pgdata"
	defaultPGSockDir = "/tmp/lockguard-pgsock"
	defaultPGDB      = "lockguard"
)

// EphemeralPG manages a disposable local PostgreSQL cluster communicating
// strictly over a Unix domain socket (listen_addresses='').
type EphemeralPG struct {
	DataDir    string
	SockDir    string
	LogFile    string
	DBName     string
	User       string
	switchUser string // Non-empty when invoked as root (UID 0) and delegating to postgres user
	started    bool
}

// StartEphemeralPG initializes and boots a fresh PostgreSQL cluster.
// It fails gracefully with an explanatory error if initdb/pg_ctl/psql are unavailable
// or if running as root without a usable non-root user switch helper.
func StartEphemeralPG() (*EphemeralPG, error) {
	for _, bin := range []string{"initdb", "pg_ctl", "psql"} {
		if _, err := exec.LookPath(bin); err != nil {
			return nil, fmt.Errorf("%s not found in PATH (%w)", bin, err)
		}
	}

	pg := &EphemeralPG{
		DataDir: defaultPGDataDir,
		SockDir: defaultPGSockDir,
		LogFile: filepath.Join(defaultPGDataDir, "postgres.log"),
		DBName:  defaultPGDB,
		User:    "postgres",
	}

	// Clean up any stale directories from a previous run.
	_ = os.RemoveAll(pg.DataDir)
	_ = os.RemoveAll(pg.SockDir)

	if err := os.MkdirAll(pg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create pgdata dir: %w", err)
	}
	if err := os.MkdirAll(pg.SockDir, 0o777); err != nil {
		_ = os.RemoveAll(pg.DataDir)
		return nil, fmt.Errorf("create pgsock dir: %w", err)
	}

	// PostgreSQL refuses to run initdb/postgres as UID 0 (root).
	if os.Geteuid() == 0 {
		helper, err := findUserSwitchHelper()
		if err != nil {
			pg.cleanupDirs()
			return nil, fmt.Errorf("running as root (UID 0) and cannot switch to non-root user for PostgreSQL: %w", err)
		}
		pg.switchUser = helper
		if err := chownToPostgres(pg.DataDir, pg.SockDir); err != nil {
			pg.cleanupDirs()
			return nil, fmt.Errorf("running as root (UID 0) and failed to chown pg directories to postgres user: %w", err)
		}
	} else {
		// When running unprivileged, connect as the current OS username.
		if u := strings.TrimSpace(os.Getenv("USER")); u != "" {
			pg.User = u
		}
	}

	// Initialize database cluster with trust auth on local Unix socket only.
	initArgs := []string{
		"-D", pg.DataDir,
		"--username=" + pg.User,
		"--auth-local=trust",
		"--auth-host=reject",
		"--encoding=UTF8",
		"--no-sync",
	}
	if out, err := pg.runAsPG("initdb", initArgs...); err != nil {
		pg.cleanupDirs()
		return nil, fmt.Errorf("initdb failed: %v\n%s", err, strings.TrimSpace(out))
	}

	// Disable TCP networking completely and bind strictly to the local Unix socket dir.
	opts := fmt.Sprintf("-c listen_addresses='' -c unix_socket_directories='%s' -c fsync=off -c synchronous_commit=off", pg.SockDir)
	startArgs := []string{
		"-D", pg.DataDir,
		"-l", pg.LogFile,
		"-o", opts,
		"-w",
		"start",
	}
	if out, err := pg.runAsPG("pg_ctl", startArgs...); err != nil {
		logText := ""
		if b, rErr := os.ReadFile(pg.LogFile); rErr == nil && len(b) > 0 {
			logText = "\npostgres.log:\n" + strings.TrimSpace(string(b))
		}
		pg.cleanupDirs()
		return nil, fmt.Errorf("pg_ctl start failed: %v\n%s%s", err, strings.TrimSpace(out), logText)
	}
	pg.started = true

	// Wait briefly for socket readiness (usually immediate after pg_ctl -w).
	if err := pg.waitReady(5 * time.Second); err != nil {
		pg.Close()
		return nil, err
	}

	// Create dedicated test database.
	if _, err := pg.ExecSQL("postgres", fmt.Sprintf("CREATE DATABASE %s;", quoteIdent(pg.DBName))); err != nil {
		pg.Close()
		return nil, fmt.Errorf("create database %q: %w", pg.DBName, err)
	}

	return pg, nil
}

// Close stops the ephemeral PostgreSQL server and removes temporary directories.
func (pg *EphemeralPG) Close() {
	if pg == nil {
		return
	}
	if pg.started {
		_, _ = pg.runAsPG("pg_ctl", "-D", pg.DataDir, "-m", "immediate", "-w", "stop")
		pg.started = false
	}
	pg.cleanupDirs()
}

func (pg *EphemeralPG) cleanupDirs() {
	_ = os.RemoveAll(pg.DataDir)
	_ = os.RemoveAll(pg.SockDir)
}

func (pg *EphemeralPG) waitReady(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := pg.ExecSQL("postgres", "SELECT 1;"); err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("ephemeral PostgreSQL did not accept connections within %s", timeout)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ExecSQL executes SQL against the specified database via psql over the local Unix socket
// and returns unaligned, tuples-only output.
func (pg *EphemeralPG) ExecSQL(db, sql string) (string, error) {
	args := []string{
		"-X",
		"-v", "ON_ERROR_STOP=1",
		"-h", pg.SockDir,
		"-U", pg.User,
		"-d", db,
		"-A",
		"-t",
		"-F", "\t",
	}
	cmd := pg.buildCmd("psql", args...)
	cmd.Stdin = strings.NewReader(sql)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = err.Error()
		}
		return stdout.String(), fmt.Errorf("psql error: %s", errMsg)
	}
	return strings.TrimSpace(stdout.String()), nil
}

func (pg *EphemeralPG) runAsPG(bin string, args ...string) (string, error) {
	cmd := pg.buildCmd(bin, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (pg *EphemeralPG) buildCmd(bin string, args ...string) *exec.Cmd {
	switch pg.switchUser {
	case "su-exec":
		fullArgs := append([]string{"postgres", bin}, args...)
		return exec.Command("su-exec", fullArgs...)
	case "runuser":
		fullArgs := append([]string{"-u", "postgres", "--", bin}, args...)
		return exec.Command("runuser", fullArgs...)
	case "su":
		parts := make([]string, 0, len(args)+1)
		parts = append(parts, shellQuote(bin))
		for _, a := range args {
			parts = append(parts, shellQuote(a))
		}
		return exec.Command("su", "-s", "/bin/sh", "postgres", "-c", strings.Join(parts, " "))
	default:
		return exec.Command(bin, args...)
	}
}

func findUserSwitchHelper() (string, error) {
	// Ensure a "postgres" OS user exists before trying to switch to it.
	if err := exec.Command("id", "postgres").Run(); err != nil {
		return "", fmt.Errorf("postgres user does not exist: %w", err)
	}
	for _, helper := range []string{"su-exec", "runuser", "su"} {
		if _, err := exec.LookPath(helper); err == nil {
			return helper, nil
		}
	}
	return "", fmt.Errorf("no su-exec, runuser, or su binary available in PATH")
}

func chownToPostgres(dirs ...string) error {
	args := append([]string{"-R", "postgres:postgres"}, dirs...)
	cmd := exec.Command("chown", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func quoteIdent(ident string) string {
	return `"` + strings.ReplaceAll(ident, `"`, `""`) + `"`
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func parseInt64Safe(s string) (int64, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
