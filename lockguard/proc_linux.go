//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

type pgIdentity struct {
	name string
	uid  uint32
	gid  uint32
}

// resolveNonRootPGIdentity finds an existing non-root user (postgres, nobody, nonroot)
// or, when running as root inside an ephemeral microVM, registers a minimal postgres
// entry in /etc/passwd and /etc/group so initdb/postgres getpwuid() checks succeed.
func resolveNonRootPGIdentity() (pgIdentity, error) {
	for _, candidate := range []string{"postgres", "nobody", "nonroot"} {
		u, err := user.Lookup(candidate)
		if err != nil {
			continue
		}
		uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
		gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
		if err1 == nil && err2 == nil && uid != 0 {
			return pgIdentity{name: candidate, uid: uint32(uid), gid: uint32(gid)}, nil
		}
	}

	const fallbackUID uint32 = 65532
	const fallbackGID uint32 = 65532

	passwdEntry := fmt.Sprintf("postgres:x:%d:%d:PostgreSQL:%s:/bin/sh\n", fallbackUID, fallbackGID, defaultPGDataDir)
	pf, err := os.OpenFile("/etc/passwd", os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return pgIdentity{}, fmt.Errorf("no non-root user found and cannot update /etc/passwd: %w", err)
	}
	_, wErr := pf.WriteString(passwdEntry)
	_ = pf.Close()
	if wErr != nil {
		return pgIdentity{}, fmt.Errorf("failed appending postgres user to /etc/passwd: %w", wErr)
	}

	// Best-effort /etc/group update so tools checking group names succeed cleanly.
	if gf, gErr := os.OpenFile("/etc/group", os.O_APPEND|os.O_WRONLY, 0o644); gErr == nil {
		_, _ = gf.WriteString(fmt.Sprintf("postgres:x:%d:\n", fallbackGID))
		_ = gf.Close()
	}

	return pgIdentity{name: "postgres", uid: fallbackUID, gid: fallbackGID}, nil
}

func applyPGCredential(cmd *exec.Cmd, id pgIdentity) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid: id.uid,
		Gid: id.gid,
	}
	cmd.Env = append(os.Environ(),
		"HOME="+defaultPGDataDir,
		"USER="+id.name,
		"LOGNAME="+id.name,
	)
}
