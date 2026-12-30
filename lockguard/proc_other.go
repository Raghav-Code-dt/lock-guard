//go:build !linux

package main

import (
	"fmt"
	"os/exec"
)

type pgIdentity struct {
	name string
	uid  uint32
	gid  uint32
}

func resolveNonRootPGIdentity() (pgIdentity, error) {
	return pgIdentity{}, fmt.Errorf("native non-root UID switching is only supported on Linux")
}

func applyPGCredential(_ *exec.Cmd, _ pgIdentity) {}
