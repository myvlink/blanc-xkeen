package main

import (
	"os/exec"
	"runtime"
	"syscall"
)

// Linux ties Pdeathsig to the creating thread. Keep it alive until Wait.
func bindProbeLifetime(cmd *exec.Cmd) func() {
	runtime.LockOSThread()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return runtime.UnlockOSThread
}
