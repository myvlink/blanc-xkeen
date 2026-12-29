//go:build !linux

package main

import "os/exec"

func bindProbeLifetime(*exec.Cmd) func() { return func() {} }
