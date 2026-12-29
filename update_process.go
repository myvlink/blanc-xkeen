package main

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"syscall"
)

func launchUpdate(lock *os.File, req updateRequest) error {
	const binary = "/opt/sbin/blanc-xkeen"
	if !trustedProgram(binary) {
		return errUpdateLaunch
	}
	// S96 only identifies the no-argument process as the web service.
	return startUpdateProcess(exec.Command(binary, "update-worker"), lock, req)
}

func startUpdateProcess(cmd *exec.Cmd, lock *os.File, req updateRequest) error {
	// Hand off a complete request on an unlinked regular file. A pipe
	// writer in the parent could disappear as soon as Start returns.
	input, err := os.CreateTemp(lock.Name(), ".request-")
	if err != nil {
		return err
	}
	defer input.Close()
	if err := os.Remove(input.Name()); err != nil {
		return err
	}
	if err := json.NewEncoder(input).Encode(req); err != nil {
		return err
	}
	if _, err := input.Seek(0, io.SeekStart); err != nil {
		return err
	}
	cmd.Stdin = input
	cmd.ExtraFiles = []*os.File{lock}
	cmd.Dir = "/"
	cmd.Env = updateEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

func readUpdateRequest() (*os.File, updateRequest, error) {
	// Only the install command may explicitly inherit the lock.
	syscall.CloseOnExec(3)
	lock := os.NewFile(3, "update")
	var req updateRequest
	defer os.Stdin.Close()
	info, err := os.Stdin.Stat()
	if err == nil && lock != nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && info.Size() <= 32<<10 {
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid == uint32(os.Geteuid()) && st.Nlink == 0 {
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 32<<10))
			if err == nil && json.Unmarshal(raw, &req) == nil {
				return lock, req, nil
			}
		}
	}
	if lock != nil {
		lock.Close()
	}
	return nil, req, errUpdateLaunch
}

func updateWorkerCommand() int {
	lock, req, err := readUpdateRequest()
	if err != nil {
		return 1
	}
	defer lock.Close()
	// S96 launches the service with 077. opkg expects its usual umask;
	// all updater-owned files and directories explicitly request 0600/0700.
	syscall.Umask(0022)
	if newUpdateSystem().worker(lock, req) != nil {
		return 1
	}
	return 0
}

func installPackage(lock *os.File, path string) error {
	if !trustedProgram(opkgBinary) {
		return errUpdateLocal
	}
	return runLockedInstall(exec.Command(opkgBinary, "install", path), lock)
}

// Keep the transaction exclusive even if the worker dies before opkg.
// postinst closes fd 3 before starting the replacement service.
func runLockedInstall(cmd *exec.Cmd, lock *os.File) error {
	cmd.ExtraFiles = []*os.File{lock}
	cmd.Env = updateEnv
	return cmd.Run()
}
