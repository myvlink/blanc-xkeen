package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Simulate the web daemon exiting immediately after the hand-off. Both
// helpers execute this test binary with temporary files, never /opt.
func TestUpdateProcessHelper(t *testing.T) {
	args := os.Args
	if len(args) < 4 || args[len(args)-3] != "--" {
		return
	}
	role, dir := args[len(args)-2], args[len(args)-1]
	switch role {
	case "parent":
		lock, err := os.Open(dir)
		if err != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			os.Exit(2)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestUpdateProcessHelper$", "--", "child", dir)
		req := updateRequest{Home: testLAN(), Offer: releaseOffer{Version: fixtureNext, Manifest: bytes.Repeat([]byte{'x'}, 16<<10)}}
		if startUpdateProcess(cmd, lock, req) != nil {
			os.Exit(3)
		}
		os.Exit(0)
	case "installer":
		lock, err := os.Open(dir)
		if err != nil || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
			os.Exit(9)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestUpdateProcessHelper$", "--", "opkg", dir)
		if runLockedInstall(cmd, lock) != nil {
			os.Exit(10)
		}
	case "opkg":
		writeConfigFile(t, filepath.Join(dir, "ready"), "yes")
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(dir, "finish")); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		os.Exit(11)
	case "child":
		lock, req, err := readUpdateRequest()
		if err != nil || req.Offer.Version != fixtureNext || len(req.Offer.Manifest) != 16<<10 || req.Home.Address != testLAN().Address ||
			syscall.Getpgrp() != os.Getpid() || os.Getenv("HTTPS_PROXY") != "" || os.Getenv("SSL_CERT_FILE") != "/opt/etc/ssl/cert.pem" {
			os.Exit(4)
		}
		defer lock.Close()
		if err := exec.Command(os.Args[0], "-test.run=^TestUpdateProcessHelper$", "--", "descendant", dir).Run(); err != nil {
			os.Exit(5)
		}
		if os.WriteFile(filepath.Join(dir, "ready"), []byte("ok"), 0600) != nil {
			os.Exit(6)
		}
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(filepath.Join(dir, "finish")); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		os.Exit(7)
	case "descendant":
		f := os.NewFile(3, "inherited")
		if f != nil {
			a, err := f.Stat()
			b, otherErr := os.Stat(dir)
			if err == nil && otherErr == nil && os.SameFile(a, b) {
				os.Exit(8)
			}
		}
	}
}

func TestUpdateProcessSurvivesParentWithoutLeakingLock(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestUpdateProcessHelper$", "--", "parent", dir)
	cmd.Env = append(os.Environ(), "HTTPS_PROXY=https://proxy.invalid", "SSL_CERT_FILE=/bad/path")
	if err := cmd.Run(); err != nil {
		t.Fatal("launch", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("worker did not survive parent or leaked a descriptor")
		}
		time.Sleep(10 * time.Millisecond)
	}
	other, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
		t.Fatalf("lock not inherited: %v", err)
	}
	writeConfigFile(t, filepath.Join(dir, "finish"), "yes")
	for syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		if !time.Now().Before(deadline) {
			t.Fatal("worker remained busy")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestUpdateWorkerRequiresLiveInheritedLock(t *testing.T) {
	w := testUpdater(t)
	req := w.request()
	lock, err := w.u.system.openDir(true)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	data, _ := json.Marshal(updateRecord{Target: fixtureNext, Result: "installing"})
	writeConfigFile(t, filepath.Join(w.dir(), "status.json"), string(data))
	if err := w.u.system.worker(lock, req); err == nil || w.installs != 0 {
		t.Fatal("resumed stale transaction")
	}
}

func TestUpdateOpkgKeepsLockIfWorkerDies(t *testing.T) {
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestUpdateProcessHelper$", "--", "installer", dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("opkg was not started")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	other, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != syscall.EWOULDBLOCK {
		t.Error("another update could start during opkg")
	}
	writeConfigFile(t, filepath.Join(dir, "finish"), "yes")
	for syscall.Flock(int(other.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		if time.Now().After(deadline) {
			t.Fatal("stale opkg lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
