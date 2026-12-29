package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
)

const maxPanelState = 16 << 20

var (
	errUpdateBackup     = errors.New("Не удалось сохранить резервную копию панели. Установка отменена.")
	errUpdateBackupBusy = errors.New("Каталог настроек занят другой операцией. Установка отменена. Повторите проверку обновлений позже.")
	stateBackupName     = regexp.MustCompile(`^04_outbounds-[0-9a-f]{64}\.bak$`)
)

// /opt is the system's Entware root. Check each directory below it in
// parent-first order. Never fix permissions on an untrusted path.
func trustedDir(path string, private bool) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid()) &&
		info.Mode().Perm()&0022 == 0 && (!private || info.Mode().Perm() == 0700)
}

// File.Sync protects file contents. Directory entries created by mkdir
// and rename must also reach the volume before the update can proceed.
func syncUpdateDir(path string) error {
	dir, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

func updateFile(path string, limit int64) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0022 == 0 && info.Size() <= limit {
		stat := info.Sys().(*syscall.Stat_t)
		if stat.Nlink == 1 && stat.Uid == uint32(os.Geteuid()) {
			return f, info.Size(), nil
		}
	}
	f.Close()
	return nil, 0, errUpdateBackup
}

func readUpdateFile(path string, limit int64) ([]byte, error) {
	f, size, err := updateFile(path, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, size+1))
	if err != nil || int64(len(data)) != size {
		return nil, errUpdateBackup
	}
	return data, nil
}

func copyPanelState(src, dst string, limit int64) (int64, error) {
	in, size, err := updateFile(src, limit)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	if size == 0 {
		return 0, errUpdateBackup
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	_, err = io.CopyN(out, in, size)
	return size, errors.Join(err, out.Sync(), out.Close())
}

func backupState(root, dir string) error {
	src, dst := filepath.Join(root, "etc/blanc-xkeen"), filepath.Join(dir, "state")
	if !trustedDir(src, true) || os.Mkdir(dst, 0700) != nil {
		return errUpdateBackup
	}
	state, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return errUpdateBackup
	}
	defer state.Close()
	// Snapshot both markers with the guard's directory lock. Release it
	// before invoking opkg, whose postinst starts the guard again.
	if err := lockStateDir(state, syscall.LOCK_SH); err != nil {
		if err == syscall.EWOULDBLOCK {
			return errUpdateBackupBusy
		}
		return errUpdateBackup
	}
	names, err := state.Readdirnames(65)
	if err != nil || len(names) > 64 {
		return errUpdateBackup
	}
	for _, required := range []string{"password", "cert.pem", "key.pem"} {
		if !slices.Contains(names, required) {
			return errUpdateBackup
		}
	}
	left := int64(maxPanelState)
	for _, name := range names {
		switch name {
		case "password", "cert.pem", "key.pem", "subscription.json", "guard.enabled", "boot.enabled":
		default:
			if !stateBackupName.MatchString(name) {
				continue
			}
		}
		size, err := copyPanelState(filepath.Join(src, name), filepath.Join(dst, name), left)
		if err != nil {
			return errUpdateBackup
		}
		left -= size
	}
	return nil
}

func opkgInfo(root, ext string) string {
	return filepath.Join(root, "lib/opkg/info/blanc-xkeen."+ext)
}

func installedFiles(root, abi string) (int64, error) {
	for _, dir := range []string{".", "etc", "etc/init.d", "etc/ndm", "etc/ndm/netfilter.d", "sbin", "lib", "lib/opkg", "lib/opkg/info"} {
		if !trustedDir(filepath.Join(root, dir), false) {
			return 0, errUpdateBackup
		}
	}
	raw, err := readUpdateFile(opkgInfo(root, "list"), 4096)
	if err != nil {
		return 0, errUpdateBackup
	}
	names := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	var expected []string
	for _, name := range ipkData {
		if !strings.HasSuffix(name, "/") {
			expected = append(expected, name[1:])
		}
	}
	slices.Sort(names)
	slices.Sort(expected)
	if !slices.Equal(names, expected) {
		return 0, errUpdateBackup
	}
	control, err := readUpdateFile(opkgInfo(root, "control"), maxControlFiles)
	if err != nil {
		return 0, errUpdateBackup
	}
	size := controlSize(control, packageVersion, abi)
	if size == 0 {
		return 0, errUpdateBackup
	}
	return size, nil
}

func rollbackSource(root, dir, name string) (io.ReadCloser, int64, error) {
	switch {
	case name == "./debian-binary":
		return io.NopCloser(strings.NewReader("2.0\n")), 4, nil
	case slices.Contains(ipkFiles, name):
		return updateFile(filepath.Join(dir, name), maxReleasePackage)
	case slices.Contains(ipkControl, name):
		return updateFile(opkgInfo(root, name[2:]), maxControlFiles)
	default:
		return updateFile(filepath.Join(root, strings.TrimPrefix(name, "./opt/")), maxPanelFiles)
	}
}

func writeRollbackEntry(w *tar.Writer, root, dir, name string, remaining int64) (int64, error) {
	h := tar.Header{Name: name, Mode: ipkMode(name), Format: tar.FormatUSTAR}
	if strings.HasSuffix(name, "/") {
		h.Typeflag = tar.TypeDir
		return 512, w.WriteHeader(&h)
	}
	src, size, err := rollbackSource(root, dir, name)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	if size <= 0 || size > remaining {
		return 0, errUpdateBackup
	}
	h.Size = size
	if err := w.WriteHeader(&h); err != nil {
		return 0, err
	}
	_, err = io.CopyN(w, src, size)
	return 512 + (size+511)/512*512, err
}

// Stream the executable and temporary inner archives instead of buffering a
// second copy of the installed binary in the router's memory.
func writeRollbackArchive(root, dir, filename string, names []string, paddedSize int64) error {
	f, err := os.OpenFile(filepath.Join(dir, filename), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	level := gzip.BestSpeed
	if filename == "rollback.ipk" {
		level = gzip.NoCompression
	}
	gz, _ := gzip.NewWriterLevel(f, level)
	tw := tar.NewWriter(gz)
	size := int64(1024) // two terminating zero blocks
	limit := paddedSize
	switch filename {
	case "control.tar.gz":
		limit = maxControlFiles
	case "rollback.ipk":
		limit = maxReleasePackage
	}
	for _, name := range names {
		n, err := writeRollbackEntry(tw, root, dir, name, limit-size)
		if err != nil {
			return err
		}
		size += n
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if paddedSize != 0 {
		padding := paddedSize - size
		if padding < 0 || padding >= 10240 {
			return errUpdateBackup
		}
		if _, err := gz.Write(make([]byte, padding)); err != nil {
			return err
		}
	}
	return errors.Join(gz.Close(), f.Sync())
}

func backupPanel(root, dir, abi string) error {
	size, err := installedFiles(root, abi)
	if err != nil {
		return errUpdateBackup
	}
	if err := backupState(root, dir); err != nil {
		return err
	}
	defer os.Remove(filepath.Join(dir, "data.tar.gz"))
	defer os.Remove(filepath.Join(dir, "control.tar.gz"))
	if writeRollbackArchive(root, dir, "data.tar.gz", ipkData, size) != nil ||
		writeRollbackArchive(root, dir, "control.tar.gz", ipkControl, 0) != nil ||
		writeRollbackArchive(root, dir, "rollback.ipk", ipkFiles, 0) != nil {
		return errUpdateBackup
	}
	f, _, err := updateFile(filepath.Join(dir, "rollback.ipk"), maxReleasePackage)
	if err != nil {
		return errUpdateBackup
	}
	defer f.Close()
	if _, err := checkUpdatePackage(f, packageVersion, abi); err != nil {
		return errUpdateBackup
	}
	return nil
}
