package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
)

const fixtureABI = "aarch64-3.10"

type testEntry struct {
	name string
	data string
	mode int64
}

// Build the same three nested USTAR archives as packaging/ipk.py, without a
// compiler or an installed Entware tree. Return the actual uncompressed size.
func fixtureArchive(t *testing.T, files []testEntry) (string, int) {
	t.Helper()
	var raw, out bytes.Buffer
	w := tar.NewWriter(&raw)
	for _, file := range files {
		h := &tar.Header{Name: file.name, Size: int64(len(file.data)), Mode: file.mode, Format: tar.FormatUSTAR}
		if strings.HasSuffix(file.name, "/") {
			h.Typeflag = tar.TypeDir
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, file.data); err != nil {
			t.Fatal(err)
		}
	}
	if w.Close() != nil {
		t.Fatal("could not finish tar")
	}
	z := gzip.NewWriter(&out)
	if _, err := z.Write(raw.Bytes()); err != nil || z.Close() != nil {
		t.Fatal("could not compress tar")
	}
	return out.String(), raw.Len()
}

// Minimal ELF executable with one file-backed RX load segment. The code
// starts immediately after its program header in both ELF classes.
func fixtureELF(abi string) []byte {
	var order binary.ByteOrder = binary.LittleEndian
	data := make([]byte, 128)
	copy(data, "\x7fELF\x01\x01\x01")
	if abi == "mips-3.4" {
		order = binary.BigEndian
		data[5] = 2
	}
	order.PutUint16(data[16:], 2)
	order.PutUint32(data[20:], 1)
	if abi == fixtureABI {
		data[4] = 2
		order.PutUint16(data[18:], 183)
		order.PutUint64(data[24:], 0x10000+120)
		order.PutUint64(data[32:], 64)
		order.PutUint16(data[52:], 64)
		order.PutUint16(data[54:], 56)
		order.PutUint16(data[56:], 1)
		order.PutUint32(data[64:], 1)
		order.PutUint32(data[68:], 5)
		order.PutUint64(data[80:], 0x10000)
		order.PutUint64(data[96:], 128)
		order.PutUint64(data[104:], 144)
		order.PutUint64(data[112:], 4096)
		order.PutUint32(data[120:], 0xd65f03c0)
	} else {
		order.PutUint16(data[18:], 8)
		order.PutUint32(data[24:], 0x10000+84)
		order.PutUint32(data[28:], 52)
		order.PutUint16(data[40:], 52)
		order.PutUint16(data[42:], 32)
		order.PutUint16(data[44:], 1)
		order.PutUint32(data[52:], 1)
		order.PutUint32(data[60:], 0x10000)
		order.PutUint32(data[68:], 128)
		order.PutUint32(data[72:], 144)
		order.PutUint32(data[76:], 5)
		order.PutUint32(data[80:], 4096)
		order.PutUint32(data[84:], 0x03e00008)
	}
	return data
}

func fixtureFiles(abi string) []testEntry {
	elf := fixtureELF(abi)
	return []testEntry{
		{"./", "", 0755}, {"./opt/", "", 0755}, {"./opt/etc/", "", 0755},
		{"./opt/etc/init.d/", "", 0755}, {"./opt/etc/ndm/", "", 0755},
		{"./opt/etc/ndm/netfilter.d/", "", 0755}, {"./opt/sbin/", "", 0755},
		{"./opt/etc/init.d/S04blanc-guard", "early", 0755},
		{"./opt/etc/init.d/S96blanc-xkeen", "service", 0755},
		{"./opt/etc/ndm/netfilter.d/blanc-guard.sh", "hook", 0755},
		{"./opt/sbin/blanc-xkeen", string(elf), 0755},
	}
}

func fixtureControl(version, abi string, size int) string {
	return fmt.Sprintf("Package: blanc-xkeen\nVersion: %s\nDepends: ca-bundle\nSection: net\nArchitecture: %s\nInstalled-Size: %d\nDescription: fixture\n", version, abi, size)
}

func fixtureIPK(t *testing.T, abi string, files []testEntry, change func(string) string) []byte {
	t.Helper()
	data, size := fixtureArchive(t, files)
	control := fixtureControl(fixtureNext, abi, size)
	if change != nil {
		control = change(control)
	}
	metadata, _ := fixtureArchive(t, []testEntry{{"./", "", 0755}, {"./control", control, 0644},
		{"./postinst", "start", 0755}, {"./prerm", "stop", 0755}})
	outer, _ := fixtureArchive(t, []testEntry{{"./debian-binary", "2.0\n", 0644},
		{"./data.tar.gz", data, 0644}, {"./control.tar.gz", metadata, 0644}})
	return []byte(outer)
}

func TestUpdatePackageMatchesRelease(t *testing.T) {
	for _, abi := range []string{fixtureABI, "mips-3.4", "mipsel-3.4"} {
		t.Run(abi, func(t *testing.T) {
			files := fixtureFiles(abi)
			_, size := fixtureArchive(t, files)
			ipk := fixtureIPK(t, abi, files, nil)
			if got, err := checkUpdatePackage(bytes.NewReader(ipk), fixtureNext, abi); err != nil || got != int64(size) {
				t.Fatalf("size %d, err %v", got, err)
			}
		})
	}
}

func TestUpdatePackageRejectsWrongContents(t *testing.T) {
	check := func(name string, raw []byte) {
		t.Helper()
		if _, err := checkUpdatePackage(bytes.NewReader(raw), fixtureNext, fixtureABI); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, pair := range [][2]string{
		{"Package: blanc-xkeen", "Package: other"}, {"Version: " + fixtureNext, "Version: " + fixtureFuture + "-1"},
		{"Architecture: aarch64-3.10", "Architecture: mipsel-3.4"},
		{"Depends: ca-bundle", "Depends: ca-bundle, other"}, {"Section: net", "Conflicts: other"},
		{"Section: net", "Package: other"}, {"Installed-Size: ", "Installed-Size: 900"},
	} {
		check(pair[1], fixtureIPK(t, fixtureABI, fixtureFiles(fixtureABI), func(s string) string {
			return strings.Replace(s, pair[0], pair[1], 1)
		}))
	}
	files := fixtureFiles(fixtureABI)
	check("missing executable", fixtureIPK(t, fixtureABI, files[:10], nil))
	check("wrong ELF", fixtureIPK(t, fixtureABI, fixtureFiles("mips-3.4"), nil))
	check("extra file", fixtureIPK(t, fixtureABI, append(files, testEntry{"./opt/other", "other", 0755}), nil))
	check("duplicate", fixtureIPK(t, fixtureABI, append(files, files[10]), nil))
	raw := fixtureIPK(t, fixtureABI, files, nil)
	check("truncated gzip", raw[:len(raw)-4])
	files[9].name = "./opt/../outside"
	check("path traversal", fixtureIPK(t, fixtureABI, files, nil))
}

func updateTree(t *testing.T, abi string) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"var", "lib/opkg/info", "etc/blanc-xkeen"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	files := fixtureFiles(abi)
	var list strings.Builder
	for _, f := range files {
		path := filepath.Join(root, strings.TrimPrefix(f.name, "./opt/"))
		if f.name == "./" {
			continue
		}
		if f.data == "" {
			if err := os.MkdirAll(path, 0755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		list.WriteString(f.name[1:] + "\n")
		if err := os.WriteFile(path, []byte(f.data), 0755); err != nil {
			t.Fatal(err)
		}
	}
	_, size := fixtureArchive(t, files)
	prefix := filepath.Join(root, "lib/opkg/info/blanc-xkeen.")
	writeConfigFile(t, prefix+"list", list.String())
	writeConfigFile(t, prefix+"control", fixtureControl(packageVersion, abi, size))
	writeConfigFile(t, prefix+"postinst", "start")
	writeConfigFile(t, prefix+"prerm", "stop")
	for _, file := range []string{"password", "cert.pem", "key.pem", "guard.enabled", "boot.enabled",
		"subscription.json", "04_outbounds-" + strings.Repeat("f", 64) + ".bak", "unrelated", "04_outbounds-other.bak"} {
		writeConfigFile(t, filepath.Join(root, "etc/blanc-xkeen", file), "data-"+file)
	}
	return root
}

func TestUpdateBackupIsPrivateAndRecoverable(t *testing.T) {
	root, dir := updateTree(t, fixtureABI), t.TempDir()
	if err := backupPanel(root, dir, fixtureABI); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	entries, err := os.ReadDir(state)
	if err != nil || len(entries) != 7 {
		t.Fatalf("unexpected backup entries %v, %v", entries, err)
	}
	for _, file := range []string{"password", "cert.pem", "key.pem", "guard.enabled", "boot.enabled",
		"subscription.json", "04_outbounds-" + strings.Repeat("f", 64) + ".bak"} {
		path := filepath.Join(state, file)
		checkConfigFile(t, path, "data-"+file)
		if info, err := os.Lstat(path); err != nil || info.Mode() != 0600 {
			t.Errorf("bad state permissions %v %v", info, err)
		}
	}
	pkg := filepath.Join(dir, "rollback.ipk")
	if info, err := os.Lstat(pkg); err != nil || info.Mode() != 0600 {
		t.Fatalf("bad rollback permissions %v %v", info, err)
	}
	data, err := os.ReadFile(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkUpdatePackage(bytes.NewReader(data), packageVersion, fixtureABI); err != nil {
		t.Fatal("not a valid rollback IPK", err)
	}
	outer := readFixtureArchive(t, data)
	control := readFixtureArchive(t, outer["./control.tar.gz"])
	for _, file := range []string{"control", "prerm", "postinst"} {
		checkConfigFile(t, filepath.Join(root, "lib/opkg/info/blanc-xkeen."+file), string(control["./"+file]))
	}
	actual := readFixtureArchive(t, outer["./data.tar.gz"])
	for _, f := range fixtureFiles(fixtureABI) {
		if f.data != "" && string(actual[f.name]) != f.data {
			t.Errorf("rollback changes %s", f.name)
		}
	}
}

func readFixtureArchive(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	files := map[string][]byte{}
	r := tar.NewReader(gz)
	for {
		h, err := r.Next()
		if err == io.EOF {
			return files
		}
		if err != nil {
			t.Fatal(err)
		}
		files[h.Name], err = io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpdateBackupRefusesUnsafeOrIncompleteSource(t *testing.T) {
	for _, name := range []string{"etc/blanc-xkeen/password", "etc/blanc-xkeen/boot.enabled", "etc/blanc-xkeen",
		"lib/opkg/info/blanc-xkeen.prerm", "lib/opkg/info", "etc/init.d", "sbin/blanc-xkeen"} {
		t.Run(name, func(t *testing.T) {
			root := updateTree(t, fixtureABI)
			path := filepath.Join(root, name)
			if err := os.Rename(path, path+".original"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(path+".original", path); err != nil {
				t.Fatal(err)
			}
			if err := backupPanel(root, t.TempDir(), fixtureABI); err == nil {
				t.Fatal("followed symlink")
			}
		})
	}
	for _, name := range []string{"absent", "oversized", "hardlink", "unsafe directory", "changed list", "control ABI"} {
		t.Run(name, func(t *testing.T) {
			root := updateTree(t, fixtureABI)
			dir := filepath.Join(root, "etc/blanc-xkeen")
			path := filepath.Join(dir, "key.pem")
			var err error
			switch name {
			case "absent":
				err = os.Remove(path)
			case "oversized":
				err = os.Truncate(path, 1<<30)
			case "hardlink":
				err = os.Link(path, path+".copy")
			case "unsafe directory":
				err = os.Chmod(dir, 0777)
			case "changed list":
				writeConfigFile(t, filepath.Join(root, "lib/opkg/info/blanc-xkeen.list"), "/opt/sbin/blanc-xkeen\n/opt/other\n")
			case "control ABI":
				writeConfigFile(t, filepath.Join(root, "lib/opkg/info/blanc-xkeen.control"), fixtureControl(packageVersion, "mips-3.4", 8192))
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := backupPanel(root, t.TempDir(), fixtureABI); err == nil {
				t.Fatal("accepted unsafe source")
			}
			if name == "unsafe directory" {
				if info, err := os.Lstat(dir); err != nil || info.Mode().Perm() != 0777 {
					t.Fatal("modified original permissions")
				}
			}
		})
	}
}

func TestUpdateBackupRejectsSymlinkRoot(t *testing.T) {
	root := updateTree(t, fixtureABI)
	link := filepath.Join(t.TempDir(), "opt")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if err := backupPanel(link, t.TempDir(), fixtureABI); err == nil {
		t.Fatal("followed alternate root")
	}
}

func TestUpdateBackupOptionalStateAndGuardLock(t *testing.T) {
	root := updateTree(t, fixtureABI)
	state := filepath.Join(root, "etc/blanc-xkeen")
	for _, file := range []string{"subscription.json", "boot.enabled", "guard.enabled"} {
		if err := os.Remove(filepath.Join(state, file)); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	if err := backupPanel(root, dir, fixtureABI); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		if err := backupPanel(root, t.TempDir(), fixtureABI); err != errUpdateBackupBusy {
			t.Fatalf("backup while guard was writing: %v", err)
		}
	})
}

func TestUpdateRejectsInvalidELFLayout(t *testing.T) {
	for _, tc := range []struct {
		name, abi string
		offset    int
		value     byte
	}{
		{"not executable", fixtureABI, 16, 1},
		{"ident version", fixtureABI, 6, 0},
		{"version", fixtureABI, 20, 0},
		{"bad header size", fixtureABI, 52, 20},
		{"program table before end of header", fixtureABI, 32, 32},
		{"overflowing table offset", fixtureABI, 39, 255},
		{"wrong program header size", fixtureABI, 54, 24},
		{"no program headers", fixtureABI, 56, 0},
		{"program table extends past file", fixtureABI, 56, 2},
		{"missing load segment", fixtureABI, 64, 4},
		{"non executable load", fixtureABI, 68, 4},
		{"overflowing load offset", fixtureABI, 79, 255},
		{"truncated segment", fixtureABI, 96, 129},
		{"file larger than memory", fixtureABI, 104, 127},
		{"entry in zero fill", fixtureABI, 24, 128},
		{"entry before load", fixtureABI, 26, 0},
		{"mips program table out of bounds", "mips-3.4", 45, 4},
		{"mips truncated segment", "mips-3.4", 71, 129},
		{"mipsel entry out of bounds", "mipsel-3.4", 24, 128},
		{"mipsel wrong byte order", "mipsel-3.4", 5, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := fixtureFiles(tc.abi)
			bin := []byte(files[10].data)
			bin[tc.offset] = tc.value
			files[10].data = string(bin)
			pkg := fixtureIPK(t, tc.abi, files, nil)
			if _, err := checkUpdatePackage(bytes.NewReader(pkg), fixtureNext, tc.abi); err != errReleaseInvalid {
				t.Fatalf("invalid executable accepted: %v", err)
			}
		})
	}
}
