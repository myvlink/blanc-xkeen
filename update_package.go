package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Mirror the exact USTAR layout in packaging/ipk.py. The same allowlist
// defines what the offline recovery package is allowed to include.
var (
	ipkFiles   = []string{"./debian-binary", "./data.tar.gz", "./control.tar.gz"}
	ipkControl = []string{"./", "./control", "./postinst", "./prerm"}
	ipkData    = []string{
		"./", "./opt/", "./opt/etc/", "./opt/etc/init.d/",
		"./opt/etc/init.d/S04blanc-guard", "./opt/etc/init.d/S96blanc-xkeen",
		"./opt/etc/ndm/", "./opt/etc/ndm/netfilter.d/",
		"./opt/etc/ndm/netfilter.d/blanc-guard.sh", "./opt/sbin/", "./opt/sbin/blanc-xkeen",
	}
)

const (
	maxPanelFiles   = 32 << 20
	maxControlFiles = 256 << 10
)

func ipkMode(name string) int64 {
	if name == "./control" || slices.Contains(ipkFiles, name) {
		return 0644
	}
	return 0755
}

func controlSize(data []byte, version, abi string) int64 {
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		name, value, ok := strings.Cut(line, ": ")
		if !ok || value == "" || fields[name] != "" || strings.ContainsAny(line, "\r\x00") {
			return 0
		}
		fields[name] = value
	}
	size, err := strconv.ParseInt(fields["Installed-Size"], 10, 32)
	if len(fields) != 7 || fields["Package"] != "blanc-xkeen" || fields["Version"] != version ||
		fields["Architecture"] != abi || fields["Depends"] != "ca-bundle" || fields["Section"] != "net" ||
		fields["Description"] == "" || err != nil || size <= 0 || size > maxPanelFiles {
		return 0
	}
	return size
}

// Never extract the incoming package or run a program from it for validation.
// Bound the expanded size of each layer and read through the gzip checksum.
func readIPKArchive(in io.Reader, limit int64, names []string, visit func(string, io.Reader) error) (int64, error) {
	gz, err := gzip.NewReader(in)
	if err != nil {
		return 0, errReleaseInvalid
	}
	defer gz.Close()
	raw := &io.LimitedReader{R: gz, N: limit + 1}
	tr := tar.NewReader(raw)
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || !slices.Contains(names, h.Name) || seen[h.Name] || h.Format != tar.FormatUSTAR ||
			h.Mode != ipkMode(h.Name) || h.Uid != 0 || h.Gid != 0 || h.Linkname != "" {
			return 0, errReleaseInvalid
		}
		seen[h.Name] = true
		if strings.HasSuffix(h.Name, "/") {
			if h.Typeflag != tar.TypeDir || h.Size != 0 {
				return 0, errReleaseInvalid
			}
		} else if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > limit || visit(h.Name, tr) != nil {
			return 0, errReleaseInvalid
		}
	}
	// Python's tarfile pads to a 10 KiB record boundary.
	padding, err := io.ReadAll(io.LimitReader(raw, 10241))
	if err != nil || raw.N == 0 || len(seen) != len(names) || len(padding) > 10240 || len(bytes.Trim(padding, "\x00")) != 0 {
		return 0, errReleaseInvalid
	}
	return limit + 1 - raw.N, nil
}

func checkELF(in io.Reader, abi string) error {
	// EI_CLASS, EI_DATA and e_machine also distinguish both MIPS byte orders.
	var h [20]byte
	if _, err := io.ReadFull(in, h[:]); err != nil || string(h[:4]) != "\x7fELF" {
		return errReleaseInvalid
	}
	want := map[string][4]byte{
		"aarch64-3.10": {2, 1, 183, 0}, "mips-3.4": {1, 2, 0, 8}, "mipsel-3.4": {1, 1, 8, 0},
	}
	if !supportedReleaseArch(abi) || [4]byte{h[4], h[5], h[18], h[19]} != want[abi] {
		return errReleaseInvalid
	}
	return nil
}

func checkUpdatePackage(in io.Reader, version, abi string) (int64, error) {
	var installed, expanded int64
	_, err := readIPKArchive(in, maxReleasePackage+maxControlFiles, ipkFiles, func(name string, r io.Reader) error {
		switch name {
		case "./debian-binary":
			b, err := io.ReadAll(io.LimitReader(r, 5))
			if err != nil || string(b) != "2.0\n" {
				return errReleaseInvalid
			}
		case "./control.tar.gz":
			_, err := readIPKArchive(r, maxControlFiles, ipkControl, func(file string, body io.Reader) error {
				if file == "./control" {
					raw, err := io.ReadAll(body)
					if err != nil {
						return err
					}
					installed = controlSize(raw, version, abi)
				}
				return nil
			})
			return err
		case "./data.tar.gz":
			n, err := readIPKArchive(r, maxPanelFiles, ipkData, func(file string, body io.Reader) error {
				if file == "./opt/sbin/blanc-xkeen" {
					return checkELF(body, abi)
				}
				return nil
			})
			expanded = n
			return err
		}
		return nil
	})
	if err != nil || installed == 0 || installed != expanded {
		return 0, errReleaseInvalid
	}
	return installed, nil
}
