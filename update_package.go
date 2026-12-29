package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/elf"
	"encoding/binary"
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
func readIPKArchive(in io.Reader, limit int64, names []string, visit func(*tar.Header, io.Reader) error) (int64, error) {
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
		} else if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > limit || visit(h, tr) != nil {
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

// Read only the ELF and program headers, directly from the bounded tar
// member. Normalize ELF32 offsets to uint64 before checking any arithmetic.
func checkELF(in io.Reader, size uint64, abi string) error {
	var order binary.ByteOrder = binary.LittleEndian
	var h elf.Header64
	class, data, machine := elf.ELFCLASS64, elf.ELFDATA2LSB, elf.EM_AARCH64
	headerSize, progSize := uint16(64), uint16(56)
	switch abi {
	case "aarch64-3.10":
		if binary.Read(in, order, &h) != nil {
			return errReleaseInvalid
		}
	case "mips-3.4", "mipsel-3.4":
		class, machine = elf.ELFCLASS32, elf.EM_MIPS
		headerSize, progSize = 52, 32
		if abi == "mips-3.4" {
			order, data = binary.BigEndian, elf.ELFDATA2MSB
		}
		var small elf.Header32
		if binary.Read(in, order, &small) != nil {
			return errReleaseInvalid
		}
		h = elf.Header64{Ident: small.Ident, Type: small.Type, Machine: small.Machine, Version: small.Version,
			Entry: uint64(small.Entry), Phoff: uint64(small.Phoff), Ehsize: small.Ehsize,
			Phentsize: small.Phentsize, Phnum: small.Phnum}
	default:
		return errReleaseInvalid
	}
	tableSize := uint64(h.Phnum) * uint64(h.Phentsize)
	if string(h.Ident[:4]) != elf.ELFMAG || h.Ident[elf.EI_CLASS] != byte(class) || h.Ident[elf.EI_DATA] != byte(data) ||
		h.Ident[elf.EI_VERSION] != byte(elf.EV_CURRENT) || h.Version != uint32(elf.EV_CURRENT) ||
		h.Type != uint16(elf.ET_EXEC) || h.Machine != uint16(machine) || h.Entry == 0 || h.Entry%4 != 0 ||
		h.Ehsize != headerSize || h.Phentsize != progSize || tableSize == 0 || tableSize > 64<<10 ||
		h.Phoff < uint64(headerSize) || h.Phoff > size || tableSize > size-h.Phoff {
		return errReleaseInvalid
	}
	if _, err := io.CopyN(io.Discard, in, int64(h.Phoff)-int64(headerSize)); err != nil {
		return errReleaseInvalid
	}
	foundEntry := false
	for range h.Phnum {
		var p elf.Prog64
		if class == elf.ELFCLASS64 {
			if binary.Read(in, order, &p) != nil {
				return errReleaseInvalid
			}
		} else {
			var small elf.Prog32
			if binary.Read(in, order, &small) != nil {
				return errReleaseInvalid
			}
			p = elf.Prog64{Type: small.Type, Flags: small.Flags, Off: uint64(small.Off), Vaddr: uint64(small.Vaddr),
				Filesz: uint64(small.Filesz), Memsz: uint64(small.Memsz), Align: uint64(small.Align)}
		}
		if p.Off > size || p.Filesz > size-p.Off || p.Type == uint32(elf.PT_INTERP) || p.Type == uint32(elf.PT_DYNAMIC) {
			return errReleaseInvalid
		}
		if p.Type != uint32(elf.PT_LOAD) {
			continue
		}
		if p.Filesz > p.Memsz || p.Memsz > ^uint64(0)-p.Vaddr || class == elf.ELFCLASS32 && p.Vaddr+p.Memsz > 1<<32 ||
			p.Align > 1 && (p.Align&(p.Align-1) != 0 || p.Off%p.Align != p.Vaddr%p.Align) {
			return errReleaseInvalid
		}
		// The first instruction must be backed by bytes in the file, not BSS.
		if p.Flags&uint32(elf.PF_X) != 0 && p.Filesz >= 4 && h.Entry >= p.Vaddr && h.Entry-p.Vaddr <= p.Filesz-4 {
			foundEntry = true
		}
	}
	if !foundEntry {
		return errReleaseInvalid
	}
	return nil
}

func checkUpdatePackage(in io.Reader, version, abi string) (int64, error) {
	var installed, expanded int64
	_, err := readIPKArchive(in, maxReleasePackage+maxControlFiles, ipkFiles, func(h *tar.Header, r io.Reader) error {
		switch h.Name {
		case "./debian-binary":
			b, err := io.ReadAll(io.LimitReader(r, 5))
			if err != nil || string(b) != "2.0\n" {
				return errReleaseInvalid
			}
		case "./control.tar.gz":
			_, err := readIPKArchive(r, maxControlFiles, ipkControl, func(file *tar.Header, body io.Reader) error {
				if file.Name == "./control" {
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
			n, err := readIPKArchive(r, maxPanelFiles, ipkData, func(file *tar.Header, body io.Reader) error {
				if file.Name == "./opt/sbin/blanc-xkeen" {
					return checkELF(body, uint64(file.Size), abi)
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
