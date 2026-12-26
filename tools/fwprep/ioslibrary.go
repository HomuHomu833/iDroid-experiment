// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Mesa's drivers for macOS (scripts/build-native-mac*.sh) call nothing iOS has not, so the app makes
// iOS's of the ones it carries, rather than carry them twice.

const (
	lcLoadDylib     = 0xc
	lcLoadWeakDylib = 0x80000018
)

var (
	// macOS's frameworks have versions, iOS's do not.
	frameworkVersion = regexp.MustCompile(`\.framework/Versions/[^/]+/`)
	// macOS on arm64 has this one under both names, iOS under the plain one.
	macSyslog, iosSyslog = []byte("_syslog$DARWIN_EXTSN\x00"), []byte("_syslog\x00")
)

func iosLibrariesCmd(args []string) error {
	if len(args) != 3 {
		usage()
	}
	return iosLibraries(args[0], args[1], args[2])
}

// iosLibraries makes iOS's of every macOS library right under `prefix` in the archive, in `to`. A library
// made of the same one before is left alone: NAME.crc has the checksum the archive has of what it is of.
func iosLibraries(archive, prefix, to string) error {
	z, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer z.Close()
	if err := os.MkdirAll(to, 0o755); err != nil {
		return err
	}
	for _, f := range z.File {
		name := strings.TrimPrefix(f.Name, prefix)
		if name == f.Name || path.Base(name) != name || !strings.HasSuffix(name, ".dylib") {
			continue
		}
		target := filepath.Join(to, name)
		stamp := fmt.Sprintf("%08x\n", f.CRC32)
		if st, err := os.Stat(target); err == nil && uint64(st.Size()) == f.UncompressedSize64 {
			if old, err := os.ReadFile(target + ".crc"); err == nil && string(old) == stamp {
				continue
			}
		}
		b, err := readZipped(f)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		if err := iosLibrary(b); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		if err := os.Remove(target + ".crc"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := replaceFile(target, b, 0o555); err != nil {
			return err
		}
		if err := replaceFile(target+".crc", []byte(stamp), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func readZipped(f *zip.File) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// iosLibrary makes an iOS library of a thin one for macOS, in place.
func iosLibrary(b []byte) error {
	f, err := macho.NewFile(bytes.NewReader(b))
	if err != nil {
		return err
	}
	le := binary.LittleEndian
	var edited []int
	replace := func(at int, old, with []byte) {
		clear(b[at+copy(b[at:], with) : at+len(old)])
		edited = append(edited, at, at+len(old)-1)
	}
	at := 32
	for _, l := range f.Loads {
		raw := l.Raw()
		if len(raw) < 8 || at+len(raw) > len(b) {
			return fmt.Errorf("truncated load command")
		}
		if c := le.Uint32(raw); (c == lcLoadDylib || c == lcLoadWeakDylib) && len(raw) >= 24 {
			start := int(le.Uint32(raw[8:]))
			if start < 24 || start > len(raw) {
				return fmt.Errorf("malformed library load command")
			}
			if old := raw[start:]; frameworkVersion.Match(old) {
				replace(at+start, old, frameworkVersion.ReplaceAll(old, []byte(".framework/")))
			}
		}
		at += len(raw)
	}
	for from := 0; ; {
		i := bytes.Index(b[from:], macSyslog)
		if i < 0 {
			break
		}
		replace(from+i, macSyslog, iosSyslog)
		from += i + len(macSyslog)
	}
	return retarget(b, platformMacOS, platformIOS, nil, edited...)
}
