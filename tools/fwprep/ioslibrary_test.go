// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// signedLibrary is a Mach-O of two pages that loads one framework and imports syslog, the import in the
// second page, signed as it is.
func signedLibrary(platform uint32, framework, symbol string) []byte {
	const page = 4096
	le := binary.LittleEndian
	b := make([]byte, 2*page)
	const sigSize = 12 + 2*8 + 44 + 2*32 + 8
	for i, v := range []uint32{macho.Magic64, uint32(macho.CpuArm64), 0, uint32(macho.TypeDylib), 3, 24 + 80 + 16, 0, 0,
		lcBuildVersion, 24, platform, 27 << 16, 27 << 16, 0,
		lcLoadDylib, 80, 24, 0, 1 << 16, 1 << 16} {
		le.PutUint32(b[4*i:], v)
	}
	copy(b[32+24+24:], framework)
	for i, v := range []uint32{lcCodeSignature, 16, 2 * page, sigSize} {
		le.PutUint32(b[32+24+80+4*i:], v)
	}
	copy(b[page+100:], symbol)
	return adHoc(b, page)
}

func TestIOSLibraries(t *testing.T) {
	dir := t.TempDir()
	archive, to := filepath.Join(dir, "app.apk"), filepath.Join(dir, "root/usr/local/lib/idroid")
	mac := signedLibrary(platformMacOS, "/F/Metal.framework/Versions/A/Metal", "_syslog$DARWIN_EXTSN\x00_next")
	pack := func(library []byte) {
		t.Helper()
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		for name, data := range map[string][]byte{"assets/v/libA.dylib": library, "assets/v/a.json": nil, "assets/v/x/libB.dylib": nil} {
			w, err := z.Create(name)
			if err == nil {
				_, err = w.Write(data)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(archive, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pack(mac)
	if err := iosLibraries(archive, "assets/v/", to); err != nil {
		t.Fatal(err)
	}
	// As one built and signed for iOS from the start.
	library := filepath.Join(to, "libA.dylib")
	want := signedLibrary(platformIOS, "/F/Metal.framework/Metal", "_syslog\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00_next")
	if b, _ := os.ReadFile(library); !bytes.Equal(b, want) {
		t.Error("the library is not the one signed for iOS")
	}
	if all, _ := filepath.Glob(to + "/*"); len(all) != 2 {
		t.Errorf("%v", all)
	}

	// Again: nothing is written. Another library, or one that is not whole: it is.
	old := time.Unix(1, 0)
	if err := os.Chtimes(library, old, old); err != nil {
		t.Fatal(err)
	}
	if err := iosLibraries(archive, "assets/v/", to); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(library); !st.ModTime().Equal(old) {
		t.Error("the library was written again")
	}
	pack(signedLibrary(platformMacOS, "/usr/lib/libz.dylib", "other"))
	if err := iosLibraries(archive, "assets/v/", to); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(library); !bytes.Equal(b, signedLibrary(platformIOS, "/usr/lib/libz.dylib", "other")) {
		t.Error("the library is not the new one")
	}
	pack(want)
	if err := iosLibraries(archive, "assets/v/", to); err == nil {
		t.Error("a library of another platform was taken")
	}
}
