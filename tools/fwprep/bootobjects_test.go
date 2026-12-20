// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBootObjects(t *testing.T) {
	if h := bootManifestHex(); len(h) != 96 || strings.ToUpper(h) != h {
		t.Fatalf("manifest hash %q: want 96 upper-case hex digits", h)
	}
	for _, mac := range []bool{false, true} {
		root := t.TempDir()
		if err := ensureBootObjects(root, mac); err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(root, "private/preboot", bootManifestHex())
		if mac {
			dir = filepath.Join(root, "System/Volumes/Preboot", macBootObjectsPath())
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
			t.Fatalf("mac %v: boot objects directory %s: %v", mac, dir, err)
		}
		if !mac {
			if b, err := os.ReadFile(filepath.Join(root, "private/preboot/active")); err != nil || string(b) != bootManifestHex() {
				t.Fatalf("active: %q, %v", b, err)
			}
		}
		// Again over what is there: nothing to fail on.
		if err := ensureBootObjects(root, mac); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMacChosenBoot(t *testing.T) {
	props := map[string][]byte{}
	for _, e := range macChosenBoot() {
		props[e.k] = []byte(e.v.(vData))
	}
	for _, k := range []string{"boot-uuid", "apfs-preboot-uuid"} {
		if v := props[k]; len(v) != 37 || v[36] != 0 {
			t.Fatalf("%s %q: want a uuid_string_t", k, v)
		}
	}
	if !bytes.Equal(props["boot-uuid"][:36], []byte(macVolumeUUID("disk0s1s1"))) {
		t.Fatal("boot-uuid is not the System volume's")
	}
	path := string(bytes.TrimRight(props["boot-objects-path"], "\x00"))
	if path != string(props["apfs-preboot-uuid"][:36])+"/boot/"+bootManifestHex() {
		t.Fatalf("boot-objects-path %q", path)
	}
	if !bytes.Equal(props["boot-manifest-hash"], bootManifestHash[:]) {
		t.Fatal("boot-manifest-hash")
	}
}
