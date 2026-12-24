// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMergePlistPreservesHostMode(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o640} {
		t.Run(fmt.Sprintf("%04o", mode), func(t *testing.T) {
			path := writeMergePrefs(t, mode)
			checkMergedPrefs(t, path, mode)
		})
	}
}

func writeMergePrefs(t *testing.T, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "prefs.plist")
	if err := writePlist(path, map[string]any{"Clock": false, "Other": "kept"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func checkMergedPrefs(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := mergePlist(path, map[string]any{"Clock": true}); err != nil {
		t.Fatal(err)
	}
	if doc := readDict(t, path); doc["Clock"] != true || doc["Other"] != "kept" {
		t.Errorf("merged preferences: %#v", doc)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != mode {
		t.Errorf("permissions = %04o, want %04o", got, mode)
	}
}

func TestMergePlistPreservesMetadata(t *testing.T) {
	path := writeMergePrefs(t, 0o600)
	var owner [8]byte // uid 0, gid 501
	binary.LittleEndian.PutUint32(owner[4:], 501)
	var mode [2]byte
	binary.LittleEndian.PutUint16(mode[:], 0o640)
	attrs := map[string][]byte{"user.idroid.owner": owner[:], "user.idroid.mode": mode[:]}
	for name, val := range attrs {
		if err := unix.Setxattr(path, name, val, 0); err != nil {
			if err == unix.ENOTSUP || err == unix.EOPNOTSUPP || err == unix.ENOSYS {
				t.Skipf("xattrs unsupported on test filesystem: %v", err)
			}
			t.Fatal(err)
		}
	}
	checkMergedPrefs(t, path, 0o600)
	for name, want := range attrs {
		var buf [64]byte
		n, err := unix.Getxattr(path, name, buf[:])
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Errorf("%s: n=%d err=%v got=%x want=%x", name, n, err, buf[:len(want)], want)
		}
	}
}

func TestMergePlistFreshAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "prefs.plist")
	keys := map[string]any{"Clock": true}
	if err := mergePlist(path, keys); err != nil {
		t.Fatal(err)
	}
	if doc := readDict(t, path); doc["Clock"] != true {
		t.Fatalf("fresh preferences: %#v", doc)
	}
	// Compare with a normal plist created under the same umask.
	control := filepath.Join(dir, "control.plist")
	if err := writePlist(control, keys); err != nil {
		t.Fatal(err)
	}
	perm := func(path string) os.FileMode {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	if got, want := perm(path), perm(control); got != want {
		t.Errorf("fresh permissions = %o, want %o", got, want)
	}
	if err := os.WriteFile(path, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mergePlist(path, keys); err == nil {
		t.Fatal("accepted corrupt plist")
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "corrupt" {
		t.Fatalf("corrupt plist changed: %q, %v", raw, err)
	}
}
