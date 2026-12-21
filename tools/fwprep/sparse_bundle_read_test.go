// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"path/filepath"
	"testing"
)

func TestSparseBundleReadAtNegativeOffset(t *testing.T) {
	dir := t.TempDir()
	if err := writePlist(filepath.Join(dir, "Info.plist"), map[string]any{
		"diskimage-bundle-type": "com.apple.diskimage.sparsebundle",
		"band-size":             1 << 20,
		"size":                  2 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	b, err := openSparseBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	buf := make([]byte, 16)
	if n, err := b.ReadAt(buf, -1); err == nil || n != 0 {
		t.Fatalf("negative offset read returned %d, %v; want error", n, err)
	}
}
