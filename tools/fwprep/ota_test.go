// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOTATreePathRejectsTraversal(t *testing.T) {
	if got, err := otaTreePath("/tmp/out/root/", "DeviceTree.im4p"); err != nil || got != "/tmp/out/DeviceTree.im4p" {
		t.Fatalf("valid tree name failed: got=%q err=%v", got, err)
	}
	for _, bad := range []string{"", ".", "..", "../escape", "sub/tree", `sub\tree`, "a\x00b"} {
		if got, err := otaTreePath("/tmp/out/root", bad); err == nil {
			t.Fatalf("expected error for %q, got %q", bad, got)
		}
	}
}

func TestWriteFileFromRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.bin")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "tree.im4p")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := writeFileFrom(link, strings.NewReader("overwrite")); err == nil {
		t.Fatal("expected symlink write to be refused")
	}
	after, err := os.ReadFile(outside)
	if err != nil || string(after) != "keep" {
		t.Fatalf("outside file changed: %q err=%v", after, err)
	}
}

func TestOTALinksSelfAndSymlinkSource(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "file.txt")
	if err := os.WriteFile(src, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := &otaWriter{dest: root}
	if err := w.links([]byte("=file.txt\n+file.txt\n")); err != nil {
		t.Fatalf("self-hardlink failed: %v", err)
	}
	got, err := os.ReadFile(src)
	if err != nil || string(got) != "hello" {
		t.Fatalf("self-hardlink lost source file: %q err=%v", got, err)
	}

	// An alias through an unrelated symlinked file must still be created cleanly,
	// while a symlink source must never fall back to copying its target.
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(root, "sym")
	if err := os.Symlink(outside, sym); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(root, "copy-dst")
	copied := false
	err = otaLinkWith(sym, dst,
		func(string, string) error { return errors.New("link denied") },
		func(string, string) error { copied = true; return nil },
	)
	if err == nil || copied {
		t.Fatalf("expected symlink copy fallback to be refused: err=%v copied=%v", err, copied)
	}

	// Distinct regular file hardlink creates a true alias sharing the same inode.
	dst2 := filepath.Join(root, "linked.txt")
	if err := w.links([]byte("=file.txt\n+linked.txt\n")); err != nil {
		t.Fatalf("distinct hardlink failed: %v", err)
	}
	if got2, err := os.ReadFile(dst2); err != nil || string(got2) != "hello" {
		t.Fatalf("distinct hardlink mismatch: %q err=%v", got2, err)
	}
	srcInfo, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	dstInfo, err := os.Lstat(dst2)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(srcInfo, dstInfo) {
		t.Fatalf("distinct hardlink copied instead of sharing inode")
	}

	// An existing hard-link alias returns early without invoking linkFn or copyFn.
	called := false
	if err := otaLinkWith(src, dst2,
		func(string, string) error { called = true; return errors.New("should not link") },
		func(string, string) error { called = true; return errors.New("should not copy") },
	); err != nil || called {
		t.Fatalf("existing hardlink alias should return early: err=%v called=%v", err, called)
	}
	srcInfo2, err := os.Lstat(src)
	if err != nil {
		t.Fatal(err)
	}
	dstInfo2, err := os.Lstat(dst2)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(srcInfo2, dstInfo2) {
		t.Fatalf("existing hardlink alias broke inode identity")
	}
	if got3, err := os.ReadFile(dst2); err != nil || string(got3) != "hello" {
		t.Fatalf("existing hardlink alias changed bytes: %q err=%v", got3, err)
	}
}

func TestOTAExtractRejectsOversizedLinksTxt(t *testing.T) {
	// Declare an oversized DAT blob in the AA header so extractOTA rejects it
	// before reading 64 MiB from the stream.
	inner := aaHeader("AA01",
		aaUint("TYP", 1, 'F'),
		aaString("PAT", otaLinks),
		aaBlobField("DAT", uint32(otaMaxLinksBytes+1)),
	)
	outer := append(aaHeader("YAA1",
		aaUint("YOP", 1, 'E'),
		aaBlobField("DAT", uint32(len(inner))),
	), inner...)

	im := &image{path: "test.ota", source: bytes.NewReader(outer), size: int64(len(outer))}
	dest := filepath.Join(t.TempDir(), "root")
	err := extractOTA(im, "", "", dest, otaOptions{}, nil)
	if err == nil || !strings.Contains(err.Error(), "links.txt exceeds") {
		t.Fatalf("expected oversized links.txt error, got %v", err)
	}
}
