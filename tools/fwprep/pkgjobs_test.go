// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestSyncPackageJobsPrunesLegacySyntheticEntries(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	const lsdKey = "/System/Library/LaunchDaemons/com.apple.lsd.plist"
	firmware := map[string]any{"Label": "com.apple.lsd", "Program": "/usr/libexec/lsd"}
	legacyASCII := packageJobKey + "wiki.qaq.irisind.plist"
	legacyUTF16 := packageJobKey + "café.plist"
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{
		lsdKey:      firmware,
		legacyASCII: map[string]any{"Label": "wiki.qaq.irisind", "Program": "/var/jb/usr/libexec/irisind"},
		legacyUTF16: map[string]any{"Label": "org.example.cafe", "Program": "/var/jb/usr/libexec/cafed"},
	}}); err != nil {
		t.Fatal(err)
	}

	if err := syncPackageJobs(root, true); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds := doc["LaunchDaemons"].(map[string]any)
	if len(lds) != 1 || !reflect.DeepEqual(lds[lsdKey], firmware) {
		t.Fatalf("expected only firmware job after pruning legacy entries, got %#v", lds)
	}

	// Clean cache is not rewritten.
	st, _ := os.Stat(cache)
	if err := os.Chtimes(cache, st.ModTime().Add(-3600e9), st.ModTime().Add(-3600e9)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(cache)
	if err := syncPackageJobs(root, true); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(cache); !after.ModTime().Equal(before.ModTime()) {
		t.Error("clean launchd.plist was rewritten")
	}
}

func TestSyncTweakDaemonsRemovesLegacyList(t *testing.T) {
	root := t.TempDir()
	list := filepath.Join(root, tweakDaemonsPath)
	if err := os.MkdirAll(filepath.Dir(list), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, []byte("mediaserverd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncTweakDaemons(root, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(list); !os.IsNotExist(err) {
		t.Fatalf("expected legacy tweak-daemons list removed, got %v", err)
	}
	// Idempotent when already absent.
	if err := syncTweakDaemons(root, false); err != nil {
		t.Fatal(err)
	}
}

func TestOwnJobsUnifiedDaemonReplacesLegacyDaemons(t *testing.T) {
	root := t.TempDir()
	libexec := filepath.Join(root, "usr/libexec")
	if err := os.MkdirAll(libexec, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(libexec, "idroid-daemon"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	lds := map[string]any{
		mdnsJobKey: map[string]any{
			"Label":        "com.apple.mDNSResponder",
			"MachServices": map[string]any{"com.apple.dnssd.service": true},
		},
		installerJobKey: installerJob(),
		dnsJobKey:       map[string]any{"Label": "dev.idroid.dns"},
		locationJobKey:  locationJob(),
		cellularJobKey:  cellularJob(),
	}
	if !ownJobs(root, lds) {
		t.Fatal("expected ownJobs to report change when switching to idroid-daemon")
	}
	if lds[daemonJobKey] == nil {
		t.Fatal("missing dev.idroid.daemon job")
	}
	for _, legacy := range []string{installerJobKey, dnsJobKey, locationJobKey, cellularJobKey} {
		if lds[legacy] != nil {
			t.Errorf("legacy job %s was not removed", legacy)
		}
	}
	mdnsServices := lds[mdnsJobKey].(map[string]any)["MachServices"].(map[string]any)
	if mdnsServices["com.apple.dnssd.service"] != nil {
		t.Error("mDNSResponder still owns com.apple.dnssd.service")
	}
	daemonServices := lds[daemonJobKey].(map[string]any)["MachServices"].(map[string]any)
	if daemonServices["com.apple.dnssd.service"] != true {
		t.Error("dev.idroid.daemon does not own com.apple.dnssd.service")
	}
	if ownJobs(root, lds) {
		t.Error("second ownJobs call should be a no-op")
	}
}
