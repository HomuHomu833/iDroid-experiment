// SPDX-License-Identifier: GPL-3.0-or-later

package main

// Legacy package launchd cache cleanup.
//
// Earlier builds copied /var/jb/Library/LaunchDaemons/*.plist statically into
// /System/Library/xpc/launchd.plist under synthetic /System/Library/LaunchDaemons/dev.idroid.package.*
// keys and maintained a static tweak-daemons list. That caused package upgrades and
// `launchctl bootout` calls targeting real plist paths to miss the synthetic cache keys.
//
// Package LaunchDaemons are now loaded dynamically at runtime by idroid-daemon under
// each plist's real path (matching vphone-cli's vphoned), and tweak loading is owned by
// launchdhook-idroid.dylib + SystemHook-idroid.dylib. fwprep now only cleans up stale
// synthetic entries left in launchd.plist or tweak-daemons by earlier versions.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/blacktop/go-plist"
)

const (
	packageJobKey    = "/System/Library/LaunchDaemons/dev.idroid.package."
	tweakDaemonsPath = "System/Library/Caches/idroid/tweak-daemons"
)

func isPackageJobKey(key string) bool {
	return strings.HasPrefix(key, packageJobKey)
}

// syncPackageJobs removes any legacy synthetic dev.idroid.package.* entries from
// /System/Library/xpc/launchd.plist. Package daemons are loaded dynamically by
// idroid-daemon under their real paths instead of statically cached here.
func syncPackageJobs(root string, _ bool) error {
	cachePath := filepath.Join(root, "System/Library/xpc/launchd.plist")
	raw, err := os.ReadFile(cachePath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read launchd.plist: %w", err)
	}
	if !bytes.Contains(raw, []byte(packageJobKey)) && !bytes.Contains(raw, utf16BE(packageJobKey)) {
		return nil
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("unmarshal launchd.plist: %w", err)
	}
	lds, ok := doc["LaunchDaemons"].(map[string]any)
	if !ok {
		return fmt.Errorf("launchd.plist has no LaunchDaemons")
	}
	changed := false
	for key := range lds {
		if isPackageJobKey(key) {
			delete(lds, key)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	out, err := plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return fmt.Errorf("marshal launchd.plist: %w", err)
	}
	return writeLaunchdCache(cachePath, out)
}

func utf16BE(ascii string) []byte {
	out := make([]byte, 0, 2*len(ascii))
	for i := 0; i < len(ascii); i++ {
		out = append(out, 0, ascii[i])
	}
	return out
}

// syncTweakDaemons removes any legacy static tweak-daemons list now that SystemHook owns
// tweak injection.
func syncTweakDaemons(root string, _ bool) error {
	path := filepath.Join(root, tweakDaemonsPath)
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
