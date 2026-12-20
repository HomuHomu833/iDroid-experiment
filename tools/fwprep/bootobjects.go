// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/sha512"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// What iBoot leaves in /chosen about what it booted, and the Preboot directories it names;
// XNU answers kern.bootobjectspath, kern.bootuuid and kern.apfsprebootuuid from it
// (bsd/kern/kern_sysctl.c, iokit/bsddev/IOKitBSDInit.cpp). An iPhone's iBoot gives
// boot-manifest-hash, the SHA-384 of the boot manifest, whose boot objects are in
// /private/preboot/<the hash in upper-case hex>, the directory /private/preboot/active names.
// An Apple Silicon Mac's also gives boot-uuid (the System volume it roots from),
// apfs-preboot-uuid (that volume's group) and boot-objects-path (<volume group>/boot/<hash>
// in the Preboot volume). There is no personalized manifest here, so the hash is this
// tool's own, the same on every device.
var bootManifestHash = sha512.Sum384([]byte("iDroid boot manifest"))

func bootManifestHex() string { return strings.ToUpper(hex.EncodeToString(bootManifestHash[:])) }

// The Mac's APFS volume group (System and Data), in macVolumeUUID's form.
func macVolumeGroupUUID() string { return macVolumeUUID("volume-group") }

func macBootObjectsPath() string { return macVolumeGroupUUID() + "/boot/" + bootManifestHex() }

// The Mac's /chosen boot properties: strings with their NUL, as iBoot writes them.
func macChosenBoot() []kv {
	return []kv{
		{"boot-uuid", vData(macVolumeUUID("disk0s1s1") + "\x00")},
		{"apfs-preboot-uuid", vData(macVolumeGroupUUID() + "\x00")},
		{"boot-objects-path", vData(macBootObjectsPath() + "\x00")},
		{"boot-manifest-hash", vData(bootManifestHash[:])},
	}
}

// ensureBootObjects makes the Preboot directory /chosen names, each level open to every user
// (an Android app's umask would leave them to root alone), and on the phone the active file.
func ensureBootObjects(root string, mac bool) error {
	base, rel := filepath.Join(root, "private/preboot"), bootManifestHex()
	if mac {
		base, rel = filepath.Join(root, "System/Volumes/Preboot"), macBootObjectsPath()
	}
	dir := base
	for _, part := range strings.Split(rel, "/") {
		dir = filepath.Join(dir, part)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			return err
		}
	}
	if mac {
		return nil
	}
	return writeFileAtomic(filepath.Join(base, "active"), []byte(bootManifestHex()))
}
