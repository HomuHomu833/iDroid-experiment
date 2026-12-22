// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestTVRegistry(t *testing.T) {
	dt := &dtNode{props: []dtProp{{name: "name", value: []byte("device-tree")}, {name: "model", value: []byte("AppleTV14,1")}},
		children: []*dtNode{{props: []dtProp{{name: "name", value: []byte("arm-io")}},
			children: []*dtNode{{props: []dtProp{{name: "name", value: []byte("dispext0")}}}}}}}
	var frames, keys int
	var visit func(*regNode)
	visit = func(n *regNode) {
		switch n.name {
		case "dispext0", "touchscreen":
			t.Errorf("unexpected %s", n.name)
		case "keyboard":
			keys++
			if v, _ := n.props.get("Built-In"); v != vBool(true) {
				t.Error("panel keyboard would be hidden as a hotplug slot")
			}
		}
		if n.class == "IOMobileFramebufferShim" {
			frames++
			modes, _ := n.props.get("TimingElements")
			timing := modes.(vArray)[0].(vDict)
			for axis, want := range map[string]vU32{"HorizontalAttributes": 3840, "VerticalAttributes": 2160} {
				attrs, _ := timing.get(axis)
				if v, _ := attrs.(vDict).get("Active"); v != want {
					t.Errorf("%s active = %v", axis, v)
				}
			}
		}
		for _, child := range n.children {
			visit(child)
		}
	}
	visit(buildRegistry(dt, false))
	if frames != 1 || keys != 1 {
		t.Fatalf("got %d displays and %d keyboards", frames, keys)
	}
}

func TestTVCacheSelection(t *testing.T) {
	dir := t.TempDir()
	old := activePatches
	defer func() { activePatches = old }()
	for _, id := range []string{phoneCacheUUID, "ea61f97a47773ae1b13f1679d66c1aba", padCacheUUID} {
		uuid, err := hex.DecodeString(id)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_arm64e"), append(make([]byte, 0x58), uuid...), 0600); err != nil {
			t.Fatal(err)
		}
		selectCodePatches(dir)
		if (len(activePatches) > 0) != (id == phoneCacheUUID || id == padCacheUUID) {
			t.Errorf("wrong patch selection for %s", id)
		}
	}
}

func TestPineBoardStartup(t *testing.T) {
	for _, tv := range []bool{true, false} {
		job := map[string]any{"Label": "com.apple.PineBoard", "RunAtLoad": true, "KeepAlive": true}
		jobs := map[string]any{"PineBoard": job}
		pruneLaunchdDocWith(map[string]any{"LaunchDaemons": jobs}, false, false, tv)
		if _, ok := jobs["PineBoard"]; !ok {
			t.Fatal("removed PineBoard")
		}
		for _, key := range []string{"RunAtLoad", "KeepAlive"} {
			if (job[key] == true) != tv {
				t.Errorf("tv=%t: %s=%v", tv, key, job[key])
			}
		}
	}
}
