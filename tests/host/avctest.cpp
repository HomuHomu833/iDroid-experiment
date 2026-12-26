// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of VideoToolbox bridge helpers (kernel/avc.h): reply admission bitmask
// validation, device node codec lookup, macOS client allowlist, service classification,
// and target table invariants.
//   scripts/test-host.sh
#include <cstdint>
#include <cstdio>

#include "../../kernel/avc.h"

using namespace idroid::avc;

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++g_failures;
  } else {
    printf("ok %s\n", what);
  }
}

void test_admitted() {
  check(admitted(0x80 | kAvc, kAvc), "admits AVC reply");
  check(admitted(0x80 | kHevc, kHevc), "admits HEVC reply");
  check(admitted(0x80 | kVp9, kVp9), "admits VP9 reply");
  check(admitted(0x80 | kAv1, kAv1), "admits AV1 reply");
  check(admitted(0x80 | kAvc | kHevc | kAerial | kSurfaces, kAvc),
        "admits reply with additional supported codecs, aerial, and surfaces");

  // Reject old unqualified ack (1) and replies missing 0x80 marker.
  check(!admitted(1, kAvc), "rejects legacy unqualified ack (1)");
  check(!admitted(kAvc, kAvc), "rejects reply without 0x80 flag");
  check(!admitted(0x80, kAvc), "rejects reply missing requested codec bit");
  check(!admitted(0x80 | kAvc, kHevc), "rejects reply with wrong codec bit");

  // Bit 5 (0x20) is the unfenced surface protocol and must be rejected.
  check(!admitted(0x80 | kAvc | 0x20, kAvc), "rejects unfenced surface bit (0x20)");

  // Non-video bits are not valid standalone codec requests.
  check(!admitted(0x80 | kAerial, kAerial), "rejects non-video codec kAerial");
  check(!admitted(0x80 | kSurfaces, kSurfaces), "rejects non-video codec kSurfaces");
  check(!admitted(0x80 | kVideo, 0), "rejects zero codec mask");
}

void test_device_codec() {
  check(device_codec("/dev/idroid-avc") == kAvc, "maps /dev/idroid-avc -> kAvc");
  check(device_codec("/dev/idroid-hevc") == kHevc, "maps /dev/idroid-hevc -> kHevc");
  check(device_codec("/dev/idroid-vp9") == kVp9, "maps /dev/idroid-vp9 -> kVp9");
  check(device_codec("/dev/idroid-av1") == kAv1, "maps /dev/idroid-av1 -> kAv1");
  check(device_codec("/dev/idroid-avc2") == 0, "rejects unknown device suffix");
  check(device_codec("/dev/null") == 0, "rejects unrelated device");
}

void test_mac_codecs_and_is_service() {
  check(mac_codecs(nullptr) == 0, "mac_codecs(nullptr) == 0");
  check(mac_codecs(kMacAerial) == kHevc, "WallpaperAerialsExtension gets HEVC only");
  check(mac_codecs("/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/"
                   "WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.GPU.xpc/"
                   "Contents/MacOS/com.apple.WebKit.GPU") == kVideo,
        "WebKit.GPU gets full video set");
  check(mac_codecs("/System/Applications/QuickTime Player.app/Contents/MacOS/QuickTime Player") == kVideo,
        "QuickTime Player gets full video set");
  check(mac_codecs("/System/Applications/Photos.app/Contents/MacOS/Photos") == kVideo,
        "Photos gets full video set");
  check(mac_codecs("/System/Library/Frameworks/QuickLookUI.framework/Versions/A/XPCServices/"
                   "QuickLookUIService.xpc/Contents/MacOS/QuickLookUIService") == kVideo,
        "QuickLookUIService gets full video set");
  check(mac_codecs("/usr/bin/true") == 0, "unrelated binary gets 0");
  check(mac_codecs("/System/Applications/Notes.app/Contents/MacOS/Notes") == 0, "another of the system's apps gets 0");
  check(mac_codecs("/Applications/Game.app/Contents/MacOS/Game") == kVideo, "an app of the user's gets full video codecs");
  check(mac_codecs("/opt/homebrew/bin/ffplay") == kVideo, "a tool of the user's gets full video codecs");

  check(is_service(kService), "videocodecd is a service");
  check(is_service(kMacAerial), "WallpaperAerialsExtension is a service");
  check(is_service("/System/Applications/Photos.app/Contents/MacOS/Photos"), "Photos is a service");
  check(!is_service(nullptr), "nullptr is not a service");
  check(!is_service("/System/Applications/Finder.app/Contents/MacOS/Finder"), "Finder is not a service");
}

void test_targets() {
  check(sizeof(kTargets) / sizeof(kTargets[0]) == 2, "two built-in targets (iOS and macOS)");
  check(!kTargets[0].mac && kTargets[1].mac, "target 0 is iOS, target 1 is macOS");
  check(kTargets[0].cache_fingerprint != kTargets[1].cache_fingerprint,
        "iOS and macOS fingerprints are distinct");
  check(kTargets[0].factory != 0 && kTargets[0].hevc_factory != 0 && kTargets[0].create_session == 0,
        "iOS target provides built-in factories and no macOS hook");
  check(kTargets[1].factory == 0 && kTargets[1].hevc_factory == 0 && kTargets[1].create_session != 0,
        "macOS target provides create_session hook");
}

}  // namespace

int main() {
  test_admitted();
  test_device_codec();
  test_mac_codecs_and_is_service();
  test_targets();
  if (g_failures) {
    fprintf(stderr, "%d failure(s)\n", g_failures);
    return 1;
  }
  puts("all avc tests passed");
  return 0;
}
