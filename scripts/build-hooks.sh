#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds launchdhook-idroid.dylib and SystemHook-idroid.dylib for iOS/iPadOS and tvOS
# into build/guest-hooks/{ios,tvos}/, ad-hoc signed.
set -e
cd "$(dirname "$0")/.."

build_pair() {
  sdk="$1"
  min_flag="$2"
  out="$3"
  mkdir -p "$out"
  xcrun --sdk "$sdk" clang -arch arm64 -arch arm64e "$min_flag" -Os -Wall -Wextra -dynamiclib \
    -Wl,-not_for_dyld_shared_cache \
    -install_name /usr/lib/launchdhook-idroid.dylib \
    guest/hooks/launchdhook-idroid.c guest/hooks/RootHideLoaderLinks.c \
    -o "$out/launchdhook-idroid.dylib"
  codesign -f -s - "$out/launchdhook-idroid.dylib" 2>/dev/null

  xcrun --sdk "$sdk" clang -arch arm64 -arch arm64e "$min_flag" -Os -Wall -Wextra -dynamiclib \
    -Wl,-not_for_dyld_shared_cache \
    -install_name /usr/lib/SystemHook-idroid.dylib \
    guest/hooks/SystemHook-idroid.c guest/hooks/RootHideLoaderLinks.c \
    -o "$out/SystemHook-idroid.dylib"
  codesign -f -s - "$out/SystemHook-idroid.dylib" 2>/dev/null
  ls -l "$out/launchdhook-idroid.dylib" "$out/SystemHook-idroid.dylib"
}

build_pair iphoneos -miphoneos-version-min=18.0 build/guest-hooks/ios
if xcrun --sdk appletvos --show-sdk-path >/dev/null 2>&1; then
  build_pair appletvos -mtvos-version-min=18.0 build/guest-hooks/tvos
fi
