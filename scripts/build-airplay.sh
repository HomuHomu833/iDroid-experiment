#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the screen mirroring encoder (guest/airplay: a VideoToolbox encoder plug-in, arm64e) into
# build/guest-airplay/H264H7.videoencoder, as it goes into the root's /System/Library/VideoEncoders.
set -eu
cd "$(dirname "$0")/.."
out=build/guest-airplay/H264H7.videoencoder
mkdir -p build/guest-airplay
xcrun --sdk iphoneos clang -arch arm64e -miphoneos-version-min=27.0 -O2 -Wall \
    -dynamiclib -Wl,-not_for_dyld_shared_cache -fno-objc-arc -fno-objc-msgsend-selector-stubs \
    -framework Foundation -framework CoreMedia -framework CoreVideo -framework CoreFoundation -framework VideoToolbox \
    -Wl,-U,_CMBaseObjectGetDerivedStorage,-U,_CMDerivedObjectCreate \
    -Wl,-install_name,/System/Library/VideoEncoders/H264H7.videoencoder \
    guest/airplay/plugin.m guest/camera/encoder.m -o "$out"
codesign -fs - "$out"
