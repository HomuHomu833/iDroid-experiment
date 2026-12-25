#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
cd "$(dirname "$0")/.."
out=build/guest-stopwatch
# The APK includes both libraries as a pair. Keep the last pair until both sign.
mkdir -p "$out/native-clock-phone" "$out/native-clock-watch"
stage=$(mktemp -d "$out/.build.XXXXXX")
trap 'rm -rf "$stage"' EXIT
build_adapter() {
    dir="$stage/native-clock-$1"
    mkdir -p "$dir"
    file="$dir/idroid-stopwatch.dylib"
    xcrun --sdk "$2" clang -target "arm64e-apple-${3}27.0" -Os -Wall -Wextra -Werror \
        -dynamiclib -fobjc-arc -framework Foundation -DIDROID_WATCH="$4" \
        -install_name /usr/libexec/idroid-stopwatch.dylib guest/stopwatch/Stopwatch.m guest/stopwatch/Countdown.m guest/stopwatch/Alarm.m -o "$file"
    if [ "$1" = watch ] && [ "$2" = iphoneos ]; then
        # As for the watch Metal bundle, only link frameworks available in both guests.
        xcrun vtool -set-build-version watchos 27.0 27.0 -replace -output "$file.watch" "$file"
        mv "$file.watch" "$file"
    fi
    codesign -s - -f "$file"
}
build_adapter phone iphoneos ios 0
if xcrun --sdk watchos --show-sdk-path >/dev/null 2>&1; then
    build_adapter watch watchos watchos 1
else
    build_adapter watch iphoneos ios 1
fi
for side in phone watch; do
    lib="native-clock-$side/idroid-stopwatch.dylib"
    mv -f "$stage/$lib" "$out/$lib"
done
