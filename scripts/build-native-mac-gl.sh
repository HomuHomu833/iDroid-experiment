#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Mesa's radeonsi (OpenGL, no Vulkan or Metal under it) for macOS programs in iDroid, from
# work/src/radeonsi-xclipse: build/native-mac/dist-gl/{libEGL,libgallium}.dylib. On a Mac, with
# meson, ninja, bison, flex and Python's mako, packaging and pyyaml.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=$PWD/work/src/radeonsi-xclipse OUT=$PWD/build/native-mac
mkdir -p "$OUT/dist-gl"
ARGS="'-mmacosx-version-min=14.0'"
if [ ! -f "$OUT/gl/build.ninja" ]; then
    meson setup "$OUT/gl" "$SRC" -Dbuildtype=release -Db_ndebug=true \
        -Dplatforms= -Degl-native-platform=surfaceless -Dgallium-drivers=radeonsi -Dvulkan-drivers= -Dvulkan-layers= -Dtools= \
        -Dopengl=true -Degl=enabled -Dgles1=disabled -Dgles2=enabled -Dglx=disabled -Dgbm=disabled \
        -Dllvm=disabled -Damd-use-llvm=false -Dzstd=disabled -Dlmsensors=disabled -Dperfetto=false \
        -Dvalgrind=disabled -Dlibunwind=disabled -Dvideo-codecs= -Dbuild-tests=false -Dunversion-libgallium=true \
        -Dallow-fallback-for=libdrm,perfetto --force-fallback-for=expat,libdrm,zlib \
        -Dlibdrm:tests=false -Dlibdrm:nouveau=disabled \
        -Dlibdrm:default_library=static -Dexpat:default_library=static -Dzlib:default_library=static \
        "-Dc_args=[$ARGS]" "-Dcpp_args=[$ARGS]" "-Dobjc_args=[$ARGS]"
fi
# -k 0: every file that does not compile, in one go.
ninja -C "$OUT/gl" -k 0
find "$OUT/gl/src" -name '*.dylib' -type f -exec cp {} "$OUT/dist-gl/" \;
for f in "$OUT"/dist-gl/*.dylib; do otool -L "$f"; done
