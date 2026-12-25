#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Mesa's RADV for macOS programs in iDroid, from work/src/radv-xclipse (scripts/gpu-sources.sh
# radv-xclipse): build/native-mac/dist/libvulkan_radeon.dylib and its ICD file. On a Mac, with
# meson, ninja, glslang and Python's mako, packaging and pyyaml.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=$PWD/work/src/radv-xclipse OUT=$PWD/build/native-mac
mkdir -p "$OUT/dist"
if [ ! -f "$OUT/radv/build.ninja" ]; then
    # As the fork's own build.sh for Android; no profile, which is of that build.
    meson setup "$OUT/radv" "$SRC" -Dbuildtype=release -Db_ndebug=true \
        -Dplatforms=macos -Dvulkan-drivers=amd -Dgallium-drivers= -Dvulkan-layers= -Dtools= \
        -Dllvm=disabled -Dzstd=disabled -Dlmsensors=disabled -Dperfetto=false -Dvalgrind=disabled -Dlibunwind=disabled \
        -Dglx=disabled -Dgbm=disabled -Degl=disabled -Dgles1=disabled -Dgles2=disabled \
        -Dallow-fallback-for=libdrm,perfetto --force-fallback-for=expat,libdrm,zlib \
        -Dlibdrm:default_library=static -Dexpat:default_library=static -Dzlib:default_library=static \
        -Dc_args=-mmacosx-version-min=14.0 -Dcpp_args=-mmacosx-version-min=14.0 \
        -Dobjc_args=-mmacosx-version-min=14.0
fi
# -k 0: every file that does not compile, in one go.
ninja -C "$OUT/radv" -k 0 src/amd/vulkan/libvulkan_radeon.dylib
cp "$OUT/radv/src/amd/vulkan/libvulkan_radeon.dylib" "$OUT/dist/"
cat > "$OUT/dist/radeon_icd.json" <<'JSON'
{"file_format_version": "1.0.1", "ICD": {"library_path": "./libvulkan_radeon.dylib", "api_version": "1.4.0"}}
JSON
otool -L "$OUT/dist/libvulkan_radeon.dylib"
