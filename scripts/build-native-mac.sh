#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Mesa's RADV for macOS programs in iDroid, from work/src/radv-xclipse (scripts/gpu-sources.sh
# radv-xclipse): build/native-mac/dist/libvulkan_radeon.dylib and its ICD file. On a Mac, with
# meson, ninja, glslang and Python's mako, packaging and pyyaml.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=$PWD/work/src/radv-xclipse OUT=$PWD/build/native-mac
mkdir -p "$OUT/dist" "$OUT/include/vulkan"

# The fork left out the Vulkan headers of Apple's platforms: Khronos's (Apache-2.0 OR MIT), of the
# version its vulkan_core.h is.
VK=$(sed -n 's/^#define VK_HEADER_VERSION \([0-9]*\)$/\1/p' "$SRC/include/vulkan/vulkan_core.h")
for h in beta ios macos metal; do
    curl -fsSL --retry 3 -o "$OUT/include/vulkan/vulkan_$h.h" \
        "https://raw.githubusercontent.com/KhronosGroup/Vulkan-Headers/v1.4.$VK/include/vulkan/vulkan_$h.h"
done
(cd "$OUT/include/vulkan" && shasum -a 256 -c -) <<'SUMS'
62c25bdfe8acba90b779ad1212c6983382a42ce5088a8dd77fef2429817d3e88  vulkan_beta.h
539d986af55cdc906f19824678146a3b0e0c26901ea30667e3f4269bae19b558  vulkan_ios.h
6bd832753102e6a18212afa294df2bfe49cdccb726282270cbb6503b0bfb6a2d  vulkan_macos.h
93882a97a396f7189b7cd26e04225287dba075f8725f2d38d3ac092e52e12c8d  vulkan_metal.h
SUMS
INC="'-I$OUT/include', '-I$OUT/include/vulkan', '-mmacosx-version-min=14.0'"
if [ ! -f "$OUT/radv/build.ninja" ]; then
    # As the fork's own build.sh for Android; no profile, which is of that build.
    meson setup "$OUT/radv" "$SRC" -Dbuildtype=release -Db_ndebug=true \
        -Dplatforms=macos -Dvulkan-drivers=amd -Dgallium-drivers= -Dvulkan-layers= -Dtools= \
        -Dllvm=disabled -Dzstd=disabled -Dlmsensors=disabled -Dperfetto=false -Dvalgrind=disabled -Dlibunwind=disabled -Dspirv-tools=disabled \
        -Dglx=disabled -Dgbm=disabled -Degl=disabled -Dgles1=disabled -Dgles2=disabled \
        -Dallow-fallback-for=libdrm,perfetto --force-fallback-for=expat,libdrm,zlib \
        -Dlibdrm:default_library=static -Dexpat:default_library=static -Dzlib:default_library=static \
        "-Dc_args=[$INC]" "-Dcpp_args=[$INC]" "-Dobjc_args=[$INC]"
fi
# -k 0: every file that does not compile, in one go.
ninja -C "$OUT/radv" -k 0 src/amd/vulkan/libvulkan_radeon.dylib
cp "$OUT/radv/src/amd/vulkan/libvulkan_radeon.dylib" "$OUT/dist/"

# The same driver under MoltenVK's name, for the programs that carry that (guest/vulkan).
python3 guest/vulkan/gen_exports.py "$SRC/include/vulkan/vulkan_core.h" guest/vulkan/moltenvk.c "$OUT/moltenvk.s"
xcrun --sdk macosx clang -arch arm64 -mmacosx-version-min=14.0 -O2 -Wall -fvisibility=hidden -I "$SRC/include" -dynamiclib \
    -install_name @rpath/libMoltenVK.dylib -compatibility_version 99 -current_version 99 \
    guest/vulkan/moltenvk.c guest/vulkan/builtin.c "$OUT/moltenvk.s" -o "$OUT/dist/libMoltenVK.dylib"
cat > "$OUT/dist/radeon_icd.json" <<'JSON'
{"file_format_version": "1.0.1", "ICD": {"library_path": "./libvulkan_radeon.dylib", "api_version": "1.4.0"}}
JSON
otool -L "$OUT/dist/libvulkan_radeon.dylib"
