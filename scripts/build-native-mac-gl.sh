#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Mesa's radeonsi (OpenGL, no Vulkan or Metal under it) for macOS programs in iDroid, from
# work/src/radeonsi-xclipse: build/native-mac/dist-gl/{libEGL,libgallium}.dylib, and beside them the
# engines by which macOS's and iOS's OpenGL take it (guest/gl). Apple's own programs are arm64e and take no
# library that is not: dist-gl/arm64e has both again for them. iOS's copy of the libraries the app makes
# (tools/fwprep/ioslibrary.go). On a Mac, with meson, ninja, bison, flex and Python's mako, packaging and
# pyyaml.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=$PWD/work/src/radeonsi-xclipse OUT=$PWD/build/native-mac
mkdir -p "$OUT/dist-gl"
ARGS="'-mmacosx-version-min=14.0'"
# What is built for arm64e is not run here: macOS runs no program of that kind but Apple's.
cat > "$OUT/arm64e.ini" <<'INI'
[binaries]
c = ['clang', '-arch', 'arm64e']
cpp = ['clang++', '-arch', 'arm64e']
objc = ['clang', '-arch', 'arm64e']
objcpp = ['clang++', '-arch', 'arm64e']
ar = 'ar'
strip = 'strip'
[host_machine]
system = 'darwin'
cpu_family = 'aarch64'
cpu = 'arm64'
endian = 'little'
[properties]
needs_exe_wrapper = true
INI
# setup BUILD-DIRECTORY [MESON-OPTION...]
setup() {
    local to=$1
    shift
    [ -f "$to/build.ninja" ] || meson setup "$to" "$SRC" "$@" -Dbuildtype=release -Db_ndebug=true \
        -Dplatforms= -Degl-native-platform=surfaceless -Dgallium-drivers=radeonsi -Dvulkan-drivers= -Dvulkan-layers= -Dtools= \
        -Dopengl=true -Degl=enabled -Dgles1=enabled -Dgles2=enabled -Dglx=disabled -Dgbm=disabled \
        -Dllvm=disabled -Damd-use-llvm=false -Dzstd=disabled -Dlmsensors=disabled -Dperfetto=false \
        -Dvalgrind=disabled -Dlibunwind=disabled -Dvideo-codecs= -Dbuild-tests=false -Dunversion-libgallium=true \
        -Dallow-fallback-for=libdrm,perfetto --force-fallback-for=expat,libdrm,zlib \
        -Dlibdrm:tests=false -Dlibdrm:nouveau=disabled \
        -Dlibdrm:default_library=static -Dexpat:default_library=static -Dzlib:default_library=static \
        "-Dc_args=[$ARGS]" "-Dcpp_args=[$ARGS]" "-Dobjc_args=[$ARGS]"
}
setup "$OUT/gl"
setup "$OUT/gl-e" --cross-file "$OUT/arm64e.ini"
# -k 0: every file that does not compile, in one go.
MESA=0
ninja -C "$OUT/gl" -k 0 || MESA=$?
ninja -C "$OUT/gl-e" -k 0 || MESA=$?

# The engine OpenGL.framework loads beside its own, from the SDK's headers of its dispatch table.
H=$(xcrun --sdk macosx --show-sdk-path)/System/Library/Frameworks/OpenGL.framework/Headers
python3 guest/gl/gen_dispatch.py "$H" "$OUT/dispatch.inc"
REGISTRY=$SRC/src/mesa/glapi/glapi/registry/gl.xml
python3 guest/gl/gen_offered.py "$H/../Versions/A/Libraries/libGL.tbd" "$REGISTRY" gl "$OUT/offered.inc"
E=$OUT/dist-gl/GLEngineIDroid.bundle
mkdir -p "$E"
xcrun --sdk macosx clang -arch arm64 -arch arm64e -mmacosx-version-min=14.0 -O2 -Wall -Wno-deprecated-declarations -DGL_SILENCE_DEPRECATION \
    -fvisibility=hidden -bundle -I "$OUT" guest/gl/glengine.c -o "$E/GLEngineIDroid" \
    -framework CoreFoundation -framework IOKit -framework IOSurface
# iOS's, whose table is made of macOS's header and Khronos's.
mkdir -p "$OUT/es"
python3 guest/gl/gen_dispatch.py "$H" "$OUT/es/dispatch.inc" "$SRC/include"
python3 guest/gl/gen_offered.py "$(xcrun --sdk iphoneos --show-sdk-path)/System/Library/Frameworks/OpenGLES.framework/OpenGLES.tbd" \
    "$REGISTRY" gles "$OUT/es/offered.inc"
xcrun --sdk iphoneos clang -arch arm64 -arch arm64e -miphoneos-version-min=17.0 -O2 -Wall -Wno-deprecated-declarations -DGLES_SILENCE_DEPRECATION \
    -fvisibility=hidden -bundle -I "$OUT/es" guest/gl/glengine_es.c -o "$OUT/dist-gl/GLEnginR" \
    -framework CoreFoundation -framework IOSurface
# The engine's test, as a program of the one kind and of the other.
mkdir -p "$OUT/dist-gl/test"
for a in arm64 arm64e; do
    xcrun --sdk macosx clang -arch $a -mmacosx-version-min=14.0 -O1 -Wall -Wno-multichar -Wno-four-char-constants \
        guest/gl/engine_test.c -o "$OUT/dist-gl/test/engine_test.$a"
    codesign -f -s - "$OUT/dist-gl/test/engine_test.$a"
done
[ $MESA = 0 ] || exit $MESA

# One directory with both libraries, each found beside the other.
collect() {
    mkdir -p "$2"
    cp "$1/src/egl/libEGL.1.dylib" "$1/src/gallium/targets/dri/libgallium_dri.dylib" "$2/"
    otool -L "$2/libEGL.1.dylib" "$2/libgallium_dri.dylib"
    install_name_tool -id @loader_path/libgallium_dri.dylib "$2/libgallium_dri.dylib"
    was=$(otool -L "$2/libEGL.1.dylib" | sed -n 's/^[[:space:]]*\([^ ]*libgallium_dri.dylib\) .*/\1/p')
    [ -z "$was" ] || install_name_tool -change "$was" @loader_path/libgallium_dri.dylib "$2/libEGL.1.dylib"
    codesign -f -s - "$2/libEGL.1.dylib" "$2/libgallium_dri.dylib"
    lipo -info "$2/libEGL.1.dylib" "$2/libgallium_dri.dylib"
}
collect "$OUT/gl" "$OUT/dist-gl"
collect "$OUT/gl-e" "$OUT/dist-gl/arm64e"
codesign -f -s - "$E/GLEngineIDroid" "$OUT/dist-gl/GLEnginR"
lipo -info "$E/GLEngineIDroid" "$OUT/dist-gl/GLEnginR"
# Mesa's licences, and the notices radv-xclipse keeps of what is linked in (libdrm, zlib).
cat "$SRC/docs/license.rst" "$SRC"/licenses/{MIT,SGI-B-2.0,BSL-1.0,Apache-2.0} work/src/radv-xclipse/android/NOTICE.txt \
    > "$OUT/dist-gl/NOTICE.txt"
