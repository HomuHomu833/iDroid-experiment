#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later OR LGPL-3.0-or-later

# In a tree of Mesa 7aa9657e (what radv-xclipse is made from): AMD's shared code, the compiler's and the
# utilities as radv-xclipse has them with this tree's patches, and its patches to libdrm, so OpenGL
# and Vulkan know a chip alike. The build files stay Mesa's, as the fork left out what only OpenGL needs; the patches add to them.
set -euo pipefail
RADV=${RADV:-$PWD/../radv-xclipse}
git -C "$RADV" ls-files -- src/amd src/compiler/nir src/compiler/spirv src/compiler/glsl src/util include/xclipse_linux_compat \
        'subprojects/packagefiles/libdrm-xclipse-*' |
    grep -v -e 'meson\.build$' -e '^src/amd/vulkan/' | tar -C "$RADV" -cf - -T - | tar -xf -
