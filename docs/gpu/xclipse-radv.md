<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Samsung Xclipse via Mesa RADV

Samsung's stock Xclipse 940 driver (Vulkan 1.3, `shaderInt64`, `dualSrcBlend`, ASTC) already
passes `metal2vulkan`'s floor, so RADV is an opt-in alternative, not a fallback: Settings,
GPU Driver, **RADV**. Auto never picks it first.

- `libvulkan_radeon.so` is a Mesa RADV build for the Xclipse (the `radv-xclipse` fork, Mesa 27),
  loaded through libadrenotools like Turnip and PanVK (`--driver`, `IDROID_VULKAN_DRIVER_NAME`).
- `vulkan_shim.c` requires `VK_DRIVER_ID_MESA_RADV`, so a silent fallback to Samsung's driver
  is refused rather than reported as RADV.
- RADV has no ASTC: Mesa decodes it on the CPU.
- `gpu/patches/radv-xclipse/` has two fixes for the Xclipse 940 from the fork's open pull requests:
  [#48](https://github.com/JimVulkan/radv-xclipse/pull/48) (events and fences read stale from the
  GPU's cache) and [#38](https://github.com/JimVulkan/radv-xclipse/pull/38) (scratch memory too
  small for a shader that spills). Drop each when the pinned commit has it.

Build the package with the prebuilt driver (its `vulkan.radeon.so`, renamed) and its notices:

```sh
RADV=/path/to/vulkan.radeon.so RADV_NOTICES=/path/to/NOTICE.txt scripts/build-gpu.sh driver
```

Checked on a Galaxy S25 FE (Xclipse 940): `gpu-host --driver` with `libvulkan_radeon.so` starts, the
runtime reports `driver_id=3` (Mesa RADV) with `feedback_loop=true` (RADV has the three feedback-loop
extensions Samsung's stock driver lacks), and no tile-image or raster-order access. Not yet drawn
through a guest: no Metal bundle was built for that run.
