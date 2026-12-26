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

## In macOS

`gpu/patches/radv-xclipse/` also builds RADV as a macOS driver, so a Vulkan program in iDroid's macOS
runs on the phone's GPU with no Metal between. It opens `/dev/dri/renderD*` itself, which `ikernel`
passes to the host (`drm_ioctl` in `kernel/bsd.cpp`: Darwin's request numbers to Linux's, and a
wait's end from the guest's clock to the host's). A finished frame is copied through memory into the
window's `CAMetalLayer`. `scripts/build-native-mac.sh` (the "Native macOS drivers" workflow) builds
`libvulkan_radeon.dylib` and its ICD file, and the APK carries them. With RADV chosen in Settings, GPU
Driver, the app puts them in macOS's `/usr/local/lib/idroid` and names them to every program there
(`VK_DRIVER_FILES`, which the Vulkan loader reads); with any other choice programs find MoltenVK as before.

Checked on a Galaxy S25 FE: `vulkaninfo` and `vkcube` of Homebrew's vulkan-tools in a booted macOS; a buffer filled, an image cleared and read back,
and 30 frames of a 256 by 192 swapchain found in the layer's textures, about 8 ms each. 
A program that carries MoltenVK calls it past the Vulkan loader: `ikernel` gives it `guest/vulkan`'s
library where it opens its own copy (`--moltenvk`), which has MoltenVK's name and functions and jumps to
RADV. One with MoltenVK linked into its own file has no copy to open, and stays on Metal.

OpenGL goes the same way through Mesa's radeonsi, of the Mesa RADV is: `prepare.sh` in
`gpu/patches/radeonsi-xclipse/` takes AMD's shared code from radv-xclipse, and the patches there are the
[radeonsi-xclipse](https://github.com/JimVulkan/radeonsi-xclipse) fork's changes and what the Xclipse 940
needs besides.
macOS's `OpenGL.framework` loads the engine of every `GLEngine*.bundle` in its `Resources`, and an
engine fills the table every OpenGL call goes through; `guest/gl` is one that fills it with Mesa's
functions, so programs need not know. With RADV chosen the app puts it there in the place of Apple's,
to which it hands every call where Mesa has no GPU, and in Apple's own programs (arm64e). With any
other choice Apple's is put back. `IDROID_GL_LOG=1` says what becomes of windows.

A shader with more values than registers keeps the rest in scratch memory, which the GPU finds through
registers radeonsi did not write on these chips: such a shader was wrong and reset the GPU until
`radeonsi-give-Xclipse-s-shaders-their-scratch-memory.patch`.

Checked on a Galaxy S25 FE without macOS booted, Mesa 27.0-devel: scratch memory in fragment, vertex and
compute shaders, depth, blending, 4x MSAA, mipmaps, 40 uploads between frames and 2000 draws of new
buffers, each pixel compared. With Mesa 26.3-devel before it, in a booted macOS: OpenGL 4.6 through CGL, legacy and core, from two
threads, and `glxgears` of XQuartz in its window. Not supported yet: drawing into pbuffers and a
program's own memory; a texture made of an IOSurface is a copy; every frame is copied through memory.

## In iOS

The same libraries serve iOS's programs: `fwprep ios-libraries` (`tools/fwprep/ioslibrary.go`) makes
iOS's of macOS's out of the APK where RADV is chosen, by the platform they are for, the paths of
frameworks and the name of `syslog`, and signs what it changed. Programs with their own MoltenVK
(`MoltenVK.framework`) get RADV as in macOS.

iOS's `OpenGLES.framework` opens one engine, by a path in the shared cache, so `ikernel` turns the last
letter of that path (`--opengl`) and `guest/gl/glengine_es.c` is what it finds. Its table is macOS's with
OpenGL ES's own entries in the middle. A layer's renderbuffer is Mesa's memory, copied into the IOSurface
the layer hands out where it is presented. Apple's own programs (arm64e) keep Apple's engine.

Checked on a Galaxy S25 FE without iOS booted: RADV's buffer and image, the OpenGL test above, and
through `EAGLContext` and a `CAEAGLLayer` OpenGL ES 1, 2 and 3 contexts, 20 frames presented, Apple's BGRA
textures and multisample resolve, and objects of a share group. Not supported yet: PVRTC textures, which
the GPU has not; layers with 10 bits or wide colours; drawing into an IOSurface's texture.

## Building the Android driver

Build the package with the prebuilt driver (its `vulkan.radeon.so`, renamed) and its notices:

```sh
RADV=/path/to/vulkan.radeon.so RADV_NOTICES=/path/to/NOTICE.txt scripts/build-gpu.sh driver
```

Checked on a Galaxy S25 FE (Xclipse 940): `gpu-host --driver` with `libvulkan_radeon.so` starts, the
runtime reports `driver_id=3` (Mesa RADV) with `feedback_loop=true` (RADV has the three feedback-loop
extensions Samsung's stock driver lacks), and no tile-image or raster-order access. Not yet drawn
through a guest: no Metal bundle was built for that run.
