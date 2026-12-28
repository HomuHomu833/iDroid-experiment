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
passes to the host (`drm_ioctl` in `kernel/bsd.cpp`: Darwin's request numbers to Linux's, and a wait's
end from the guest's clock to the host's). The GPU writes a finished frame into the IOSurface of the
window's `CAMetalLayer`, whose memory RADV imports (`VK_EXT_external_memory_host`; libdrm asked for
anonymous memory alone, which an IOSurface's is not). `scripts/build-native-mac.sh` (the "Native macOS
drivers" workflow) builds `libvulkan_radeon.dylib` and its ICD file, and the APK carries them. With RADV
chosen in Settings, GPU Driver, the app puts them in macOS's `/usr/local/lib/idroid` and names them to
every program there (`VK_DRIVER_FILES`, which the Vulkan loader reads); with any other choice programs
find MoltenVK as before.

Checked on a Galaxy S25 FE: `vulkaninfo` and `vkcube` of Homebrew's vulkan-tools in a booted macOS; a
buffer filled, an image cleared and read back; and without macOS booted, 60 frames of a 1366 by 768
swapchain, 40 times over: the pictures are in the layer's surfaces and Metal reads them there. A present
takes about 5 ms, where it took 6 to 9 with the copy by Metal.

A program that carries MoltenVK calls it past the Vulkan loader: `ikernel` gives it `guest/vulkan`'s
library where it opens its own copy (`--moltenvk`), which has MoltenVK's name and functions and jumps to
RADV. One with MoltenVK linked into its own file, or an app's into another library of its own (beside the
program or in `Frameworks`), has no copy to open: where the file names MoltenVK's functions the library is
put in beside it (`DYLD_INSERT_LIBRARIES`) and turns each to its own (`guest/vulkan/builtin.c`; its test,
`builtin_test.c`, is a program of 145 MB). One stripped of the names cannot be told, and stays on Metal.

OpenGL goes the same way through Mesa's radeonsi, of the Mesa RADV is: `prepare.sh` in
`gpu/patches/radeonsi-xclipse/` takes AMD's shared code from radv-xclipse, and the patches there are the
[radeonsi-xclipse](https://github.com/JimVulkan/radeonsi-xclipse) fork's changes and what the Xclipse 940
needs besides. macOS's `OpenGL.framework` loads the engine of every `GLEngine*.bundle` in its `Resources`,
and an engine fills the table every OpenGL call goes through; `guest/gl` is one that fills it with Mesa's
functions, so programs need not know. With RADV chosen the app puts it there in the place of Apple's, to
which it hands every call where Mesa has no GPU. Apple's own programs are arm64e and take no other
library, so Mesa is built for that too, in `arm64e/` beside the other. With any other choice Apple's is
put back. `IDROID_GL_LOG=1` says what becomes of windows.

An engine says it is of the version Apple's is (4.1 and 2.1, in iOS 3.0, 2.0 and 1.1) and lists of Mesa's
extensions those alone whose functions Apple's framework has (`guest/gl/offered.h`): a program takes a
function out of the framework where the version or an extension promises it, and Mesa's 4.6 promised
compute shaders at address 0.

A shader with more values than registers keeps the rest in scratch memory, which the GPU finds through
registers radeonsi did not write on these chips: such a shader was wrong and reset the GPU until
`radeonsi-give-Xclipse-s-shaders-their-scratch-memory.patch`.

A buffer the program lets go stays mapped until the GPU is done with it
(`winsys-amdgpu-keep-a-buffer-until-the-GPU-is-done.patch`): Mesa keeps such buffers in a cache sized by the
video memory, of which these chips report none, and their kernel unmaps at once. Pictures of more than 1 MB
came out empty.

AppKit's OpenGL windows (`NSOpenGLView`, SDL) show no surface of the engine's: after each frame AppKit has
the engine call it (parameter 0x320), and with a context of its own copies the window's surface, a texture
by parameter 0x3e7, to its layer. The engine gives it the picture shown last.

A frame is shown on a queue of its own while the program goes on with the next: AppKit's copy is put behind
the frame by a fence on the GPU, and two frames may be on their way (one in XQuartz's windows, which show the
picture itself). Before, the program stood still for the GPU in half of its time.

Checked on a Galaxy S25 FE without macOS booted, Mesa 27.0-devel: scratch memory in fragment, vertex and
compute shaders, depth, blending, 4x MSAA, mipmaps, 40 uploads between frames and 2000 draws of new
buffers, each pixel compared; textures of IOSurfaces of three sizes, legacy and core. In a booted macOS:
`glxgears` of XQuartz in its window, 120 frames a second; and with Mesa 26.3-devel before it OpenGL 4.6
through CGL, legacy and core, from two threads. Not checked: what has changed since in a booted macOS,
Apple's own programs there, and pbuffers by way of `OpenGL.framework`.

IOSurfaces (`guest/gl/surface.h`): their memory is the GPU's as a buffer (`AMD_pinned_memory`), so the GPU
writes a frame into the window's picture. A texture made of one is Mesa's own, as the GPU draws only into
rows of 256 bytes and an IOSurface's are of 64: the surface is copied into it, by the GPU, where it is
made or bound, and what was drawn into it back where the program flushes. A pbuffer's picture goes through
memory. A program's own memory (`CGLSetOffScreen`) is drawn into where it flushes.
`guest/gl/engine_test.c` tests these on the engine itself, without a display.

## In iOS

The same libraries serve iOS's programs: `fwprep ios-libraries` (`tools/fwprep/ioslibrary.go`) makes
iOS's of macOS's out of the APK where RADV is chosen, by the platform they are for, the paths of
frameworks and the name of `syslog`, and signs what it changed. Programs with their own MoltenVK
(`MoltenVK.framework`) get RADV as in macOS.

iOS's `OpenGLES.framework` opens one engine, by a path in the shared cache, so `ikernel` turns the last
letter of that path (`--opengl`) and `guest/gl/glengine_es.c` is what it finds. Its table is macOS's with
OpenGL ES's own entries in the middle. A layer's renderbuffer is Mesa's memory, which the GPU copies into
the IOSurface the layer hands out where it is presented. PVRTC, which the GPU has not, is decoded into
RGBA8 (`guest/gl/pvrtc.h`), and the extensions that name it are listed. Apple's own programs (arm64e) have
the libraries of `arm64e/`.

Checked on a Galaxy S25 FE without iOS booted: RADV's buffer and image, the OpenGL test above, and through
`EAGLContext` and a `CAEAGLLayer` OpenGL ES 1, 2 and 3 contexts, 20 frames presented, Apple's BGRA
textures and multisample resolve, a PVRTC texture, a `CVOpenGLESTextureCache` texture that follows its
picture and is drawn into, and objects of a share group. Layers of 10 bits a colour or half floats are
passed on as the layer asks but are not checked. The same as an arm64e program built with Apple's SDK
(`tests/guest/eaglframes.m`), and as an arm64 one a renderbuffer made of an IOSurface, both ways. Not
checked: a booted iOS.

## Building the Android driver

Build the package with the prebuilt driver (its `vulkan.radeon.so`, renamed) and its notices:

```sh
RADV=/path/to/vulkan.radeon.so RADV_NOTICES=/path/to/NOTICE.txt scripts/build-gpu.sh driver
```

Checked on a Galaxy S25 FE (Xclipse 940): `gpu-host --driver` with `libvulkan_radeon.so` starts, the
runtime reports `driver_id=3` (Mesa RADV) with `feedback_loop=true` (RADV has the three feedback-loop
extensions Samsung's stock driver lacks), and no tile-image or raster-order access. Not yet drawn
through a guest: no Metal bundle was built for that run.
