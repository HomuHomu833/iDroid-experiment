// SPDX-License-Identifier: GPL-3.0-or-later
// macOS: the accelerator's user clients of an OpenGL window, a surface (type 0x20) and a drawable
// (type 7), called as SkyLight and Metal's IOGPU base call them. Needs a GPU, or the record of one.
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  fflush(stdout);
  if (!ok) failures++;
}

static int (*call)(unsigned, uint32_t, const uint64_t*, uint32_t, const void*, size_t, uint64_t*, uint32_t*, void*,
                   size_t*);
static int scalars(unsigned c, uint32_t selector, uint64_t a, uint64_t b, const void* in, size_t size) {
  uint64_t v[2] = {a, b};
  return call(c, selector, v, 2, in, size, 0, 0, 0, 0);
}
struct set { uint64_t mode; uint32_t id, depth, face, level, is_volatile, fixed, options, width, height, rest; };
struct config { uint64_t mode; uint32_t width, height, surface_width, surface_height, rest[4]; };
static uint32_t source;  // the width a drawable draws at of its own, half as high, or 0
static int attach(unsigned c, uint64_t mode, uint32_t id, uint32_t depth, struct config* out) {
  struct set in = {.mode = mode, .id = id, .depth = depth, .fixed = source != 0, .width = source, .height = source / 2};
  size_t size = sizeof *out;
  return call(c, 1, 0, 0, &in, sizeof in, 0, 0, out, &size);
}

int main(void) {
  void* kit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
  void* ios = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_NOW);
  if (!dlopen("/System/Library/Frameworks/OpenGL.framework/OpenGL", RTLD_NOW)) return printf("not macOS\ndone\n"), 0;
  void* (*matching)(const char*) = (void* (*)(const char*))dlsym(kit, "IOServiceMatching");
  unsigned (*service)(unsigned, void*) = (unsigned (*)(unsigned, void*))dlsym(kit, "IOServiceGetMatchingService");
  int (*open_)(unsigned, unsigned, uint32_t, unsigned*) =
      (int (*)(unsigned, unsigned, uint32_t, unsigned*))dlsym(kit, "IOServiceOpen");
  int (*close_)(unsigned) = (int (*)(unsigned))dlsym(kit, "IOServiceClose");
  call = (int (*)(unsigned, uint32_t, const uint64_t*, uint32_t, const void*, size_t, uint64_t*, uint32_t*, void*, size_t*))
      dlsym(kit, "IOConnectCallMethod");
  void* (*from_port)(unsigned) = (void* (*)(unsigned))dlsym(ios, "IOSurfaceLookupFromMachPort");
  size_t (*width)(void*) = (size_t (*)(void*))dlsym(ios, "IOSurfaceGetWidth");
  size_t (*height)(void*) = (size_t (*)(void*))dlsym(ios, "IOSurfaceGetHeight");
  unsigned (*format)(void*) = (unsigned (*)(void*))dlsym(ios, "IOSurfaceGetPixelFormat");
  unsigned (*ident)(void*) = (unsigned (*)(void*))dlsym(ios, "IOSurfaceGetID");
  const unsigned self = *(unsigned*)dlsym(kit, "mach_task_self_");

  unsigned gpu = service(0, matching("IOAccelerator")), s = 0, d = 0;
  check("an accelerator", gpu != 0);
  if (!gpu) return 1;
  check("a drawable opens", open_(gpu, self, 7, &d) == 0 && d);
  check("a surface opens", open_(gpu, self, 0x20, &s) == 0 && s);
  if (!d || !s) return 1;

  const int bad = (int)0xe00002c2, error = (int)0xe00002bc;
  int16_t region[6] = {0, 0, 0, 0, 300, 200};  // no rectangles; the bounds
  struct config c = {0};
  uint64_t rect[4] = {0}, name = 0, index = 0;
  uint32_t one = 1;
  check("the swap rectangle and interval", call(d, 2, rect, 4, 0, 0, 0, 0, 0, 0) == 0 && scalars(d, 3, 1, 0, 0, 0) == 0);
  check("a lookup before any surface", call(d, 5, &index, 1, 0, 0, &name, &one, 0, 0) == bad);
  check("a mode that is not windowed", scalars(s, 7, 0x100b, 0x4004, 0, 0) == error);
  check("the surface's id and mode", scalars(s, 7, 0x100b, 0x4024, 0, 0) == 0);
  check("its id does not change", scalars(s, 7, 0x100c, 0x4024, 0, 0) == bad);
  check("a region cut short", scalars(s, 9, 2, 0, region, 10) == bad);
  check("its shape", scalars(s, 9, 2, 0, region, sizeof region) == 0);
  check("a surface nobody made", attach(d, 0xc00, 0x7777, 4, &c) == bad);
  check("another colour depth", attach(d, 0xc00, 0x100b, 3, &c) == error);
  check("the drawable takes the surface", attach(d, 0xc00, 0x100b, 4, &c) == 0);
  check("which says its size", c.width == 300 && c.height == 200 && c.surface_width == 300 && c.surface_height == 200);
  unsigned ids[2] = {0};
  for (index = 0; index < 2; index++) {
    int r = call(d, 5, &index, 1, 0, 0, &name, &one, 0, 0);
    void* p = r ? 0 : from_port((unsigned)name);
    if (p) ids[index] = ident(p);
    printf("buffer %d: %#x, port %#x, %zux%zu %#x\n", (int)index, r, (unsigned)name, p ? width(p) : 0, p ? height(p) : 0,
           p ? format(p) : 0);
    check("a picture to draw into", p && width(p) == 300 && height(p) == 200 && format(p) == 0x42475241);
  }
  check("two of them", ids[0] && ids[1] && ids[0] != ids[1]);
  for (uint64_t i = 0; i < 3; i++) {  // the command by which SkyLight shows the one just drawn
    uint64_t control[2] = {0x14, i};
    int r = call(s, 16, control, 2, 0, 0, &name, &one, 0, 0);
    void* q = r ? 0 : from_port((unsigned)name);
    if (i < 2) check("the surface hands the same picture over", q && ident(q) == ids[i]);
    else check("and none of another index", r == bad);
  }
  region[4] = 640, region[5] = 480;
  check("a new size", scalars(s, 9, 2, 0, region, sizeof region) == 0 && attach(d, 0xc00, 0x100b, 4, &c) == 0 &&
                          c.width == 640);
  index = 0;
  void* p = call(d, 5, &index, 1, 0, 0, &name, &one, 0, 0) ? 0 : from_port((unsigned)name);
  check("has new pictures", p && width(p) == 640 && height(p) == 480 && ident(p) != ids[0]);
  source = 320;
  check("a picture of a size of its own", attach(d, 0xc00, 0x100b, 4, &c) == 0 && c.width == 320 && c.height == 160 &&
                                              c.surface_width == 640 && c.surface_height == 480);
  p = call(d, 5, &index, 1, 0, 0, &name, &one, 0, 0) ? 0 : from_port((unsigned)name);
  check("is made at that size", p && width(p) == 320 && height(p) == 160);
  check("the surface closes", close_(s) == 0);
  check("and the drawable has none", call(d, 5, &index, 1, 0, 0, &name, &one, 0, 0) == bad);
  check("the drawable closes", close_(d) == 0);
  if (!failures) printf("done\n");
  return failures != 0;
}
