// SPDX-License-Identifier: GPL-3.0-or-later

// iDroid's OpenGL engine of macOS by itself: engine_test <GLEngineIDroid>, with IDROID_GL_DRIVER naming Mesa's
// libEGL. Without the framework, which has no pixel format for a program without a display, so what the
// framework hands an engine is made here: a format of zeroes, a pbuffer's record and CGLSetOffScreen's.
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  fflush(stdout);
  if (!ok) failures++;
}

// Places in the dispatch table (gliDispatch.h) of what is called here.
enum {
  kBindTexture = 5, kClear = 10, kClearColor = 12, kDeleteTextures = 59, kFlush = 90, kGenTextures = 98, kGetError = 102,
  kGetString = 117, kReadPixels = 237, kScissor = 251, kEnable = 72, kDisable = 63, kBindFramebuffer = 672,
  kGenFramebuffers = 674, kFramebufferTexture = 677, kTexParameter = 304, kTexImage = 301, kDeleteObject = 591,
  kCreateShader = 594, kCreateProgram = 597, kIsShader = 655, kIsProgram = 656,
};
enum { kReadFramebuffer = 0x8CA8, kFramebuffer = 0x8D40, kColor = 0x8CE0, kRectangle = 0x84F5, kCube = 0x8513,
       kFace = 0x8515, kBGRA = 0x80E1, kPacked = 0x8367, kRGBA8 = 0x8058 };
static void *table[1100], *saved[1100], *context;
#define GL(place, args, ...) ((void (*) args)table[place])(context, ##__VA_ARGS__)
#define V void*

static int (*attach)(void*, int, void*, int, uint32_t);
static int (*set)(void*, int, const void*);

static void clear(float r, float g, float b) {
  GL(kClearColor, (V, float, float, float, float), r, g, b, 1);
  GL(kClear, (V, unsigned), 0x4000);
}
static unsigned framebuffer[2];
static uint32_t* texels(unsigned kind, unsigned texture, int level, int width, int height) {
  static uint32_t got[1280 * 720];
  memset(got, 0, sizeof got);
  GL(kBindFramebuffer, (V, unsigned, unsigned), kReadFramebuffer, framebuffer[0]);
  GL(kFramebufferTexture, (V, unsigned, unsigned, unsigned, unsigned, int), kReadFramebuffer, kColor, kind, texture, level);
  GL(kReadPixels, (V, int, int, int, int, unsigned, unsigned, void*), 0, 0, width, height, kBGRA, kPacked, got);
  GL(kBindFramebuffer, (V, unsigned, unsigned), kFramebuffer, 0);
  return got;
}
static int all(const uint32_t* p, int n, uint32_t is) {
  int right = 0;
  for (int i = 0; i < n; i++) right += p[i] == is;
  return right == n;
}

// ---- IOSurfaces -------------------------------------------------------------------------------------

static void of_a_surface(int width, int height) {
  void* ios = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_NOW);
#define GET(type, name, ...) type (*name)(__VA_ARGS__) = (type (*)(__VA_ARGS__))dlsym(ios, #name)
  GET(void*, CFDictionaryCreateMutable, void*, long, const void*, const void*);
  GET(void, CFDictionarySetValue, void*, const void*, const void*);
  GET(const void*, CFNumberCreate, void*, long, const void*);
  GET(void*, IOSurfaceCreate, void*);
  GET(uint8_t*, IOSurfaceGetBaseAddress, void*);
  GET(size_t, IOSurfaceGetBytesPerRow, void*);
  GET(int, IOSurfaceLock, void*, uint32_t, uint32_t*);
  GET(int, IOSurfaceUnlock, void*, uint32_t, uint32_t*);
  GET(uint32_t, IOSurfaceGetID, void*);
  static const char* const names[] = {"kIOSurfaceWidth", "kIOSurfaceHeight", "kIOSurfaceBytesPerElement",
                                      "kIOSurfacePixelFormat"};
  const int values[] = {width, height, 4, 'BGRA'}, n = width * height;
  void* asked = CFDictionaryCreateMutable(0, 0, dlsym(ios, "kCFTypeDictionaryKeyCallBacks"),
                                          dlsym(ios, "kCFTypeDictionaryValueCallBacks"));
  for (int i = 0; i < 4; i++)
    CFDictionarySetValue(asked, *(const void**)dlsym(ios, names[i]), CFNumberCreate(0, 3, &values[i]));
  void* surface = IOSurfaceCreate(asked);
  if (!surface) return check("a surface", 0);
  uint8_t* base = IOSurfaceGetBaseAddress(surface);
  const size_t row = IOSurfaceGetBytesPerRow(surface);
  printf("%d by %d, %zu a row\n", width, height, row);
#define AT(i) (*(uint32_t*)(base + (size_t)((i) / width) * row + (size_t)((i) % width) * 4))
  unsigned texture = 0;
  GL(kGenTextures, (V, int, unsigned*), 1, &texture);
  for (uint32_t round = 0; round < 2; round++) {
#define TEXEL(i) (0xff000000u | (uint32_t)((i) % width & 255) << 16 | (uint32_t)((i) / width & 255) << 8 | round)
    IOSurfaceLock(surface, 0, 0);
    for (int i = 0; i < n; i++) AT(i) = TEXEL(i);
    IOSurfaceUnlock(surface, 0, 0);
    GL(kBindTexture, (V, unsigned, unsigned), kRectangle, texture);
    const uint32_t v[] = {IOSurfaceGetID(surface), kRectangle, kRGBA8, (uint32_t)width, (uint32_t)height, kBGRA, kPacked, 0};
    if (!round) check("a surface's texture", !set(context, 0x38e, v));
    const uint32_t* got = texels(kRectangle, texture, 0, width, height);
    int right = 0;
    for (int i = 0; i < n; i++) right += got[i] == TEXEL(i);
    check(round ? "it follows the surface" : "every pixel of it", right == n);
  }
  GL(kBindFramebuffer, (V, unsigned, unsigned), kFramebuffer, framebuffer[1]);
  GL(kFramebufferTexture, (V, unsigned, unsigned, unsigned, unsigned, int), kFramebuffer, kColor, kRectangle, texture, 0);
  int frames = 0;
  for (uint32_t k = 0; k < 10; k++) {
    clear(1, (float)k / 255, 0);
    GL(kFlush, (V));
    int right = 0;
    IOSurfaceLock(surface, 1, 0);
    for (int i = 0; i < n; i++) right += AT(i) == (0xffff0000u | k << 8);
    IOSurfaceUnlock(surface, 1, 0);
    frames += right == n;
  }
  check("the surface has what is drawn into it, ten times", frames == 10);
  GL(kBindFramebuffer, (V, unsigned, unsigned), kFramebuffer, 0);
  GL(kDeleteTextures, (V, int, const unsigned*), 1, &texture);
}

// ---- pbuffers and a program's own memory ---------------------------------------------------------------

struct pbuffer { uint64_t unknown; uint32_t number, target, internal, levels, width, height; };

static void of_a_pbuffer(void) {
  struct pbuffer flat = {0, 71, 0x0DE1 /*TEXTURE_2D*/, kRGBA8, 0, 32, 16}, cube = {0, 72, kCube, kRGBA8, 1, 16, 16};
  check("a pbuffer is drawn into", !attach(context, 0x5a, &flat, 0, 0));
  // The lower half red, the upper blue: a texture's first row is the picture's lowest.
  clear(0, 0, 1);
  GL(kEnable, (V, unsigned), 0x0C11 /*SCISSOR_TEST*/);
  GL(kScissor, (V, int, int, int, int), 0, 0, 32, 8);
  clear(1, 0, 0);
  GL(kDisable, (V, unsigned), 0x0C11);
  GL(kFlush, (V));
  unsigned texture[2];
  GL(kGenTextures, (V, int, unsigned*), 2, texture);
  GL(kBindTexture, (V, unsigned, unsigned), 0x0DE1, texture[0]);
  const uint32_t v[] = {71, 0x0DE1, kRGBA8, 32, 16, kBGRA, kPacked, 0};
  check("it is a texture", !set(context, 0x3e5, v));
  const uint32_t* got = texels(0x0DE1, texture[0], 0, 32, 16);
  check("the right way up", all(got, 32 * 8, 0xffff0000u) && all(got + 32 * 8, 32 * 8, 0xff0000ffu));

  int attached = 0;
  for (uint32_t face = 0; face < 6; face++)
    for (uint32_t level = 0; level < 2; level++) {
      attached += !attach(context, 0x5a, &cube, 0, level | face << 8);
      clear((float)face / 255, (float)level / 255, 1);
      GL(kFlush, (V));
    }
  check("a cube's faces and levels are drawn into", attached == 12);
  GL(kBindTexture, (V, unsigned, unsigned), kCube, texture[1]);
  GL(kTexParameter, (V, unsigned, unsigned, int), kCube, 0x813D /*TEXTURE_MAX_LEVEL*/, 1);  // whole with these two
  const uint32_t c[] = {72, kCube, kRGBA8, 16, 16, kBGRA, kPacked, 1};
  check("they are a cube map", !set(context, 0x3e5, c));
  int right = 0;
  for (uint32_t face = 0; face < 6; face++)
    for (uint32_t level = 0; level < 2; level++)
      right += all(texels(kFace + face, texture[1], (int)level, 16 >> level, 16 >> level), (16 >> level) * (16 >> level),
                   0xff0000ffu | face << 16 | level << 8);
  check("each its own picture", right == 12);
}

static void in_memory(void) {
  static uint32_t memory[24 * 10];
  struct { int32_t width, height, row; void* base; } to = {20, 10, 24 * 4, memory};
  memset(memory, 0x55, sizeof memory);
  check("a program's own memory is drawn into", !attach(context, 0x35, &to, 0, 0));
  clear(0, 1, 0);
  GL(kEnable, (V, unsigned), 0x0C11);
  GL(kScissor, (V, int, int, int, int), 0, 0, 20, 3);
  clear(1, 0, 0);
  GL(kDisable, (V, unsigned), 0x0C11);
  GL(kFlush, (V));
  int right = 0;
  for (int y = 0; y < 10; y++)
    for (int x = 0; x < 24; x++) right += memory[y * 24 + x] == (x >= 20 ? 0x55555555u : y >= 7 ? 0xffff0000u : 0xff00ff00u);
  check("its first row is the top, and nothing is past a row's end", right == 240);
  check("and it is let go", !attach(context, 0, NULL, 0, 0));
}

// Large pictures one after the other: the driver lets its copy of each go while the GPU still reads it.
static void large(void) {
  static uint32_t texel[1024 * 700];
  unsigned texture[8];
  int right = 0;
  GL(kGenTextures, (V, int, unsigned*), 8, texture);
  for (int k = 0; k < 8; k++) {
    for (int i = 0; i < 1024 * 700; i++) texel[i] = 0xff000000u | (uint32_t)(i * 7 + k);
    GL(kBindTexture, (V, unsigned, unsigned), 0x0DE1, texture[k]);
    GL(kTexParameter, (V, unsigned, unsigned, int), 0x0DE1, 0x2801 /*TEXTURE_MIN_FILTER*/, 0x2600);
    GL(kTexImage, (V, unsigned, int, int, int, int, int, unsigned, unsigned, const void*), 0x0DE1, 0, kRGBA8, 1024, 700, 0,
       kBGRA, kPacked, texel);
  }
  for (int k = 0; k < 8; k++) {
    const uint32_t* got = texels(0x0DE1, texture[k], 0, 1024, 700);
    int same = 0;
    for (int i = 0; i < 1024 * 700; i++) same += got[i] == (0xff000000u | (uint32_t)(i * 7 + k));
    right += same == 1024 * 700;
  }
  check("eight large pictures arrive whole", right == 8);
  GL(kDeleteTextures, (V, int, const unsigned*), 8, texture);
}

static void objects(void) {
#define ASK(place, args, ...) ((unsigned (*) args)table[place])(context, ##__VA_ARGS__)
  const unsigned shader = ASK(kCreateShader, (V, unsigned), 0x8B31 /*VERTEX_SHADER*/), program = ASK(kCreateProgram, (V));
  check("a shader and a program", (ASK(kIsShader, (V, unsigned), shader) & 255) && (ASK(kIsProgram, (V, unsigned), program) & 255));
  GL(kDeleteObject, (V, void*), (void*)(uintptr_t)shader);
  GL(kDeleteObject, (V, void*), (void*)(uintptr_t)program);
  check("one function deletes both", !(ASK(kIsShader, (V, unsigned), shader) & 255) && !(ASK(kIsProgram, (V, unsigned), program) & 255));
}

int main(int argc, char** argv) {
  void* engine = argc > 1 ? dlopen(argv[1], RTLD_NOW) : NULL;
  if (!engine) return printf("engine_test ENGINE: %s\n", argc > 1 ? dlerror() : "no engine named"), 1;
  int (*make)(void**, const void*, void*, void**, void**, uint32_t) =
      (int (*)(void**, const void*, void*, void**, void**, uint32_t))dlsym(engine, "gliCreateContext");
  int (*destroy)(void*) = (int (*)(void*))dlsym(engine, "gliDestroyContext");
  attach = (int (*)(void*, int, void*, int, uint32_t))dlsym(engine, "gliAttachDrawableWithOptions");
  set = (int (*)(void*, int, const void*))dlsym(engine, "gliSetInteger");
  static char format[256];
  for (int core = 0; core < 2; core++) {
    const int r = make(&context, format, NULL, table, saved, core ? 16 : 0);
    check(core ? "a core context" : "a legacy context", !r && context);
    if (r) return printf("%#x\n", r), 1;
    const char* (*string)(void*, unsigned) = (const char* (*)(void*, unsigned))table[kGetString];
    printf("%s | %s\n", string(context, 0x1F01), string(context, 0x1F02));
    // As Apple's: a program takes what a later version has out of the framework, which has it not.
    check("the version is Apple's", !strncmp(string(context, 0x1F02), core ? "4.1 " : "2.1 ", 4));
    if (!core) {
      const char* all = string(context, 0x1F03);
      check("extensions are listed", all && strstr(all, "GL_EXT_texture_filter_anisotropic"));
      check("but none whose functions are not there",
            all && !strstr(all, "GL_ARB_compute_shader") && !strstr(all, "GL_KHR_debug"));
    }
    GL(kGenFramebuffers, (V, int, unsigned*), 2, framebuffer);
    of_a_surface(100, 60);
    of_a_surface(1280, 720);
    of_a_pbuffer();
    in_memory();
    large();
    objects();
    check("no error", ((unsigned (*)(void*))table[kGetError])(context) == 0);
    check("the context goes", destroy(context) == 0);
  }
  if (!failures) printf("done\n");
  return failures != 0;
}
