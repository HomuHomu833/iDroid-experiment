// SPDX-License-Identifier: GPL-3.0-or-later
// macOS: CGL finds an accelerated renderer (IOGLBundleName) and draws with it. Needs a GPU, and
// a logged-in macOS (its Terminal) for the drawing: CGL has no pixel format without a display.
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

typedef struct { double x, y, w, h; } Rect;

// A window of its own, shown for 5 seconds: magenta where the drawing reaches the screen.
static void in_a_window(void* gl, void* context) {
  void* cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_NOW);
#define FROM(lib, name, ...) int (*name)(__VA_ARGS__) = (int (*)(__VA_ARGS__))dlsym(lib, #name)
  FROM(cg, CGSMainConnectionID, void);
  FROM(cg, CGSNewRegionWithRect, const Rect*, void**);
  FROM(cg, CGSNewWindow, int, int, float, float, void*, int*);
  FROM(cg, CGSOrderWindow, int, int, int, int);
  FROM(cg, CGSAddSurface, int, int, int*);
  FROM(cg, CGSSetSurfaceBounds, int, int, int, Rect);
  FROM(cg, CGSOrderSurface, int, int, int, int, int);
  FROM(gl, CGLSetSurface, void*, int, int, int);
  FROM(gl, CGLFlushDrawable, void*);
  FROM(gl, glBindFramebufferEXT, unsigned, unsigned);
  FROM(gl, glClearColor, float, float, float, float);
  FROM(gl, glClear, unsigned);
  FROM(gl, glReadPixels, int, int, int, int, unsigned, unsigned, void*);
  FROM(gl, sleep, unsigned);
  const Rect r = {0, 0, 300, 200};
  const int cid = CGSMainConnectionID();
  int window = 0, surface = 0;
  void* region = 0;
  CGSNewRegionWithRect(&r, &region);
  check("a window", CGSNewWindow(cid, 2, 100, 100, region, &window) == 0 && CGSAddSurface(cid, window, &surface) == 0 &&
                        CGSSetSurfaceBounds(cid, window, surface, r) == 0 &&
                        CGSOrderSurface(cid, window, surface, 1, 0) == 0 && CGSOrderWindow(cid, window, 1, 0) == 0);
  const int e = CGLSetSurface(context, cid, window, surface);
  printf("CGLSetSurface: %d\n", e);
  check("the context takes the window's surface", e == 0);
  glBindFramebufferEXT(0x8D40, 0);
  uint8_t px[4] = {0};
  for (int i = 0; i < 5; i++) {
    glClearColor(1, 0, 1, 1);
    glClear(0x4000);
    glReadPixels(8, 8, 1, 1, 0x1908, 0x1401, px);
    if (CGLFlushDrawable(context)) check("a frame is shown", 0);
    sleep(1);
  }
  check("the window's pixels are drawn", px[0] == 255 && px[1] == 0 && px[2] == 255);
}

// A texture made of an IOSurface: its pixels, what it has after they change, and what is drawn into it.
static void of_a_surface(void* gl, void* context) {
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
  FROM(gl, CGLTexImageIOSurface2D, void*, unsigned, unsigned, int, int, unsigned, unsigned, void*, unsigned);
  FROM(gl, glGenTextures, int, unsigned*);
  FROM(gl, glBindTexture, unsigned, unsigned);
  FROM(gl, glGenFramebuffersEXT, int, unsigned*);
  FROM(gl, glBindFramebufferEXT, unsigned, unsigned);
  FROM(gl, glFramebufferTexture2DEXT, unsigned, unsigned, unsigned, unsigned, int);
  FROM(gl, glClearColor, float, float, float, float);
  FROM(gl, glClear, unsigned);
  FROM(gl, glFlush, void);
  FROM(gl, glReadPixels, int, int, int, int, unsigned, unsigned, void*);
  enum { kWide = 100, kHigh = 60, kRectangle = 0x84F5, kFramebuffer = 0x8D40, kReadFramebuffer = 0x8CA8 };
  static const char* const names[] = {"kIOSurfaceWidth", "kIOSurfaceHeight", "kIOSurfaceBytesPerElement",
                                      "kIOSurfacePixelFormat"};
  const int values[] = {kWide, kHigh, 4, 'BGRA'};
  void* asked = CFDictionaryCreateMutable(0, 0, dlsym(ios, "kCFTypeDictionaryKeyCallBacks"),
                                          dlsym(ios, "kCFTypeDictionaryValueCallBacks"));
  for (int i = 0; i < 4; i++)
    CFDictionarySetValue(asked, *(const void**)dlsym(ios, names[i]), CFNumberCreate(0, 3 /*kCFNumberSInt32Type*/, &values[i]));
  void* surface = IOSurfaceCreate(asked);
  if (!surface) return check("a surface", 0);
  uint8_t* base = IOSurfaceGetBaseAddress(surface);
  const size_t row = IOSurfaceGetBytesPerRow(surface);
  static uint32_t got[kWide * kHigh];
  unsigned texture = 0, fbo[2];
  glGenTextures(1, &texture);
  glGenFramebuffersEXT(2, fbo);
  for (int round = 0; round < 2; round++) {
    IOSurfaceLock(surface, 0, 0);
    for (int i = 0; i < kWide * kHigh; i++)
      *(uint32_t*)(base + i / kWide * row + i % kWide * 4) = 0xff000000u | i % kWide << 16 | i / kWide << 8 | round;
    IOSurfaceUnlock(surface, 0, 0);
    glBindTexture(kRectangle, texture);
    if (!round)
      check("a surface's texture", !CGLTexImageIOSurface2D(context, kRectangle, 0x8058, kWide, kHigh, 0x80E1 /*GL_BGRA*/,
                                                           0x8367 /*UNSIGNED_INT_8_8_8_8_REV*/, surface, 0));
    glBindFramebufferEXT(kReadFramebuffer, fbo[0]);
    glFramebufferTexture2DEXT(kReadFramebuffer, 0x8CE0, kRectangle, texture, 0);
    glReadPixels(0, 0, kWide, kHigh, 0x80E1, 0x8367, got);
    int right = 0;
    for (int i = 0; i < kWide * kHigh; i++) right += got[i] == (0xff000000u | i % kWide << 16 | i / kWide << 8 | round);
    check(round ? "it follows the surface" : "every pixel of it", right == kWide * kHigh);
  }
  glBindFramebufferEXT(kFramebuffer, fbo[1]);
  glFramebufferTexture2DEXT(kFramebuffer, 0x8CE0, kRectangle, texture, 0);
  glClearColor(1, 0.2f, 0, 1);
  glClear(0x4000);
  glFlush();
  IOSurfaceLock(surface, 1 /*kIOSurfaceLockReadOnly*/, 0);
  int right = 0;
  for (int i = 0; i < kWide * kHigh; i++) right += *(uint32_t*)(base + i / kWide * row + i % kWide * 4) == 0xffff3300u;
  IOSurfaceUnlock(surface, 1, 0);
  check("the surface has what is drawn into it", right == kWide * kHigh);
}

int main(void) {
  void* gl = dlopen("/System/Library/Frameworks/OpenGL.framework/OpenGL", RTLD_NOW);
  if (!gl) return printf("no OpenGL.framework: not macOS\ndone\n"), 0;
#define FN(type, name, ...) type (*name)(__VA_ARGS__) = (type (*)(__VA_ARGS__))dlsym(gl, #name)
  FN(int, CGLQueryRendererInfo, unsigned, void**, int*);
  FN(int, CGLDescribeRenderer, void*, int, int, int*);
  FN(int, CGLChoosePixelFormat, const int*, void**, int*);
  FN(int, CGLCreateContext, void*, void*, void**);
  FN(int, CGLSetCurrentContext, void*);
  FN(const char*, CGLErrorString, int);
  FN(const char*, glGetString, unsigned);
  FN(void, glGenTextures, int, unsigned*);
  FN(void, glBindTexture, unsigned, unsigned);
  FN(void, glTexImage2D, unsigned, int, int, int, int, int, unsigned, unsigned, const void*);
  FN(void, glGenFramebuffersEXT, int, unsigned*);
  FN(void, glBindFramebufferEXT, unsigned, unsigned);
  FN(void, glFramebufferTexture2DEXT, unsigned, unsigned, unsigned, unsigned, int);
  FN(unsigned, glCheckFramebufferStatusEXT, unsigned);
  FN(void, glClearColor, float, float, float, float);
  FN(void, glClear, unsigned);
  FN(void, glReadPixels, int, int, int, int, unsigned, unsigned, void*);
  FN(unsigned, glGetError, void);

  int attrs[] = {73 /*kCGLPFAAccelerated*/, 8 /*kCGLPFAColorSize*/, 24, 0}, count = 0;
  void *format = 0, *context = 0;
  void* info = 0;
  int renderers = 0, accelerated = 0, major = 0;
  int e = CGLQueryRendererInfo(0xffffffff, &info, &renderers);
  printf("CGLQueryRendererInfo: %s, %d renderers\n", CGLErrorString(e), renderers);
  for (int i = 0; !e && i < renderers && !accelerated; i++) {
    CGLDescribeRenderer(info, i, 73 /*kCGLRPAccelerated*/, &accelerated);
    CGLDescribeRenderer(info, i, 133 /*kCGLRPMajorGLVersion*/, &major);
  }
  check("an accelerated renderer, of OpenGL 4", accelerated && major == 4);
  e = CGLChoosePixelFormat(attrs, &format, &count);
  printf("CGLChoosePixelFormat: %s, %d screens\n", CGLErrorString(e), count);
  if (e == 10017 /*kCGLBadConnection*/) {
    printf("no display: the drawing is not checked\n");
    if (!failures) printf("done\n");
    return failures != 0;
  }
  check("an accelerated pixel format", !e && format && count > 0);
  if (!format) return 1;
  e = CGLCreateContext(format, 0, &context);
  printf("CGLCreateContext: %s\n", CGLErrorString(e));
  check("a context", !e && context && !CGLSetCurrentContext(context));
  if (!context) return 1;
  const char* name = glGetString(0x1F01);  // GL_RENDERER
  printf("%s | %s\n", name ? name : "(null)", glGetString(0x1F02) /*GL_VERSION*/);
  check("the renderer is not Apple's software one", name && !strstr(name, "Software"));

  unsigned texture = 0, fbo = 0;
  glGenTextures(1, &texture);
  glBindTexture(0x0DE1, texture);
  glTexImage2D(0x0DE1, 0, 0x8058 /*GL_RGBA8*/, 16, 16, 0, 0x1908 /*GL_RGBA*/, 0x1401, 0);
  glGenFramebuffersEXT(1, &fbo);
  glBindFramebufferEXT(0x8D40, fbo);
  glFramebufferTexture2DEXT(0x8D40, 0x8CE0, 0x0DE1, texture, 0);
  check("a framebuffer", glCheckFramebufferStatusEXT(0x8D40) == 0x8CD5);
  glClearColor(1, 0, 1, 1);
  glClear(0x4000);
  uint8_t px[4] = {0};
  glReadPixels(8, 8, 1, 1, 0x1908, 0x1401, px);
  printf("pixel %u %u %u %u, error %#x\n", px[0], px[1], px[2], px[3], glGetError());
  check("a clear reaches the pixels", px[0] == 255 && px[1] == 0 && px[2] == 255 && px[3] == 255);
  of_a_surface(gl, context);
  in_a_window(gl, context);
  if (!failures) printf("done\n");
  return failures != 0;
}
