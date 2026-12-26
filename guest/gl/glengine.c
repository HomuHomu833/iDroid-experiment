// SPDX-License-Identifier: GPL-3.0-or-later

// OpenGL of macOS on the phone's own GPU. OpenGL.framework takes its engines from its Resources: every
// GLEngine*.bundle there, asked through the gli* functions below, fills in the dispatch table
// (gliDispatch.h, which is public) that every OpenGL call of a program goes through. This one fills it
// with Mesa's radeonsi, which opens the phone's DRM node, so there is no Metal under it.
//
// Without radeonsi (another GPU, or another driver chosen in iDroid's settings: IDROID_GL_DRIVER names
// Mesa's libEGL, and is not set then) every call goes on to Apple's engine. Pixel formats and
// renderers are always Apple's: they say what a program may ask for.
//
// A context draws into a surface of Mesa's without a window. Where a frame is done it is copied into
// one of the two pictures the kernel keeps for the window's surface (kernel/gl_surface.cpp), and shown
// by the function OpenGL.framework gives its engines for that.
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOSurface/IOSurface.h>
#include <OpenGL/CGLRenderers.h>
#include <OpenGL/gl.h>
#include <OpenGL/gl3ext.h>
#include <OpenGL/gliContext.h>
#include <OpenGL/gliDispatch.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach/mach_time.h>
#include <os/lock.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define OUT __attribute__((visibility("default")))

// CGLError.h, by number: a bad attribute, context, drawable and allocation.
enum { kBadAttribute = 10000, kBadContext = 10004, kBadDrawable = 10005, kBadAlloc = 10016 };
enum { kSlots = 975 };  // entries of the dispatch table the framework copies

// ---- Apple's engine --------------------------------------------------------------------------------

static const char kApple[] =
    "/System/Library/Frameworks/OpenGL.framework/Versions/A/Resources/GLEngine.bundle/GLEngine";

static void* apple(const char* name) {
  static void* engine;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    engine = dlopen(kApple, RTLD_LAZY | RTLD_LOCAL);
  });
  return engine ? dlsym(engine, name) : NULL;
}
#define APPLE(ret, name, args, ...)                      \
  do {                                                   \
    static ret(*f) args;                                 \
    if (!f) f = (ret(*) args)apple(#name);               \
    return f ? f(__VA_ARGS__) : (ret)kBadAttribute;      \
  } while (0)

// ---- Mesa ------------------------------------------------------------------------------------------

typedef void *EGLDisplay, *EGLConfig, *EGLContext, *EGLSurface;
static struct {
  void* (*proc)(const char*);
  EGLDisplay (*display)(unsigned, void*, const intptr_t*);
  unsigned (*initialize)(EGLDisplay, int*, int*);
  unsigned (*bind)(unsigned);
  unsigned (*choose)(EGLDisplay, const int*, EGLConfig*, int, int*);
  EGLContext (*context)(EGLDisplay, EGLConfig, EGLContext, const int*);
  unsigned (*destroy)(EGLDisplay, EGLContext);
  EGLSurface (*pbuffer)(EGLDisplay, EGLConfig, const int*);
  unsigned (*destroy_surface)(EGLDisplay, EGLSurface);
  unsigned (*current)(EGLDisplay, EGLSurface, EGLSurface, EGLContext);
  int (*error)(void);
} egl;
static EGLDisplay g_display;
static void* g_table[kSlots];

// The functions of the table, each of which makes its context current and calls Mesa's: written by
// gen_dispatch.py from the SDK's headers.
struct gl;
static void use(struct gl* c);
static void swap(struct gl* c);
static long none(void) { return 0; }
#include "dispatch.inc"

static bool native(void) {
  static bool ok;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    // Apple's own programs are arm64e, for which Mesa is not built: theirs is Apple's engine. It is the
    // program that counts: dyld takes this file's arm64e half in an arm64 one too, its keys off.
    if ((_dyld_get_image_header(0)->cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) return;
    const char* path = getenv("IDROID_GL_DRIVER");
    void* lib = path && *path ? dlopen(path, RTLD_NOW | RTLD_LOCAL) : NULL;
    if (!lib) {
      if (path && *path) fprintf(stderr, "iDroid: no native OpenGL: %s\n", dlerror());
      return;
    }
    struct { const char* name; void** to; } want[] = {
        {"eglGetProcAddress", (void**)&egl.proc}, {"eglGetPlatformDisplay", (void**)&egl.display},
        {"eglInitialize", (void**)&egl.initialize}, {"eglBindAPI", (void**)&egl.bind},
        {"eglChooseConfig", (void**)&egl.choose}, {"eglCreateContext", (void**)&egl.context},
        {"eglDestroyContext", (void**)&egl.destroy}, {"eglCreatePbufferSurface", (void**)&egl.pbuffer},
        {"eglDestroySurface", (void**)&egl.destroy_surface}, {"eglMakeCurrent", (void**)&egl.current},
        {"eglGetError", (void**)&egl.error}};
    for (size_t i = 0; i < sizeof want / sizeof *want; i++)
      if (!(*want[i].to = dlsym(lib, want[i].name))) return;
    g_display = egl.display(0x31DD /*EGL_PLATFORM_SURFACELESS_MESA*/, NULL, NULL);
    if (!g_display || !egl.initialize(g_display, NULL, NULL)) {
      fprintf(stderr, "iDroid: no native OpenGL on this GPU (%#x)\n", egl.error());
      return;
    }
    for (int i = 0; i < kSlots; i++) g_table[i] = (void*)none;
    fill(g_table);
    ok = true;
  });
  return ok;
}

// ---- contexts --------------------------------------------------------------------------------------

// The start of the record a format is, as OpenGL.framework reads it for CGLDescribePixelFormat.
struct format {
  struct format* next;
  uint32_t renderer, flags, buffers, colour, accum, depth, stencil;
  int16_t aux, unknown, sample_buffers, samples;
};
_Static_assert(offsetof(struct format, samples) == 0x2a, "the framework reads it there");

struct gl {
  EGLContext context;
  EGLSurface surface;
  EGLConfig config;
  int width, height;
  // The window's surface: a connection, window and surface number, which is also the kernel's.
  uint32_t window[3];
  io_connect_t drawable;
  uint32_t next;  // which of the two pictures is drawn into
  int interval, parameters[32][2], n;
  uint64_t shown;  // when the last frame was
};
static _Thread_local struct gl* t_current;

// OpenGL.framework's own: a frame shown (connection, window, surface, rectangle, height, options,
// picture), and a window's surface opened for a GPU, which may change its number (connection, window,
// surface, mode, the GPU's service). The GPUs' services, of which this uses the first.
static int (*g_flush)(uint32_t, uint32_t, uint32_t, const void*, uint32_t, uint32_t, uint32_t);
static int (*g_bind)(uint32_t, uint32_t, uint32_t*, uint32_t, io_service_t);
static io_service_t g_service;

// IDROID_GL_LOG=1 says what becomes of windows.
#define LOG(...)                                                  \
  do {                                                            \
    if (getenv("IDROID_GL_LOG")) fprintf(stderr, "iDroid GL: " __VA_ARGS__); \
  } while (0)

static void use(struct gl* c) {
  if (t_current == c) return;
  egl.bind(0x30A2 /*EGL_OPENGL_API*/);
  if (!egl.current(g_display, c->surface, c->surface, c->context))
    fprintf(stderr, "iDroid: an OpenGL context cannot be used (%#x)\n", egl.error());
  t_current = c;
}

static bool resize(struct gl* c, int width, int height) {
  if (c->surface && c->width == width && c->height == height) return true;
  const int size[] = {0x3057 /*EGL_WIDTH*/, width, 0x3056 /*EGL_HEIGHT*/, height, 0x3038};
  EGLSurface made = egl.pbuffer(g_display, c->config, size), old = c->surface;
  if (!made) return false;
  c->surface = made, c->width = width, c->height = height;
  t_current = NULL;
  use(c);
  if (old) egl.destroy_surface(g_display, old);
  return true;
}

// CGLRenderers.h's bit for a number of bits a pixel (kCGL0Bit and on), the largest asked for.
static int bits(uint32_t mask) {
  static const uint8_t size[] = {0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32};
  int most = 0;
  for (int i = 0; i < 13; i++)
    if (mask >> i & 1) most = size[i];
  return most;
}

static struct gl* create(const struct format* f, struct gl* shared, uint32_t flags) {
  struct gl* c = calloc(1, sizeof *c);
  if (!c) return NULL;
  egl.bind(0x30A2);
  int found = 0;
  const int depth = bits(f->depth);
  for (int samples = f->sample_buffers > 0 ? f->samples : 0; !found; samples = 0) {
    const int want[] = {0x3033 /*SURFACE_TYPE*/, 1 /*PBUFFER*/, 0x3040 /*RENDERABLE_TYPE*/, 8 /*OPENGL*/,
                        0x3024, 8, 0x3023, 8, 0x3022, 8, 0x3021, 8,  // red, green, blue, alpha
                        0x3025, depth > 24 ? 24 : depth, 0x3026, bits(f->stencil), 0x3031, samples, 0x3038};
    if (!egl.choose(g_display, want, &c->config, 1, &found)) found = 0;
    if (!samples) break;
  }
  // The profile: 8 asks for 3.2 and 16 for 4.1, each of which is the newest core one there is.
  const int core[] = {0x3098, flags & 16 ? 4 : 3, 0x30FB, flags & 16 ? 1 : 2, 0x30FD, 1, 0x3038}, legacy[] = {0x3038};
  if (found)
    c->context = egl.context(g_display, c->config, shared ? shared->context : NULL, flags & 24 ? core : legacy);
  if (!c->context || !resize(c, 1, 1)) {
    if (c->context) egl.destroy(g_display, c->context);
    free(c);
    return NULL;
  }
  c->interval = 0;
  return c;
}

// ---- windows ---------------------------------------------------------------------------------------

// IOGPUGLDrawableClientSetSurfaceData and IOGPUGLDrawableClientGetConfigStatus, as the kernel has them.
struct set_surface {
  uint64_t mode;
  uint32_t surface, colour_depth, face, level, is_volatile, fixed_source, scale_options, width, height, pad;
};
struct config {
  uint64_t mode;
  uint32_t width, height, surface_width, surface_height, rest[4];
};

static int attach(struct gl* c, uint32_t* window) {
  if (!window) {
    if (c->drawable) IOServiceClose(c->drawable);
    c->drawable = 0;
    memset(c->window, 0, sizeof c->window);
    return resize(c, 1, 1) ? 0 : kBadAlloc;
  }
  if (!c->drawable) {
    if (!g_service) g_service = IOServiceGetMatchingService(0, IOServiceMatching("IOAccelerator"));
    const int r = g_service ? IOServiceOpen(g_service, mach_task_self(), 7, &c->drawable) : kIOReturnNoDevice;
    if (r) {
      LOG("no drawable of service %#x: %#x\n", g_service, r);
      return c->drawable = 0, kBadDrawable;
    }
  }
  // Windowed (0x20), 32 bits a pixel (4), opened by a drawable (0x4000).
  int r = g_bind ? g_bind(window[0], window[1], &window[2], 0x4024, g_service) : 0;
  const struct set_surface set = {.mode = 0xc00, .surface = window[2], .colour_depth = 0xffffffff};
  struct config is = {0};
  size_t size = sizeof is;
  const int bound = r;
  if (!r) r = IOConnectCallStructMethod(c->drawable, 1, &set, sizeof set, &is, &size);
  LOG("window %u, surface %#x: bind %#x, attach %#x, %ux%u\n", window[1], window[2], bound, r, is.width, is.height);
  if (r) return kBadDrawable;
  memcpy(c->window, window, sizeof c->window);
  return resize(c, (int)is.width, (int)is.height) ? 0 : kBadAlloc;
}

// Waits so that frames are `interval` refreshes of the display apart, whose rate ikernel tells every
// program for Core Animation (kernel/main.cpp, --refresh).
// shortcut: a clock of its own, not the display's beat; follow CVDisplayLink if frames judder.
static void pace(struct gl* c) {
  static uint64_t refresh;
  if (c->interval <= 0) return;
  if (!refresh) {
    const char* rate = getenv("CA_HEARTBEAT_RATE");
    const int hz = rate ? atoi(rate) : 0;
    refresh = 1000000000ull / (hz >= 10 ? (unsigned)hz : 60);
  }
  const uint64_t step = refresh * (unsigned)c->interval, now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
  if (c->shown + step > now && c->shown <= now) {
    const uint64_t left = c->shown + step - now;
    nanosleep(&(struct timespec){(time_t)(left / 1000000000), (long)(left % 1000000000)}, NULL);
    c->shown += step;
  } else {
    c->shown = now;
  }
}

// shortcut: the frame goes through memory (glReadPixels into the IOSurface); draw into its memory as an
// imported buffer when that costs too much.
static void copy(struct gl* c, IOSurfaceRef to) {
  static void (*geti)(GLenum, GLint*), (*store)(GLenum, GLint), (*bind)(GLenum, GLuint), (*buffer)(GLenum, GLuint),
      (*from)(GLenum), (*read)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*);
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    geti = egl.proc("glGetIntegerv"), store = egl.proc("glPixelStorei"), bind = egl.proc("glBindFramebuffer");
    buffer = egl.proc("glBindBuffer"), from = egl.proc("glReadBuffer"), read = egl.proc("glReadPixels");
  });
  GLenum format = GL_BGRA, type = GL_UNSIGNED_INT_8_8_8_8_REV;
  int size = 4;
  switch (IOSurfaceGetPixelFormat(to)) {
    case 'BGRA': break;
    case 'l10r': type = GL_UNSIGNED_INT_2_10_10_10_REV; break;
    case 'RGhA': format = GL_RGBA, type = GL_HALF_FLOAT, size = 8; break;
    default: return;
  }
  static const GLenum kStore[] = {GL_PACK_ALIGNMENT, GL_PACK_ROW_LENGTH, GL_PACK_SKIP_ROWS, GL_PACK_SKIP_PIXELS,
                                  GL_PACK_SWAP_BYTES, 0x8758 /*GL_PACK_INVERT_MESA*/};
  GLint was[6], framebuffer, pack, source;
  for (int i = 0; i < 6; i++) geti(kStore[i], &was[i]);
  geti(GL_READ_FRAMEBUFFER_BINDING, &framebuffer), geti(GL_PIXEL_PACK_BUFFER_BINDING, &pack);
  if (framebuffer) bind(GL_READ_FRAMEBUFFER, 0);
  if (pack) buffer(GL_PIXEL_PACK_BUFFER, 0);
  geti(GL_READ_BUFFER, &source), from(GL_BACK);
  const GLint is[] = {4, (GLint)IOSurfaceGetBytesPerRow(to) / size, 0, 0, 0, 1};
  for (int i = 0; i < 6; i++) store(kStore[i], is[i]);
  IOSurfaceLock(to, 0, NULL);
  const int width = (int)IOSurfaceGetWidth(to), height = (int)IOSurfaceGetHeight(to);
  read(0, 0, width < c->width ? width : c->width, height < c->height ? height : c->height, format, type,
       IOSurfaceGetBaseAddress(to));
  IOSurfaceUnlock(to, 0, NULL);
  for (int i = 0; i < 6; i++) store(kStore[i], was[i]);
  from((GLenum)source);
  if (pack) buffer(GL_PIXEL_PACK_BUFFER, (GLuint)pack);
  if (framebuffer) bind(GL_READ_FRAMEBUFFER, (GLuint)framebuffer);
}

static void swap(struct gl* c) {
  use(c);
  if (!c->drawable) return;
  uint64_t index = c->next, port = 0;
  uint32_t one = 1;
  const int r = IOConnectCallScalarMethod(c->drawable, 5, &index, 1, &port, &one);
  if (r) {
    LOG("no picture %u to draw into: %#x\n", c->next, r);
    return;
  }
  IOSurfaceRef to = IOSurfaceLookupFromMachPort((mach_port_t)port);
  mach_port_deallocate(mach_task_self(), (mach_port_t)port);
  if (!to) return;
  copy(c, to);
  CFRelease(to);
  pace(c);
  const int shown = g_flush ? g_flush(c->window[0], c->window[1], c->window[2], NULL, 0, 0, c->next) : 0;
  if (shown) LOG("picture %u is not shown: %#x\n", c->next, shown);
  c->next ^= 1;
}

// ---- what OpenGL.framework calls -------------------------------------------------------------------

OUT void gliInitializeLibrary(const io_service_t* gpus, const void* b, uint32_t n, void* flush, void* bind, void* e,
                              uint32_t flags) {
  g_flush = (int (*)(uint32_t, uint32_t, uint32_t, const void*, uint32_t, uint32_t, uint32_t))flush;
  g_bind = (int (*)(uint32_t, uint32_t, uint32_t*, uint32_t, io_service_t))bind;
  if (gpus && n) g_service = gpus[0];
  void (*f)(const void*, const void*, uint32_t, void*, void*, void*, uint32_t) = apple("gliInitializeLibrary");
  if (f) f(gpus, b, n, flush, bind, e, flags);
}
OUT void gliTerminateLibrary(void) {
  void (*f)(void) = apple("gliTerminateLibrary");
  if (f) f();
}
OUT int gliGetVersion(int* major, int* minor, int* engine) { APPLE(int, gliGetVersion, (int*, int*, int*), major, minor, engine); }

OUT int gliChoosePixelFormat(void** out, const int* attributes) {
  APPLE(int, gliChoosePixelFormat, (void**, const int*), out, attributes);
}
OUT int gliDestroyPixelFormat(void* format) { APPLE(int, gliDestroyPixelFormat, (void*), format); }
OUT int gliQueryRendererInfo(void** out, uint32_t displays) {
  APPLE(int, gliQueryRendererInfo, (void**, uint32_t), out, displays);
}
OUT int gliDestroyRendererInfo(void* info) { APPLE(int, gliDestroyRendererInfo, (void*), info); }

OUT int gliCreateContext(void** out, const struct format* format, void* shared, void** table, void** saved, uint32_t flags) {
  if (!native())
    APPLE(int, gliCreateContext, (void**, const void*, void*, void**, void**, uint32_t), out, format, shared, table, saved, flags);
  struct gl* before = t_current;
  struct gl* c = create(format, shared, flags);
  if (before) use(before);
  if (!c) return kBadAlloc;
  // The framework copies `saved` over the context's own.
  memcpy(table, g_table, sizeof g_table);
  memcpy(saved, g_table, sizeof g_table);
  *out = c;
  return 0;
}
OUT int gliCreateContextWithShared(void** out, const void* a, void* b, void** c, void** d, uint32_t e, void* f) {
  if (native()) return kBadAttribute;  // by a share group of CGL's of another engine
  APPLE(int, gliCreateContextWithShared, (void**, const void*, void*, void**, void**, uint32_t, void*), out, a, b, c, d, e, f);
}
OUT int gliDestroyContext(struct gl* c) {
  if (!native()) APPLE(int, gliDestroyContext, (void*), c);
  if (!c) return kBadContext;
  if (t_current == c) egl.current(g_display, NULL, NULL, NULL), t_current = NULL;
  if (c->drawable) IOServiceClose(c->drawable);
  egl.destroy(g_display, c->context);
  if (c->surface) egl.destroy_surface(g_display, c->surface);
  free(c);
  return 0;
}

OUT int gliAttachDrawableWithOptions(struct gl* c, int type, void* what, int screen, uint32_t options) {
  if (!native()) APPLE(int, gliAttachDrawableWithOptions, (void*, int, const void*, int, uint32_t), c, type, what, screen, options);
  if (!c) return kBadContext;
  // shortcut: windows alone (0x50, kCGLPFAWindow); draw into a program's memory (0x35) and pbuffers
  // (0x5a) when one asks.
  if (type && type != 0x50) {
    LOG("a drawable of kind %#x is not supported\n", type);
    return kBadDrawable;
  }
  return attach(c, type ? what : NULL);
}
OUT int gliAttachDrawable(struct gl* c, int type, void* what, int screen) {
  return gliAttachDrawableWithOptions(c, type, what, screen, 0);
}

// CGLTexImageIOSurface2D: the surface's id, then its own arguments but the surface.
// shortcut: the picture is copied once, at the call; import the surface's memory for one that changes.
static int texture(struct gl* c, const uint32_t* v) {
  use(c);
  IOSurfaceRef from = IOSurfaceLookup(v[0]);
  if (!from) return kBadAttribute;
  void (*store)(GLenum, GLint) = egl.proc("glPixelStorei");
  void (*geti)(GLenum, GLint*) = egl.proc("glGetIntegerv");
  void (*image)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*) = egl.proc("glTexImage2D");
  const uint32_t plane = v[7], size = (uint32_t)IOSurfaceGetBytesPerElementOfPlane(from, plane);
  GLint was;
  geti(GL_UNPACK_ROW_LENGTH, &was);
  store(GL_UNPACK_ROW_LENGTH, size ? (GLint)(IOSurfaceGetBytesPerRowOfPlane(from, plane) / size) : 0);
  IOSurfaceLock(from, kIOSurfaceLockReadOnly, NULL);
  image(v[1], 0, (GLint)v[2], (GLsizei)v[3], (GLsizei)v[4], 0, v[5], v[6], IOSurfaceGetBaseAddressOfPlane(from, plane));
  IOSurfaceUnlock(from, kIOSurfaceLockReadOnly, NULL);
  store(GL_UNPACK_ROW_LENGTH, was);
  CFRelease(from);
  return 0;
}

OUT int gliSetInteger(struct gl* c, int name, const int* value) {
  if (!native()) APPLE(int, gliSetInteger, (void*, int, const int*), c, name, value);
  if (!c || !value) return kBadContext;
  if (name == 0x38e) return texture(c, (const uint32_t*)value);
  if (name == 222) c->interval = *value;  // kCGLCPSwapInterval
  for (int i = 0; i < c->n; i++)
    if (c->parameters[i][0] == name) return c->parameters[i][1] = *value, 0;
  if (c->n < 32) c->parameters[c->n][0] = name, c->parameters[c->n++][1] = *value;
  return 0;
}
OUT int gliGetInteger(struct gl* c, int name, int* value) {
  if (!native()) APPLE(int, gliGetInteger, (void*, int, int*), c, name, value);
  if (!c || !value) return kBadContext;
  *value = name == 310 || name == 311 ? 1  // the GPU does vertices, and fragments
         : name == 314 ? c->drawable != 0  // kCGLCPHasDrawable
                       : 0;
  for (int i = 0; i < c->n; i++)
    if (c->parameters[i][0] == name) *value = c->parameters[i][1];
  return 0;
}

// Attributes are of Apple's own engine, and its accounts of memory too: a context here has none.
OUT int gliGetAttribute(void* c, int name, void* value) {
  if (!native()) APPLE(int, gliGetAttribute, (void*, int, void*), c, name, value);
  return kBadAttribute;
}
OUT int gliSetAttribute(void* c, int name, const void* value) {
  if (!native()) APPLE(int, gliSetAttribute, (void*, int, const void*), c, name, value);
  return kBadAttribute;
}
OUT int gliCopyAttributes(void* from, void* to, uint32_t mask) {
  if (!native()) APPLE(int, gliCopyAttributes, (void*, void*, uint32_t), from, to, mask);
  return kBadAttribute;
}
OUT int gliGetMemoryAnnotationList(void* a, void* b) {
  if (!native()) APPLE(int, gliGetMemoryAnnotationList, (void*, void*), a, b);
  return kBadAttribute;
}
