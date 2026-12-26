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
#include <mach/mach_time.h>
#include <ptrauth.h>
#include <time.h>

static const char kApple[] =
    "/System/Library/Frameworks/OpenGL.framework/Versions/A/Resources/GLEngine.bundle/GLEngine";
enum { kSlots = 975 };  // entries of the dispatch table the framework copies
struct gl;
static void swap(struct gl* c);
static const GLubyte* string(struct gl* c, GLenum name);
static const GLubyte* string_at(struct gl* c, GLenum name, GLuint index);
static void integers(struct gl* c, GLenum name, GLint* value);
#include "engine.h"

// ---- contexts --------------------------------------------------------------------------------------

// The start of the record a format is, as OpenGL.framework reads it for CGLDescribePixelFormat.
struct format {
  struct format* next;
  uint32_t renderer, flags, buffers, colour, accum, depth, stencil;
  int16_t aux, unknown, sample_buffers, samples;
};
_Static_assert(offsetof(struct format, samples) == 0x2a, "the framework reads it there");

// CGLSetOffScreen's: a program's own memory, whose first row is the picture's top.
struct memory { int32_t width, height, row; void* base; };
struct gl {
  EGLContext context, reader;
  EGLSurface surface;
  EGLConfig config;
  const void* group;   // contexts that share objects have one name
  struct gl* next;     // of all contexts
  struct pins pins;
  struct offered offered;
  GLuint framebuffer;  // the reader's
  bool drew;           // since the last flush, or into the framebuffer in use
  int width, height;
  // The window's surface: a connection, window and surface number, which is also the kernel's.
  uint32_t window[3];
  io_connect_t drawable;
  uint32_t pbuffer, pbuffer_options;  // the number of the one it draws into or 0, its level and face
  struct memory memory;               // or the program's own, where it has a base
  uint32_t picture;  // which of the two is drawn into
  int interval, parameters[32][2], n;
  uint64_t shown;  // when the last frame was
  dispatch_queue_t shower;    // which shows the frames,
  dispatch_semaphore_t room;  // and for how many more there is room
  IOSurfaceRef front;  // and its picture
  // AppKit's, called after each frame (its parameter 0x320): the connection, window and surface, the part that
  // changed or NULL, and whether to wait for the window. It copies the frame to the window's layer.
  void (*after)(uint32_t, uint32_t, uint32_t, const int*, bool);
};
static _Thread_local struct gl* t_current;
static struct gl* g_all;
static os_unfair_lock g_lock = OS_UNFAIR_LOCK_INIT;

// OpenGL.framework's own: a frame shown (connection, window, surface, rectangle, height, options,
// picture), and a window's surface opened for a GPU, which may change its number (connection, window,
// surface, mode, the GPU's service). The GPUs' services, of which this uses the first.
static int (*g_flush)(uint32_t, uint32_t, uint32_t, const void*, uint32_t, uint32_t, uint32_t);
static int (*g_bind)(uint32_t, uint32_t, uint32_t*, uint32_t, io_service_t);
static io_service_t g_service;

static void use(struct gl* c) {
  if (t_current == c) return;
  egl.bind(0x30A2 /*EGL_OPENGL_API*/);
  if (!egl.current(g_display, c->surface, c->surface, c->context))
    fprintf(stderr, "iDroid: an OpenGL context cannot be used (%#x)\n", egl.error());
  t_current = c;
}

#include "surface.h"

static IOSurfaceRef front(uint32_t window) {
  IOSurfaceRef is = NULL;
  os_unfair_lock_lock(&g_lock);
  for (struct gl* c = g_all; c && !is; c = c->next)
    if (c->window[2] == window && c->front) is = (IOSurfaceRef)CFRetain(c->front);
  os_unfair_lock_unlock(&g_lock);
  return is;
}
// The context's picture, or that of the one that draws into a window now, which may have gone.
static void set_front(struct gl* c, uint32_t window, IOSurfaceRef to) {
  os_unfair_lock_lock(&g_lock);
  if (!c)
    for (c = g_all; c && c->window[2] != window;) c = c->next;
  IOSurfaceRef before = c ? c->front : to;
  if (c) c->front = to;
  os_unfair_lock_unlock(&g_lock);
  if (before) CFRelease(before);
}

static void image(struct gl* c, GLenum target, GLint level, GLint internal, GLsizei width, GLsizei height,
                  GLint border, GLenum format, GLenum type, const void* pixels) {
  use(c);
  if (!level) image_given(c, target);
  REAL(void, glTexImage2D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*), target, level,
       internal, width, height, border, format, type, pixels);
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

static const char* const kExtensions[] = {NULL};  // none of its own
enum { kAdded = 0 };
#include "offered.h"
static void integers(struct gl* c, GLenum name, GLint* value) {
  use(c);
  if (!offered_integer(c, name, value)) REAL(void, glGetIntegerv, (GLenum, GLint*), name, value);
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
  c->offered.version = flags & 24 ? 41 : 21;
  if (c->context) c->reader = egl.context(g_display, c->config, c->context, legacy);
  if (!c->reader || !resize(c, 1, 1)) {
    if (c->reader) egl.destroy(g_display, c->reader);
    if (c->context) egl.destroy(g_display, c->context);
    free(c);
    return NULL;
  }
  static uintptr_t groups;
  os_unfair_lock_lock(&g_lock);
  c->group = shared ? shared->group : (const void*)++groups;
  c->next = g_all, g_all = c;
  os_unfair_lock_unlock(&g_lock);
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
  unpin(c);
  set_front(c, 0, NULL);
  c->pbuffer = 0, c->memory.base = NULL;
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
  // Windowed (0x20), 32 bits a pixel (4), opened by a drawable (0x4000), and 0xc00, by which AppKit knows that the
  // surface is a GPU's (SLSGetSurfaceBinding) and copies its frames to the window's layer.
  int r = g_bind ? g_bind(window[0], window[1], &window[2], 0x4c24, g_service) : 0;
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

// ---- pbuffers --------------------------------------------------------------------------------------

// What OpenGL.framework keeps of one, as far as it matters here, and its CGLTexImagePBuffer's arguments.
struct pbuffer { uint64_t unknown; uint32_t number, target, internal, levels, width, height; };
struct pbuffer_image { uint32_t number, target, internal, width, height, format, type, levels; };
_Static_assert(offsetof(struct memory, base) == 16, "the framework has it there");

// The pictures drawn into pbuffers, for a texture of any context: a program's own memory, as it need not
// share objects with the context that draws. A picture is a face's and a level's.
struct picture { struct picture* next; uint32_t number, options, width, height; uint32_t pixels[]; };
static struct picture* g_pictures;
static os_unfair_lock g_pictures_lock = OS_UNFAIR_LOCK_INIT;
enum { kPictures = 64 };  // the oldest go: nobody says when a pbuffer does

// `options`: a pbuffer's level, and its face above that.
static int attach_pbuffer(struct gl* c, const struct pbuffer* p, uint32_t options) {
  attach(c, NULL);
  const uint32_t level = options & 0xff, width = p->width >> level, height = p->height >> level;
  if (!resize(c, width ? (int)width : 1, height ? (int)height : 1)) return kBadAlloc;
  c->pbuffer = p->number, c->pbuffer_options = options;
  return 0;
}
static int attach_memory(struct gl* c, const struct memory* m) {
  attach(c, NULL);
  if (m->width <= 0 || m->height <= 0 || !m->base || !resize(c, m->width, m->height)) return kBadDrawable;
  c->memory = *m;
  return 0;
}

// The program's own surface read by the reader, whose pack state is not the program's.
static void read_surface(struct gl* c, bool top_first, GLint row, GLenum format, GLenum type, void* to) {
  egl.current(g_display, c->surface, c->surface, c->reader);
  REAL(void, glBindFramebuffer, (GLenum, GLuint), GL_READ_FRAMEBUFFER, 0);
  REAL(void, glPixelStorei, (GLenum, GLint), 0x8758 /*GL_PACK_INVERT_MESA*/, top_first);
  REAL(void, glPixelStorei, (GLenum, GLint), GL_PACK_ALIGNMENT, 1);
  REAL(void, glPixelStorei, (GLenum, GLint), GL_PACK_ROW_LENGTH, row);
  REAL(void, glReadPixels, (GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*), 0, 0, c->width, c->height, format, type, to);
}

static void flushed(struct gl* c) {
  if ((!c->pbuffer && !c->memory.base) || !reading(c)) return;
  if (c->memory.base) {
    // Of 32 bits a pixel, or 16 where a row has no room for that.
    const bool deep = c->memory.row >= c->width * 4;
    read_surface(c, true, c->memory.row / (deep ? 4 : 2), GL_BGRA,
                 deep ? GL_UNSIGNED_INT_8_8_8_8_REV : GL_UNSIGNED_SHORT_1_5_5_5_REV, c->memory.base);
  } else {
    struct picture* p = malloc(sizeof *p + (size_t)c->width * (size_t)c->height * 4);
    if (p) {
      p->number = c->pbuffer, p->options = c->pbuffer_options;
      p->width = (uint32_t)c->width, p->height = (uint32_t)c->height;
      read_surface(c, false, 0, GL_BGRA, GL_UNSIGNED_INT_8_8_8_8_REV, p->pixels);
      os_unfair_lock_lock(&g_pictures_lock);
      p->next = g_pictures, g_pictures = p;
      int kept = 0;
      for (struct picture **at = &p->next, *o; (o = *at);) {
        if (++kept < kPictures && (o->number != p->number || o->options != p->options)) {
          at = &o->next;
          continue;
        }
        *at = o->next;
        free(o);
      }
      os_unfair_lock_unlock(&g_pictures_lock);
    }
  }
  use(c);
}

// Every face and level of the bound texture that the pbuffer has a picture of; its first level always.
static int texture_of_pbuffer(struct gl* c, const struct pbuffer_image* p) {
  GLint name = 0;
  const bool cube = p->target == GL_TEXTURE_CUBE_MAP;
  const GLenum binding = p->target == GL_TEXTURE_2D ? GL_TEXTURE_BINDING_2D : cube ? GL_TEXTURE_BINDING_CUBE_MAP
                         : p->target == 0x84F5 /*RECTANGLE*/ ? 0x84F6 : 0;
  use(c);
  if (binding) REAL(void, glGetIntegerv, (GLenum, GLint*), binding, &name);
  if (!name) return kBadAttribute;
  forget(c->group, (GLuint)name);
  if (!reading(c)) return kBadContext;
  REAL(void, glBindTexture, (GLenum, GLuint), p->target, (GLuint)name);
  REAL(void, glPixelStorei, (GLenum, GLint), GL_UNPACK_ROW_LENGTH, 0);
  os_unfair_lock_lock(&g_pictures_lock);
  for (uint32_t face = 0; face < (cube ? 6 : 1); face++) {
    for (uint32_t level = 0; level <= p->levels && level < 16; level++) {
      const uint32_t width = p->width >> level, height = p->height >> level;
      const struct picture* o = g_pictures;
      while (o && (o->number != p->number || o->options != (level | face << 8))) o = o->next;
      if (!o && level) break;
      REAL(void, glTexImage2D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*),
           cube ? GL_TEXTURE_CUBE_MAP_POSITIVE_X + face : p->target, (GLint)level, (GLint)p->internal,
           width ? (GLsizei)width : 1, height ? (GLsizei)height : 1, 0, GL_BGRA, GL_UNSIGNED_INT_8_8_8_8_REV,
           o ? o->pixels : NULL);
    }
  }
  os_unfair_lock_unlock(&g_pictures_lock);
  REAL(void, glBindTexture, (GLenum, GLuint), p->target, 0);
  use(c);
  return 0;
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

// The frame into the window's picture, by the program's own context: only it has what is drawn without a
// framebuffer of the program's.
static void* copy(struct gl* c, IOSurfaceRef to) {
  static void (*geti)(GLenum, GLint*), (*store)(GLenum, GLint), (*bind)(GLenum, GLuint), (*buffer)(GLenum, GLuint),
      (*from)(GLenum);
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    geti = egl.proc("glGetIntegerv"), store = egl.proc("glPixelStorei"), bind = egl.proc("glBindFramebuffer");
    buffer = egl.proc("glBindBuffer"), from = egl.proc("glReadBuffer");
  });
  GLenum format = GL_BGRA, type = GL_UNSIGNED_INT_8_8_8_8_REV;
  int size = 4;
  switch (IOSurfaceGetPixelFormat(to)) {
    case 'BGRA': break;
    case 'l10r': type = GL_UNSIGNED_INT_2_10_10_10_REV; break;
    case 'RGhA': format = GL_RGBA, type = GL_HALF_FLOAT, size = 8; break;
    default: return NULL;
  }
  static const GLenum kStore[] = {GL_PACK_ALIGNMENT, GL_PACK_ROW_LENGTH, GL_PACK_SKIP_ROWS, GL_PACK_SKIP_PIXELS,
                                  GL_PACK_SWAP_BYTES, 0x8758 /*GL_PACK_INVERT_MESA*/};
  GLint was[6], framebuffer, pack, source;
  for (int i = 0; i < 6; i++) geti(kStore[i], &was[i]);
  geti(GL_READ_FRAMEBUFFER_BINDING, &framebuffer), geti(GL_PIXEL_PACK_BUFFER_BINDING, &pack);
  if (framebuffer) bind(GL_READ_FRAMEBUFFER, 0);
  geti(GL_READ_BUFFER, &source), from(GL_BACK);
  const GLint is[] = {4, (GLint)IOSurfaceGetBytesPerRow(to) / size, 0, 0, 0, 1};
  for (int i = 0; i < 6; i++) store(kStore[i], is[i]);
  const int width = (int)IOSurfaceGetWidth(to), height = (int)IOSurfaceGetHeight(to);
  void* fence = NULL;
  read_into(c, to, 0, width < c->width ? width : c->width, height < c->height ? height : c->height, format, type, &fence);
  for (int i = 0; i < 6; i++) store(kStore[i], was[i]);
  from((GLenum)source);
  if (pack) buffer(GL_PIXEL_PACK_BUFFER, (GLuint)pack);
  if (framebuffer) bind(GL_READ_FRAMEBUFFER, (GLuint)framebuffer);
  return fence;
}

// A frame on its way to the window. The program goes on with the next meanwhile, or it and the GPU would work by
// turns. Nothing here is the context's, which may go before.
struct frame {
  uint32_t window[3], picture;
  IOSurfaceRef surface;
  void* fence;
  void (*after)(uint32_t, uint32_t, uint32_t, const int*, bool);
  dispatch_semaphore_t room;
};
static void show(void* of) {
  struct frame* f = of;
  set_front(NULL, f->window[2], f->surface);
  // AppKit's copy goes to the GPU at once: later, the program's next frame would be before it.
  t_fence = f->fence;
  if (f->after) f->after(f->window[0], f->window[1], f->window[2], NULL, false);
  t_fence = NULL;
  if (f->fence) {
    egl.wait(g_display, f->fence, 0, 1000000000);
    egl.destroy_fence(g_display, f->fence);
  }
  const int shown = g_flush ? g_flush(f->window[0], f->window[1], f->window[2], NULL, 0, 0, f->picture) : 0;
  if (shown) LOG("picture %u is not shown: %#x\n", f->picture, shown);
  // AppKit's context is any thread's to use next.
  if (t_current) egl.current(g_display, NULL, NULL, NULL), t_current = NULL;
  dispatch_semaphore_signal(f->room);
  dispatch_release(f->room);
  free(f);
}

static void swap(struct gl* c) {
  give(c);
  flushed(c);
  use(c);
  if (!c->drawable) return;
  uint64_t index = c->picture, port = 0;
  uint32_t one = 1;
  const int r = IOConnectCallScalarMethod(c->drawable, 5, &index, 1, &port, &one);
  if (r) {
    LOG("no picture %u to draw into: %#x\n", c->picture, r);
    return;
  }
  IOSurfaceRef to = IOSurfaceLookupFromMachPort((mach_port_t)port);
  mach_port_deallocate(mach_task_self(), (mach_port_t)port);
  struct frame* f = to ? calloc(1, sizeof *f) : NULL;
  if (!f) {
    if (to) CFRelease(to);
    return;
  }
  if (!c->room) {
    // A picture is drawn into again when its frame is shown. The window itself shows it until the next is, but
    // AppKit's shows the layer: there both can be on their way.
    c->room = dispatch_semaphore_create(c->after ? 2 : 1);
    c->shower = dispatch_queue_create("iDroid.OpenGL.frames",
        dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0));
  }
  REAL(void, glFlush, (void), );  // the GPU begins with this frame while the last is shown
  // Not for ever, as AppKit may want a lock which this thread has.
  if (dispatch_semaphore_wait(c->room, dispatch_time(DISPATCH_TIME_NOW, 250000000))) LOG("a frame takes too long\n");
  *f = (struct frame){{c->window[0], c->window[1], c->window[2]}, c->picture, to, copy(c, to), c->after, c->room};
  c->picture ^= 1;
  dispatch_retain(c->room);
  dispatch_async_f(c->shower, f, show);
  pace(c);
}

// ---- what OpenGL.framework calls -------------------------------------------------------------------

OUT void gliInitializeLibrary(const io_service_t* gpus, const void* b, uint32_t n, void* flush, void* bind, void* e,
                              uint32_t flags) {
  g_front = front;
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
  unpin(c);
  set_front(c, 0, NULL);
  bool last = true;
  os_unfair_lock_lock(&g_lock);
  for (struct gl** p = &g_all; *p;) {
    if (*p == c) {
      *p = c->next;
      continue;
    }
    if ((*p)->group == c->group) last = false;
    p = &(*p)->next;
  }
  os_unfair_lock_unlock(&g_lock);
  if (last) forget(c->group, 0);
  if (t_current == c) egl.current(g_display, NULL, NULL, NULL), t_current = NULL;
  if (c->drawable) IOServiceClose(c->drawable);
  if (c->room) dispatch_release(c->shower), dispatch_release(c->room);
  egl.destroy(g_display, c->reader);
  egl.destroy(g_display, c->context);
  if (c->surface) egl.destroy_surface(g_display, c->surface);
  free(c->offered.names), free(c->offered.text), free(c->offered.each);
  free(c);
  return 0;
}

OUT int gliAttachDrawableWithOptions(struct gl* c, int type, void* what, int screen, uint32_t options) {
  if (!native()) APPLE(int, gliAttachDrawableWithOptions, (void*, int, const void*, int, uint32_t), c, type, what, screen, options);
  if (!c) return kBadContext;
  if (type == 0x5a /*kCGLPFAPBuffer*/) return attach_pbuffer(c, what, options);
  if (type == 0x35 /*kCGLPFAOffScreen*/) return attach_memory(c, what);
  if (type && type != 0x50 /*kCGLPFAWindow*/) {
    LOG("a drawable of kind %#x is not supported\n", type);
    return kBadDrawable;
  }
  return attach(c, type ? what : NULL);
}
OUT int gliAttachDrawable(struct gl* c, int type, void* what, int screen) {
  return gliAttachDrawableWithOptions(c, type, what, screen, 0);
}

OUT int gliSetInteger(struct gl* c, int name, const int* value) {
  if (!native()) APPLE(int, gliSetInteger, (void*, int, const int*), c, name, value);
  if (!c || !value) return kBadContext;
  if (name == 0x38e) return texture(c, (const uint32_t*)value);
  if (name == 0x3e5) return texture_of_pbuffer(c, (const struct pbuffer_image*)value);
  if (name == 0x3e7) return texture_of_window(c, (const uint32_t*)value);
  if (name == 0x320) {  // a function, which is not signed
    void* after;
    memcpy(&after, value, sizeof after);
#if __has_feature(ptrauth_calls)
    if (after) after = ptrauth_sign_unauthenticated(ptrauth_strip(after, ptrauth_key_function_pointer), ptrauth_key_function_pointer, 0);
#endif
    c->after = (void (*)(uint32_t, uint32_t, uint32_t, const int*, bool))after;
    return 0;
  }
  if (name == 222) c->interval = *value;  // kCGLCPSwapInterval
  for (int i = 0; i < c->n; i++)
    if (c->parameters[i][0] == name) return c->parameters[i][1] = *value, 0;
  if (c->n < 32) c->parameters[c->n][0] = name, c->parameters[c->n++][1] = *value;
  return 0;
}
OUT int gliGetInteger(struct gl* c, int name, int* value) {
  if (!native()) APPLE(int, gliGetInteger, (void*, int, int*), c, name, value);
  if (!c || !value) return kBadContext;
  if (name == 502) {  // what glTexImage2D would take of a window's surface, by its number: AppKit asks before 0x3e7
    IOSurfaceRef is = front((uint32_t)*value);
    if (!is) return kBadDrawable;
    picture_format(is, (GLenum*)&value[0], (GLenum*)&value[1]);
    value[2] = (int)IOSurfaceGetWidth(is), value[3] = (int)IOSurfaceGetHeight(is);
    CFRelease(is);
    return 0;
  }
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
