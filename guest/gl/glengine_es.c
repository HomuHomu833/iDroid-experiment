// SPDX-License-Identifier: GPL-3.0-or-later

// OpenGL ES of iOS on the phone's own GPU, as glengine.c is macOS's OpenGL. OpenGLES.framework opens the
// one engine in its GLEngine.bundle by path, which ikernel turns to this file (--opengl; kernel/loader.cpp),
// and calls the same gli* functions, two of them its own: gliBindViewES gives the bound renderbuffer a
// layer's storage, and gliPresentViewES shows it.
//
// The bound renderbuffer is Mesa's own memory of the layer's size. Where it is shown it is copied into the
// IOSurface the layer hands out next, by a context of desktop OpenGL's that shares the program's objects,
// so nothing of the program's own state changes.
#include <IOSurface/IOSurfaceRef.h>
#include <OpenGLES/ES3/gl.h>
#include <OpenGLES/ES3/glext.h>

static const char kApple[] = "/System/Library/Frameworks/OpenGLES.framework/GLEngine.bundle/GLEngine";
enum { kSlots = 1036 };  // entries of the table EAGLContext has room for
struct gl;
static void image(struct gl* c, GLenum target, GLint level, GLint internal, GLsizei width, GLsizei height,
                  GLint border, GLenum format, GLenum type, const void* pixels);
static void resolve(struct gl* c);
#include "engine.h"

// What a layer gives an engine (EAGLDrawable's nativeWindow), its functions by their place.
struct window {
  int version;
  bool (*connect)(struct window*, uint32_t format, const void* callbacks);
  void (*disconnect)(struct window*);
  IOSurfaceRef (*next)(struct window*);
  bool (*present)(struct window*, int mode, double time);
  void* unknown;
  uint32_t (*flags)(struct window*);  // since version 2: 4, turned by a quarter
};

struct view {
  struct view* next;
  struct window* window;
  IOSurfaceRef surface;  // the picture the next frame goes into: the layer's
  GLuint buffer;
  bool rgb565;
};

struct gl {
  EGLContext context, reader;
  EGLConfig config;
  GLuint framebuffer;  // the reader's
  const void* group;   // the framework's name for the objects contexts share
  struct gl* next;     // of all contexts
  struct view* views;
  int parameters[32][2], n;
};
static _Thread_local struct gl* t_current;
static struct gl* g_all;
static os_unfair_lock g_lock = OS_UNFAIR_LOCK_INIT;

static void use(struct gl* c) {
  if (t_current == c) return;
  egl.bind(0x30A0 /*EGL_OPENGL_ES_API*/);
  if (!egl.current(g_display, NULL, NULL, c->context))
    fprintf(stderr, "iDroid: an OpenGL ES context cannot be used (%#x)\n", egl.error());
  t_current = c;
}

#define MESA(ret, name, args, ...) (((ret(*) args)egl.proc(#name))(__VA_ARGS__))

// ---- what Apple's OpenGL ES has and Mesa's does not ------------------------------------------------

// APPLE_texture_format_BGRA8888: BGRA into a texture that is RGBA inside. EXT's is BGRA in both.
static void image(struct gl* c, GLenum target, GLint level, GLint internal, GLsizei width, GLsizei height,
                  GLint border, GLenum format, GLenum type, const void* pixels) {
  static void (*f)(GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*);
  use(c);
  if (!f) f = egl.proc("glTexImage2D");
  f(target, level, format == GL_BGRA_EXT && internal == GL_RGBA ? GL_BGRA_EXT : internal, width, height, border,
    format, type, pixels);
}

// APPLE_framebuffer_multisample: the read framebuffer's samples into the draw framebuffer.
static void resolve(struct gl* c) {
  use(c);
  GLint kind = 0, name = 0, bound, width = 0, height = 0;
  const GLenum color = GL_COLOR_ATTACHMENT0;
  MESA(void, glGetFramebufferAttachmentParameteriv, (GLenum, GLenum, GLenum, GLint*), GL_READ_FRAMEBUFFER, color,
       GL_FRAMEBUFFER_ATTACHMENT_OBJECT_TYPE, &kind);
  if (kind != GL_RENDERBUFFER) return;
  MESA(void, glGetFramebufferAttachmentParameteriv, (GLenum, GLenum, GLenum, GLint*), GL_READ_FRAMEBUFFER, color,
       GL_FRAMEBUFFER_ATTACHMENT_OBJECT_NAME, &name);
  MESA(void, glGetIntegerv, (GLenum, GLint*), GL_RENDERBUFFER_BINDING, &bound);
  MESA(void, glBindRenderbuffer, (GLenum, GLuint), GL_RENDERBUFFER, (GLuint)name);
  MESA(void, glGetRenderbufferParameteriv, (GLenum, GLenum, GLint*), GL_RENDERBUFFER, GL_RENDERBUFFER_WIDTH, &width);
  MESA(void, glGetRenderbufferParameteriv, (GLenum, GLenum, GLint*), GL_RENDERBUFFER, GL_RENDERBUFFER_HEIGHT, &height);
  MESA(void, glBindRenderbuffer, (GLenum, GLuint), GL_RENDERBUFFER, (GLuint)bound);
  MESA(void, glBlitFramebuffer, (GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLbitfield, GLenum), 0, 0,
       width, height, 0, 0, width, height, GL_COLOR_BUFFER_BIT, GL_NEAREST);
}

// ---- contexts --------------------------------------------------------------------------------------

static struct gl* create(const void* group, uint32_t flags) {
  struct gl* c = calloc(1, sizeof *c);
  if (!c) return NULL;
  c->group = group;
  os_unfair_lock_lock(&g_lock);
  EGLContext shared = NULL;
  for (struct gl* o = g_all; o && group && !shared; o = o->next)
    if (o->group == group) shared = o->context;
  // The framework's flags: 16, 32 and 64 for OpenGL ES 1, 2 and 3.
  const int version = flags & 64 ? 3 : flags & 32 ? 2 : 1, bit = version == 3 ? 0x40 : version == 2 ? 4 : 1;
  const int want[] = {0x3033 /*SURFACE_TYPE*/, 0, 0x3040 /*RENDERABLE_TYPE*/, bit | 8 /*OPENGL too*/, 0x3038};
  const int es[] = {0x3098, version, 0x3038}, desktop[] = {0x3038};
  int found = 0;
  if (egl.choose(g_display, want, &c->config, 1, &found) && found) {
    egl.bind(0x30A0);
    c->context = egl.context(g_display, c->config, shared, es);
    egl.bind(0x30A2 /*EGL_OPENGL_API*/);
    if (c->context) c->reader = egl.context(g_display, c->config, c->context, desktop);
  }
  if (c->reader) c->next = g_all, g_all = c;
  os_unfair_lock_unlock(&g_lock);
  if (c->reader) return c;
  LOG("no context of OpenGL ES %d: %#x\n", version, egl.error());
  if (c->context) egl.destroy(g_display, c->context);
  free(c);
  return NULL;
}

// ---- layers ----------------------------------------------------------------------------------------

static GLuint bound(struct gl* c) {
  GLint name = 0;
  use(c);
  MESA(void, glGetIntegerv, (GLenum, GLint*), GL_RENDERBUFFER_BINDING, &name);
  return (GLuint)name;
}

static void leave(struct gl* c, GLuint buffer) {
  for (struct view **p = &c->views, *v; (v = *p); p = &v->next) {
    if (v->buffer != buffer) continue;
    *p = v->next;
    v->window->disconnect(v->window);
    free(v);
    return;
  }
}

// What a layer may ask of its engine: whether it is there, that a picture is no longer the layer's (none
// is kept here), and a number of the GPU's.
static bool there(void* info) { return (void)info, true; }
static void gone(void* info, IOSurfaceRef surface) { (void)info, (void)surface; }
static int number(void* info, int a, int b, int c) { return (void)info, (void)a, (void)b, (void)c, 0; }

static bool bind_view(struct gl* c, struct window* w, GLenum format) {
  const GLuint buffer = bound(c);
  if (!buffer) return false;
  leave(c, buffer);
  void (*storage)(GLenum, GLenum, GLsizei, GLsizei) = egl.proc("glRenderbufferStorage");
  if (!w) return storage(GL_RENDERBUFFER, GL_RGBA8, 0, 0), true;
  struct view* v = calloc(1, sizeof *v);
  if (!v) return false;
  v->window = w, v->buffer = buffer, v->rgb565 = format == GL_RGB565;
  // shortcut: 8 bits a colour, or 565; the layers with 10 bits and wide colours when a program has one.
  const struct { void* info; bool (*there)(void*); void (*gone)(void*, IOSurfaceRef); int (*number)(void*, int, int, int); }
      callbacks = {c, there, gone, number};
  if (!v->rgb565 && format != GL_RGBA8 && format != GL_SRGB8_ALPHA8) {
    LOG("a layer of format %#x is not supported\n", format);
  } else if (!w->connect(w, v->rgb565 ? 'L565' : 'BGRA', &callbacks)) {
    LOG("the layer does not connect\n");
  } else {
    const uint32_t flags = w->version >= 2 ? w->flags(w) : 0;
    v->surface = w->next(w);
    LOG("a layer of version %d, flags %#x: picture %p, %zux%zu\n", w->version, flags, (void*)v->surface,
        v->surface ? IOSurfaceGetWidth(v->surface) : 0, v->surface ? IOSurfaceGetHeight(v->surface) : 0);
    // shortcut: no pictures turned by a quarter, which a layer has only for a display that is.
    if (v->surface && !(flags & 4)) {
      storage(GL_RENDERBUFFER, format, (GLsizei)IOSurfaceGetWidth(v->surface), (GLsizei)IOSurfaceGetHeight(v->surface));
      v->next = c->views, c->views = v;
      return true;
    }
    w->disconnect(w);
  }
  free(v);
  return false;
}

// shortcut: the frame goes through memory; draw into the IOSurface's as an imported buffer when that
// costs too much.
static bool copy(struct gl* c, const struct view* v) {
  IOSurfaceRef to = v->surface;
  MESA(void, glFlush, (void), );
  egl.bind(0x30A2);
  t_current = NULL;
  if (!egl.current(g_display, NULL, NULL, c->reader)) return false;
  if (!c->framebuffer) MESA(void, glGenFramebuffers, (GLsizei, GLuint*), 1, &c->framebuffer);
  MESA(void, glBindFramebuffer, (GLenum, GLuint), GL_READ_FRAMEBUFFER, c->framebuffer);
  MESA(void, glFramebufferRenderbuffer, (GLenum, GLenum, GLenum, GLuint), GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
       GL_RENDERBUFFER, v->buffer);
  void (*store)(GLenum, GLint) = egl.proc("glPixelStorei");
  store(0x8758 /*GL_PACK_INVERT_MESA*/, 1);
  store(GL_PACK_ROW_LENGTH, (GLint)(IOSurfaceGetBytesPerRow(to) / (v->rgb565 ? 2 : 4)));
  IOSurfaceLock(to, 0, NULL);
  MESA(void, glReadPixels, (GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*), 0, 0,
       (GLsizei)IOSurfaceGetWidth(to), (GLsizei)IOSurfaceGetHeight(to), v->rgb565 ? GL_RGB : GL_BGRA_EXT,
       v->rgb565 ? GL_UNSIGNED_SHORT_5_6_5 : GL_UNSIGNED_BYTE, IOSurfaceGetBaseAddress(to));
  IOSurfaceUnlock(to, 0, NULL);
  const GLenum error = MESA(GLenum, glGetError, (void), );
  if (error) LOG("a frame cannot be read: %#x\n", error);
  use(c);
  return !error;
}

static bool present(struct gl* c, bool at, double time) {
  const GLuint buffer = bound(c);
  struct view* v = c->views;
  while (v && v->buffer != buffer) v = v->next;
  if (!v) return false;
  struct window* w = v->window;
  if (!v->surface) v->surface = w->next(w);
  if (!v->surface || !copy(c, v)) return false;
  v->surface = NULL;
  return w->present(w, w->version < 5 || time == 0 ? 1 : at ? 5 : 3, time);
}

// ---- what OpenGLES.framework calls -----------------------------------------------------------------

// Formats, and the groups of contexts that share objects, are Apple's: a group is made for one's renderer.
OUT void gliInitializeLibrary(const uint32_t* gpus, const void* b, uint32_t n, void* options, uint32_t flags) {
  void (*f)(const void*, const void*, uint32_t, void*, uint32_t) = apple("gliInitializeLibrary");
  if (f) f(gpus, b, n, options, flags);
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

OUT int gliCreateContextWithShared(void** out, const void* format, void* group, void** table, void** saved, uint32_t flags) {
  if (!native())
    APPLE(int, gliCreateContextWithShared, (void**, const void*, void*, void**, void**, uint32_t), out, format, group, table, saved, flags);
  struct gl* c = create(group, flags);
  if (!c) return kBadAlloc;
  memcpy(table, g_table, sizeof g_table);
  memcpy(saved, g_table, sizeof g_table);
  *out = c;
  return 0;
}
OUT int gliCreateContext(void** out, const void* format, struct gl* shared, void** table, void** saved, uint32_t flags) {
  if (!native()) APPLE(int, gliCreateContext, (void**, const void*, void*, void**, void**, uint32_t), out, format, shared, table, saved, flags);
  return gliCreateContextWithShared(out, format, shared ? (void*)shared->group : NULL, table, saved, flags);
}
OUT int gliDestroyContext(struct gl* c) {
  if (!native()) APPLE(int, gliDestroyContext, (void*), c);
  if (!c) return kBadContext;
  while (c->views) leave(c, c->views->buffer);
  os_unfair_lock_lock(&g_lock);
  for (struct gl** p = &g_all; *p; p = &(*p)->next)
    if (*p == c) {
      *p = c->next;
      break;
    }
  os_unfair_lock_unlock(&g_lock);
  if (t_current == c) egl.bind(0x30A0), egl.current(g_display, NULL, NULL, NULL), t_current = NULL;
  egl.destroy(g_display, c->reader);
  egl.destroy(g_display, c->context);
  free(c);
  return 0;
}

OUT int gliBindViewES(struct gl* c, struct window* w, bool retained, GLenum format) {
  if (!native()) APPLE(int, gliBindViewES, (void*, void*, bool, GLenum), c, w, retained, format);
  return c && bind_view(c, w, format);
}
OUT int gliPresentViewES(struct gl* c, bool at, double time) {
  if (!native()) APPLE(int, gliPresentViewES, (void*, bool, double), c, at, time);
  return c && present(c, at, time);
}
OUT int gliAttachDrawableWithOptions(void* c, int type, void* what, int screen, uint32_t options) {
  if (!native()) APPLE(int, gliAttachDrawableWithOptions, (void*, int, void*, int, uint32_t), c, type, what, screen, options);
  return kBadDrawable;
}
OUT int gliAttachDrawable(void* c, int type, void* what, int screen) {
  if (!native()) APPLE(int, gliAttachDrawable, (void*, int, void*, int), c, type, what, screen);
  return kBadDrawable;
}

// EAGLContext's texImageIOSurface: the surface's id, then glTexImage2D's arguments and the plane.
// shortcut: the picture is copied once, at the call, and cannot be drawn into; import the surface's
// memory for one that changes.
static int texture(struct gl* c, const uint32_t* v) {
  use(c);
  if (v[1] == GL_RENDERBUFFER) return kBadAttribute;
  IOSurfaceRef from = IOSurfaceLookup(v[0]);
  if (!from) return kBadAttribute;
  void (*store)(GLenum, GLint) = egl.proc("glPixelStorei");
  const uint32_t plane = v[7], size = (uint32_t)IOSurfaceGetBytesPerElementOfPlane(from, plane);
  GLint was;
  MESA(void, glGetIntegerv, (GLenum, GLint*), GL_UNPACK_ROW_LENGTH, &was);
  store(GL_UNPACK_ROW_LENGTH, size ? (GLint)(IOSurfaceGetBytesPerRowOfPlane(from, plane) / size) : 0);
  IOSurfaceLock(from, kIOSurfaceLockReadOnly, NULL);
  image(c, v[1], 0, (GLint)v[2], (GLsizei)v[3], (GLsizei)v[4], 0, v[5], v[6], IOSurfaceGetBaseAddressOfPlane(from, plane));
  IOSurfaceUnlock(from, kIOSurfaceLockReadOnly, NULL);
  store(GL_UNPACK_ROW_LENGTH, was);
  CFRelease(from);
  return 0;
}

OUT int gliSetInteger(struct gl* c, int name, const int* value) {
  if (!native()) APPLE(int, gliSetInteger, (void*, int, const int*), c, name, value);
  if (!c || !value) return kBadContext;
  if (name == 0x38e) return texture(c, (const uint32_t*)value);
  for (int i = 0; i < c->n; i++)
    if (c->parameters[i][0] == name) return c->parameters[i][1] = *value, 0;
  if (c->n < 32) c->parameters[c->n][0] = name, c->parameters[c->n++][1] = *value;
  return 0;
}
OUT int gliGetInteger(struct gl* c, int name, int* value) {
  if (!native()) APPLE(int, gliGetInteger, (void*, int, int*), c, name, value);
  if (!c || !value) return kBadContext;
  *value = 0;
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
