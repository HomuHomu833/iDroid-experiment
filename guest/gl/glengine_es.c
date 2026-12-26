// SPDX-License-Identifier: GPL-3.0-or-later

// OpenGL ES of iOS on the phone's own GPU, as glengine.c is macOS's OpenGL. OpenGLES.framework opens the
// one engine in its GLEngine.bundle by path, which ikernel turns to this file (--opengl; kernel/loader.cpp),
// and calls the same gli* functions, two of them its own: gliBindViewES gives the bound renderbuffer a
// layer's storage, and gliPresentViewES shows it.
//
// The bound renderbuffer is Mesa's own memory of the layer's size. Where it is shown the GPU copies it into
// the IOSurface the layer hands out next (surface.h).
#include <IOSurface/IOSurfaceRef.h>
#include <OpenGLES/ES3/gl.h>
#include <OpenGLES/ES3/glext.h>

static const char kApple[] = "/System/Library/Frameworks/OpenGLES.framework/GLEngine.bundle/GLEngine";
enum { kSlots = 1036 };  // entries of the table EAGLContext has room for
struct gl;
static void resolve(struct gl* c);
static void compressed_image(struct gl* c, GLenum target, GLint level, GLenum internal, GLsizei width, GLsizei height,
                             GLint border, GLsizei size, const void* data);
static void compressed_part(struct gl* c, GLenum target, GLint level, GLint x, GLint y, GLsizei width, GLsizei height,
                            GLenum format, GLsizei size, const void* data);
static void storage(struct gl* c, GLenum target, GLsizei levels, GLenum internal, GLsizei width, GLsizei height);
static const GLubyte* string(struct gl* c, GLenum name);
static const GLubyte* string_at(struct gl* c, GLenum name, GLuint index);
static void integers(struct gl* c, GLenum name, GLint* value);
#include "engine.h"
#include "pvrtc.h"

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
  uint32_t format;     // the surface's: 'BGRA', 'L565', 'l10r' or 'RGhA'
};

struct gl {
  EGLContext context, reader;
  EGLConfig config;
  GLuint framebuffer;  // the reader's
  bool drew;           // since the last flush, or into the framebuffer in use
  const void* group;   // the framework's name for the objects contexts share
  struct gl* next;     // of all contexts
  struct view* views;
  struct pins pins;
  int version;
  char* extensions;    // Mesa's and kExtensions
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

#include "surface.h"

static void flushed(struct gl* c) { (void)c; }

// ---- what Apple's OpenGL ES has and Mesa's does not ------------------------------------------------

// APPLE_texture_format_BGRA8888: BGRA into a texture that is RGBA inside. EXT's is BGRA in both.
static void image(struct gl* c, GLenum target, GLint level, GLint internal, GLsizei width, GLsizei height,
                  GLint border, GLenum format, GLenum type, const void* pixels) {
  use(c);
  if (!level) image_given(c, target);
  REAL(void, glTexImage2D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*), target, level,
       format == GL_BGRA_EXT && internal == GL_RGBA ? GL_BGRA_EXT : internal, width, height, border, format, type, pixels);
}

// APPLE_framebuffer_multisample: the read framebuffer's samples into the draw framebuffer.
static void resolve(struct gl* c) {
  use(c);
  GLint kind = 0, name = 0, bound, width = 0, height = 0;
  const GLenum color = GL_COLOR_ATTACHMENT0;
  REAL(void, glGetFramebufferAttachmentParameteriv, (GLenum, GLenum, GLenum, GLint*), GL_READ_FRAMEBUFFER, color,
       GL_FRAMEBUFFER_ATTACHMENT_OBJECT_TYPE, &kind);
  if (kind != GL_RENDERBUFFER) return;
  REAL(void, glGetFramebufferAttachmentParameteriv, (GLenum, GLenum, GLenum, GLint*), GL_READ_FRAMEBUFFER, color,
       GL_FRAMEBUFFER_ATTACHMENT_OBJECT_NAME, &name);
  REAL(void, glGetIntegerv, (GLenum, GLint*), GL_RENDERBUFFER_BINDING, &bound);
  REAL(void, glBindRenderbuffer, (GLenum, GLuint), GL_RENDERBUFFER, (GLuint)name);
  REAL(void, glGetRenderbufferParameteriv, (GLenum, GLenum, GLint*), GL_RENDERBUFFER, GL_RENDERBUFFER_WIDTH, &width);
  REAL(void, glGetRenderbufferParameteriv, (GLenum, GLenum, GLint*), GL_RENDERBUFFER, GL_RENDERBUFFER_HEIGHT, &height);
  REAL(void, glBindRenderbuffer, (GLenum, GLuint), GL_RENDERBUFFER, (GLuint)bound);
  REAL(void, glBlitFramebuffer, (GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLbitfield, GLenum), 0, 0,
       width, height, 0, 0, width, height, GL_COLOR_BUFFER_BIT, GL_NEAREST);
}

// IMG_texture_compression_pvrtc and EXT_pvrtc_sRGB, which every GPU of Apple's has and the phone's has not:
// the texture is RGBA8 inside.
static bool of_pvrtc(GLenum f) { return (f >= 0x8C00 && f <= 0x8C03) || (f >= 0x8A54 && f <= 0x8A57); }
static bool pvrtc_srgb(GLenum f) { return f < 0x8C00; }
static bool pvrtc_alpha(GLenum f) { return f & 2; }
static bool pvrtc_two(GLenum f) { return pvrtc_srgb(f) ? !(f & 1) : f & 1; }

// A level decoded and given to the bound texture, `whole` new or in its place.
static void pvrtc_level(struct gl* c, GLenum target, GLint level, GLenum format, GLsizei width, GLsizei height,
                        GLsizei size, const void* data, bool whole) {
  GLint name = 0, unpack = 0;
  use(c);
  if (width <= 0 || height <= 0 || (size_t)size != pvrtc_size((uint32_t)width, (uint32_t)height, pvrtc_two(format)) ||
      (width & (width - 1)) || (height & (height - 1))) {
    // Mesa's own answer to what is no texture, of the program's context.
    REAL(void, glCompressedTexImage2D, (GLenum, GLint, GLenum, GLsizei, GLsizei, GLint, GLsizei, const void*), target,
         level, GL_RGBA8, width, height, 0, size, data);
    return;
  }
  REAL(void, glGetIntegerv, (GLenum, GLint*), target == GL_TEXTURE_2D ? GL_TEXTURE_BINDING_2D : GL_TEXTURE_BINDING_CUBE_MAP, &name);
  if (c->version == 3) REAL(void, glGetIntegerv, (GLenum, GLint*), GL_PIXEL_UNPACK_BUFFER_BINDING, &unpack);
  const void* from = data;
  if (unpack)
    from = REAL(void*, glMapBufferRange, (GLenum, GLintptr, GLsizeiptr, GLbitfield), GL_PIXEL_UNPACK_BUFFER, (GLintptr)data,
                size, GL_MAP_READ_BIT);
  uint8_t* pixels = data || unpack ? malloc((size_t)width * (size_t)height * 4) : NULL;
  if (from && pixels)
    pvrtc_decode(from, (uint32_t)width, (uint32_t)height, pvrtc_two(format), pvrtc_alpha(format), pixels);
  if (unpack) REAL(GLboolean, glUnmapBuffer, (GLenum), GL_PIXEL_UNPACK_BUFFER);
  if (whole && !level) image_given(c, target);
  if (reading(c)) {
    const GLenum binding = target == GL_TEXTURE_2D ? GL_TEXTURE_2D : GL_TEXTURE_CUBE_MAP;
    REAL(void, glBindTexture, (GLenum, GLuint), binding, (GLuint)name);
    REAL(void, glPixelStorei, (GLenum, GLint), GL_UNPACK_ROW_LENGTH, 0);
    if (whole)
      REAL(void, glTexImage2D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*), target, level,
           pvrtc_srgb(format) ? GL_SRGB8_ALPHA8 : GL_RGBA8, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
    else
      REAL(void, glTexSubImage2D, (GLenum, GLint, GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, const void*), target, level,
           0, 0, width, height, GL_RGBA, GL_UNSIGNED_BYTE, pixels);
    REAL(void, glBindTexture, (GLenum, GLuint), binding, 0);
  }
  free(pixels);
  use(c);
  // The program's context sees another's change of an object it binds again.
  REAL(void, glBindTexture, (GLenum, GLuint), target == GL_TEXTURE_2D ? GL_TEXTURE_2D : GL_TEXTURE_CUBE_MAP, (GLuint)name);
}
static void compressed_image(struct gl* c, GLenum target, GLint level, GLenum internal, GLsizei width, GLsizei height,
                             GLint border, GLsizei size, const void* data) {
  if (of_pvrtc(internal)) return pvrtc_level(c, target, level, internal, width, height, size, data, true);
  use(c);
  if (!level) image_given(c, target);
  REAL(void, glCompressedTexImage2D, (GLenum, GLint, GLenum, GLsizei, GLsizei, GLint, GLsizei, const void*), target, level,
       internal, width, height, border, size, data);
}
// Of PVRTC only a whole level can be given.
static void compressed_part(struct gl* c, GLenum target, GLint level, GLint x, GLint y, GLsizei width, GLsizei height,
                            GLenum format, GLsizei size, const void* data) {
  if (of_pvrtc(format) && !x && !y) return pvrtc_level(c, target, level, format, width, height, size, data, false);
  use(c);
  REAL(void, glCompressedTexSubImage2D, (GLenum, GLint, GLint, GLint, GLsizei, GLsizei, GLenum, GLsizei, const void*), target,
       level, x, y, width, height, format, size, data);
}
static void storage(struct gl* c, GLenum target, GLsizei levels, GLenum internal, GLsizei width, GLsizei height) {
  static void (*f)(GLenum, GLsizei, GLenum, GLsizei, GLsizei);
  use(c);
  if (!f && !(f = egl.proc("glTexStorage2D"))) return;
  image_given(c, target);
  f(target, levels, of_pvrtc(internal) ? pvrtc_srgb(internal) ? GL_SRGB8_ALPHA8 : GL_RGBA8 : internal, width, height);
}

// What the engine adds to Mesa's extensions, for programs that ask before they use it.
static const char* const kExtensions[] = {"GL_IMG_texture_compression_pvrtc", "GL_EXT_pvrtc_sRGB",
                                          "GL_APPLE_texture_format_BGRA8888", "GL_APPLE_framebuffer_multisample"};
enum { kAdded = sizeof kExtensions / sizeof *kExtensions };
static const GLint kFormats[] = {0x8C00, 0x8C01, 0x8C02, 0x8C03, 0x8A54, 0x8A55, 0x8A56, 0x8A57};
enum { kFormatsAdded = sizeof kFormats / sizeof *kFormats };

static const GLubyte* string(struct gl* c, GLenum name) {
  use(c);
  const char* own = REAL(const char*, glGetString, (GLenum), name);
  if (name != GL_EXTENSIONS || !own) return (const GLubyte*)own;
  if (!c->extensions && (c->extensions = malloc(strlen(own) + 200))) {
    char* end = stpcpy(c->extensions, own);
    if (end > c->extensions && end[-1] == ' ') end--;
    for (int i = 0; i < kAdded; i++) end += snprintf(end, 48, " %s", kExtensions[i]);
  }
  return (const GLubyte*)(c->extensions ? c->extensions : own);
}
static GLint count(GLenum name) {
  GLint n = 0;
  REAL(void, glGetIntegerv, (GLenum, GLint*), name, &n);
  return n;
}
static const GLubyte* string_at(struct gl* c, GLenum name, GLuint index) {
  use(c);
  const GLuint own = name == GL_EXTENSIONS ? (GLuint)count(GL_NUM_EXTENSIONS) : 0;
  if (name == GL_EXTENSIONS && index >= own && index - own < kAdded) return (const GLubyte*)kExtensions[index - own];
  return REAL(const GLubyte*, glGetStringi, (GLenum, GLuint), name, index);
}
static void integers(struct gl* c, GLenum name, GLint* value) {
  use(c);
  const GLint before = name == GL_COMPRESSED_TEXTURE_FORMATS ? count(GL_NUM_COMPRESSED_TEXTURE_FORMATS) : 0;
  REAL(void, glGetIntegerv, (GLenum, GLint*), name, value);
  if (!value) return;
  if (name == GL_NUM_EXTENSIONS && c->version == 3) *value += kAdded;
  if (name == GL_NUM_COMPRESSED_TEXTURE_FORMATS) *value += kFormatsAdded;
  if (name == GL_COMPRESSED_TEXTURE_FORMATS) memcpy(value + before, kFormats, sizeof kFormats);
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
  c->version = version;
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
  REAL(void, glGetIntegerv, (GLenum, GLint*), GL_RENDERBUFFER_BINDING, &name);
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
  forget_one(c->group, buffer, true);
  void (*storage)(GLenum, GLenum, GLsizei, GLsizei) = egl.proc("glRenderbufferStorage");
  if (!w) return storage(GL_RENDERBUFFER, GL_RGBA8, 0, 0), true;
  struct view* v = calloc(1, sizeof *v);
  if (!v) return false;
  v->window = w, v->buffer = buffer;
  v->format = format == GL_RGB565 ? 'L565' : format == GL_RGB10_A2 ? 'l10r' : format == GL_RGBA16F ? 'RGhA'
              : format == GL_RGBA8 || format == GL_SRGB8_ALPHA8 ? 'BGRA' : 0;
  const struct { void* info; bool (*there)(void*); void (*gone)(void*, IOSurfaceRef); int (*number)(void*, int, int, int); }
      callbacks = {c, there, gone, number};
  if (!v->format) {
    LOG("a layer of format %#x is not supported\n", format);
  } else if (!w->connect(w, v->format, &callbacks)) {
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

static bool copy(struct gl* c, const struct view* v) {
  IOSurfaceRef to = v->surface;
  if (!reading(c)) return false;
  if (!c->framebuffer) REAL(void, glGenFramebuffers, (GLsizei, GLuint*), 1, &c->framebuffer);
  REAL(void, glBindFramebuffer, (GLenum, GLuint), GL_READ_FRAMEBUFFER, c->framebuffer);
  REAL(void, glFramebufferRenderbuffer, (GLenum, GLenum, GLenum, GLuint), GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
       GL_RENDERBUFFER, v->buffer);
  const size_t size = v->format == 'L565' ? 2 : v->format == 'RGhA' ? 8 : 4;
  REAL(void, glPixelStorei, (GLenum, GLint), 0x8758 /*GL_PACK_INVERT_MESA*/, 1);
  REAL(void, glPixelStorei, (GLenum, GLint), GL_PACK_ALIGNMENT, 1);
  REAL(void, glPixelStorei, (GLenum, GLint), GL_PACK_ROW_LENGTH, (GLint)(IOSurfaceGetBytesPerRow(to) / size));
  const GLenum format = v->format == 'L565' ? GL_RGB : v->format == 'RGhA' ? GL_RGBA : GL_BGRA_EXT;
  const GLenum type = v->format == 'L565' ? GL_UNSIGNED_SHORT_5_6_5 : v->format == 'RGhA' ? GL_HALF_FLOAT
                      : v->format == 'l10r' ? GL_UNSIGNED_INT_2_10_10_10_REV : GL_UNSIGNED_BYTE;
  read_into(c, to, 0, (GLsizei)IOSurfaceGetWidth(to), (GLsizei)IOSurfaceGetHeight(to), format, type);
  const GLenum error = REAL(GLenum, glGetError, (void), );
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
  give(c);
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
  unpin(c);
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
  if (t_current == c) egl.bind(0x30A0), egl.current(g_display, NULL, NULL, NULL), t_current = NULL;
  egl.destroy(g_display, c->reader);
  egl.destroy(g_display, c->context);
  free(c->extensions);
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
