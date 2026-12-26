// SPDX-License-Identifier: GPL-3.0-or-later

// IOSurfaces for both engines. Their memory is the GPU's too: AMD_pinned_memory makes a buffer of a
// program's own pages, so the GPU writes a frame into a window's picture, and the processor copies nothing.
//
// A texture made of an IOSurface is Mesa's own, as the GPU draws only into rows of 256 bytes and an
// IOSurface's are of 64: the GPU copies the surface into it where it is made or bound, and what was drawn
// into it back where the program flushes, which is when Apple's OpenGL lets others see it.
//
// Needs of `struct gl`: context, reader (a desktop context sharing the program's objects, so nothing of the
// program's own state changes), framebuffer (the reader's), group (which contexts share objects), pins, drew.
#pragma once

#define REAL(ret, name, args, ...)                     \
  ({                                                   \
    static ret(*real) args;                            \
    if (!real) real = (ret(*) args)egl.proc(#name);    \
    real(__VA_ARGS__);                                 \
  })

// Makes the reader current, whose state is its own; use(c) is the way back.
static bool reading(struct gl* c) {
  use(c);
  REAL(void, glFlush, (void), );
  egl.bind(0x30A2 /*EGL_OPENGL_API*/);
  t_current = NULL;
  return egl.current(g_display, NULL, NULL, c->reader);
}

// The buffer over a surface's memory, whose first byte is that of the page the surface begins in, or 0
// where the GPU cannot have it. In a desktop context.
static GLuint pin(struct gl* c, IOSurfaceRef surface, uintptr_t* start) {
  static bool refused;
  struct pins* p = &c->pins;
  const IOSurfaceID id = IOSurfaceGetID(surface);
  *start = 0;
  for (int i = 0; i < kPins; i++) {
    if (!p->of[i].surface || IOSurfaceGetID(p->of[i].surface) != id) continue;
    *start = p->of[i].start;
    return p->of[i].buffer;
  }
  if (refused) return 0;
  const uintptr_t base = (uintptr_t)IOSurfaceGetBaseAddress(surface), page = base & ~(uintptr_t)4095;
  const GLenum memory = 0x9160;  // GL_EXTERNAL_VIRTUAL_MEMORY_BUFFER_AMD
  GLuint buffer = 0;
  GLint size = 0;
  REAL(void, glGenBuffers, (GLsizei, GLuint*), 1, &buffer);
  REAL(void, glBindBuffer, (GLenum, GLuint), memory, buffer);
  REAL(void, glBufferData, (GLenum, GLsizeiptr, const void*, GLenum), memory,
       (GLsizeiptr)(base - page + IOSurfaceGetAllocSize(surface)), (const void*)page, GL_DYNAMIC_DRAW);
  REAL(void, glGetBufferParameteriv, (GLenum, GLenum, GLint*), memory, GL_BUFFER_SIZE, &size);
  REAL(void, glBindBuffer, (GLenum, GLuint), memory, 0);
  if (!size) {
    const GLenum error = REAL(GLenum, glGetError, (void), );
    LOG("the GPU cannot have a surface's memory (%#x): frames are copied\n", error);
    REAL(void, glDeleteBuffers, (GLsizei, const GLuint*), 1, &buffer);
    refused = true;
    return 0;
  }
  struct pin* to = &p->of[p->next++ % kPins];
  if (to->surface) {
    REAL(void, glDeleteBuffers, (GLsizei, const GLuint*), 1, &to->buffer);
    CFRelease(to->surface);
  }
  *to = (struct pin){(IOSurfaceRef)CFRetain(surface), buffer, page};
  return *start = page, buffer;
}

static void unpin(struct gl* c) {
  if (!c->pins.next) return;
  // Not by the program's context, which another thread may have.
  egl.bind(0x30A2);
  t_current = NULL;
  const bool current = egl.current(g_display, NULL, NULL, c->reader);
  for (int i = 0; i < kPins; i++) {
    if (!c->pins.of[i].surface) continue;
    if (current) REAL(void, glDeleteBuffers, (GLsizei, const GLuint*), 1, &c->pins.of[i].buffer);
    CFRelease(c->pins.of[i].surface);
    c->pins.of[i].surface = NULL;
  }
}

// What is read of the bound framebuffer, into a plane of a surface. In a desktop context whose pack state
// is the caller's to set but for the buffer, which this leaves unbound. The GPU may be at it still where the
// caller takes `fence`, to wait for and destroy.
static void read_into(struct gl* c, IOSurfaceRef to, size_t plane, GLsizei width, GLsizei height, GLenum format,
                      GLenum type, void** fence) {
  uintptr_t start;
  IOSurfaceLock(to, 0, NULL);
  const uintptr_t at = (uintptr_t)IOSurfaceGetBaseAddressOfPlane(to, plane);
  const GLuint buffer = pin(c, to, &start);
  REAL(void, glBindBuffer, (GLenum, GLuint), GL_PIXEL_PACK_BUFFER, buffer);
  REAL(void, glReadPixels, (GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, void*), 0, 0, width, height, format, type,
       (void*)(at - start));
  REAL(void, glBindBuffer, (GLenum, GLuint), GL_PIXEL_PACK_BUFFER, 0);
  if (fence) *fence = buffer ? egl.fence(g_display, 0x30F9 /*EGL_SYNC_FENCE*/, NULL) : NULL;
  // Who reads the surface next knows no fence of Mesa's.
  if (buffer && !(fence && *fence)) REAL(void, glFinish, (void), );
  IOSurfaceUnlock(to, 0, NULL);
}

// ---- textures made of IOSurfaces ---------------------------------------------------------------------

// A renderbuffer made of one (EAGLContext alone) is a `texture` too, by the target GL_RENDERBUFFER: the two
// have names of their own.
struct texture {
  struct texture* next;
  const void* group;
  IOSurfaceRef surface;
  size_t plane;
  GLuint name, framebuffer;  // where it was attached last
  GLenum attachment;         // and is, or 0
  GLenum target, format, type;
  GLsizei width, height;
  uint32_t seed;  // the surface's, when the two were last alike
  bool drawn;     // into, since they were last alike
  uint32_t window;  // the window's surface whose last frame it is, which is another picture each time, or 0
  GLint internal;   // and the format it is given then
};
// The picture a window's surface shows, retained, by the surface's number. macOS's engine has it alone.
static IOSurfaceRef (*g_front)(uint32_t window);
static _Thread_local void* t_fence;  // of that picture, while the thread shows it: the GPU may be at it still
static struct texture* g_textures;
static os_unfair_lock g_textures_lock = OS_UNFAIR_LOCK_INIT;

static bool is(const struct texture* t, const void* group, GLuint name, bool buffer) {
  return t->group == group && t->name == name && (t->target == GL_RENDERBUFFER) == buffer;
}
static struct texture* find_texture(struct gl* c, GLuint name, bool buffer) {
  if (!name || !__atomic_load_n(&g_textures, __ATOMIC_RELAXED)) return NULL;
  os_unfair_lock_lock(&g_textures_lock);
  struct texture* t = g_textures;
  while (t && !is(t, c->group, name, buffer)) t = t->next;
  os_unfair_lock_unlock(&g_textures_lock);
  return t;
}
static struct texture* texture_of(struct gl* c, GLuint name) { return find_texture(c, name, false); }

// Forgets the texture (or renderbuffer) of a name, or without one all of the group's.
static void forget_one(const void* group, GLuint name, bool buffer) {
  if (!__atomic_load_n(&g_textures, __ATOMIC_RELAXED)) return;
  os_unfair_lock_lock(&g_textures_lock);
  for (struct texture **p = &g_textures, *t; (t = *p);) {
    if (name ? !is(t, group, name, buffer) : t->group != group) {
      p = &t->next;
      continue;
    }
    *p = t->next;
    CFRelease(t->surface);
    free(t);
  }
  os_unfair_lock_unlock(&g_textures_lock);
}

static void forget(const void* group, GLuint name) { forget_one(group, name, false); }
static void add_texture(struct texture* t);

static GLint row(const struct texture* t) {
  const size_t size = IOSurfaceGetBytesPerElementOfPlane(t->surface, t->plane);
  return size ? (GLint)(IOSurfaceGetBytesPerRowOfPlane(t->surface, t->plane) / size) : 0;
}

// The surface into the texture, given `internal` where it has no storage yet.
static bool take(struct gl* c, struct texture* t, GLint internal) {
  if (!reading(c)) return use(c), false;
  if (t->window && t_fence) egl.order(g_display, t_fence, 0);
  while (REAL(GLenum, glGetError, (void), )) {}
  uintptr_t start;
  IOSurfaceLock(t->surface, kIOSurfaceLockReadOnly, NULL);
  const uintptr_t at = (uintptr_t)IOSurfaceGetBaseAddressOfPlane(t->surface, t->plane);
  const GLuint buffer = pin(c, t->surface, &start);
  REAL(void, glBindBuffer, (GLenum, GLuint), GL_PIXEL_UNPACK_BUFFER, buffer);
  // A renderbuffer takes its pixels from a texture that is there for that.
  const bool rendered = t->target == GL_RENDERBUFFER;
  const GLenum target = rendered ? GL_TEXTURE_2D : t->target;
  GLuint name = t->name, buffers[2];
  GLint size = internal;
  if (rendered) {
    REAL(void, glGenTextures, (GLsizei, GLuint*), 1, &name);
    if (!size) size = GL_RGBA8;
  }
  REAL(void, glBindTexture, (GLenum, GLuint), target, name);
  REAL(void, glPixelStorei, (GLenum, GLint), GL_UNPACK_ALIGNMENT, 1);
  REAL(void, glPixelStorei, (GLenum, GLint), GL_UNPACK_ROW_LENGTH, row(t));
  if (size)
    REAL(void, glTexImage2D, (GLenum, GLint, GLint, GLsizei, GLsizei, GLint, GLenum, GLenum, const void*), target, 0,
         size, t->width, t->height, 0, t->format, t->type, (const void*)(at - start));
  else
    REAL(void, glTexSubImage2D, (GLenum, GLint, GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, const void*), target, 0,
         0, 0, t->width, t->height, t->format, t->type, (const void*)(at - start));
  if (rendered) {
    REAL(void, glBindRenderbuffer, (GLenum, GLuint), GL_RENDERBUFFER, t->name);
    if (internal)
      REAL(void, glRenderbufferStorage, (GLenum, GLenum, GLsizei, GLsizei), GL_RENDERBUFFER, (GLenum)internal, t->width, t->height);
    REAL(void, glGenFramebuffers, (GLsizei, GLuint*), 2, buffers);
    REAL(void, glBindFramebuffer, (GLenum, GLuint), GL_READ_FRAMEBUFFER, buffers[0]);
    REAL(void, glFramebufferTexture2D, (GLenum, GLenum, GLenum, GLuint, GLint), GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
         GL_TEXTURE_2D, name, 0);
    REAL(void, glBindFramebuffer, (GLenum, GLuint), GL_DRAW_FRAMEBUFFER, buffers[1]);
    REAL(void, glFramebufferRenderbuffer, (GLenum, GLenum, GLenum, GLuint), GL_DRAW_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
         GL_RENDERBUFFER, t->name);
    REAL(void, glBlitFramebuffer, (GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLbitfield, GLenum), 0, 0,
         t->width, t->height, 0, 0, t->width, t->height, GL_COLOR_BUFFER_BIT, GL_NEAREST);
    REAL(void, glBindFramebuffer, (GLenum, GLuint), GL_FRAMEBUFFER, 0);
    REAL(void, glDeleteFramebuffers, (GLsizei, const GLuint*), 2, buffers);
    REAL(void, glDeleteTextures, (GLsizei, const GLuint*), 1, &name);
  }
  const GLenum error = REAL(GLenum, glGetError, (void), );
  REAL(void, glBindTexture, (GLenum, GLuint), target, 0);
  REAL(void, glBindBuffer, (GLenum, GLuint), GL_PIXEL_UNPACK_BUFFER, 0);
  IOSurfaceUnlock(t->surface, kIOSurfaceLockReadOnly, NULL);
  t->seed = IOSurfaceGetSeed(t->surface);
  use(c);
  if (error) LOG("a surface as a texture, format %#x of type %#x: %#x\n", t->format, t->type, error);
  return !error;
}

// What was drawn into textures of surfaces, into the surfaces.
static void give(struct gl* c) {
  if (!__atomic_load_n(&g_textures, __ATOMIC_RELAXED)) return;
  bool read = false;
  c->drew = false;
  for (;;) {
    struct texture* t;
    os_unfair_lock_lock(&g_textures_lock);
    for (t = g_textures; t && (!t->drawn || t->group != c->group); t = t->next) {}
    if (t) t->drawn = false;
    os_unfair_lock_unlock(&g_textures_lock);
    if (!t || (!read && !reading(c))) break;
    read = true;
    if (!c->framebuffer) REAL(void, glGenFramebuffers, (GLsizei, GLuint*), 1, &c->framebuffer);
    REAL(void, glBindFramebuffer, (GLenum, GLuint), GL_READ_FRAMEBUFFER, c->framebuffer);
    if (t->target == GL_RENDERBUFFER)
      REAL(void, glFramebufferRenderbuffer, (GLenum, GLenum, GLenum, GLuint), GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
           GL_RENDERBUFFER, t->name);
    else
      REAL(void, glFramebufferTexture2D, (GLenum, GLenum, GLenum, GLuint, GLint), GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
           t->target, t->name, 0);
    REAL(void, glPixelStorei, (GLenum, GLint), 0x8758 /*GL_PACK_INVERT_MESA*/, 0);
    REAL(void, glPixelStorei, (GLenum, GLint), GL_PACK_ALIGNMENT, 1);
    REAL(void, glPixelStorei, (GLenum, GLint), GL_PACK_ROW_LENGTH, row(t));
    read_into(c, t->surface, t->plane, t->width, t->height, t->format, t->type, NULL);
    REAL(void, glFramebufferRenderbuffer, (GLenum, GLenum, GLenum, GLuint), GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0,
         GL_RENDERBUFFER, 0);
    t->seed = IOSurfaceGetSeed(t->surface);
  }
  use(c);
}

// Before a drawing function (gen_dispatch.py), the first since a flush or another framebuffer: what is
// attached to the framebuffer is drawn into, over what the surface has now.
static void draws(struct gl* c) {
  if (c->drew || !__atomic_load_n(&g_textures, __ATOMIC_RELAXED)) return;
  c->drew = true;
  GLint bound = 0;
  use(c);
  REAL(void, glGetIntegerv, (GLenum, GLint*), GL_FRAMEBUFFER_BINDING, &bound);
  while (bound) {
    os_unfair_lock_lock(&g_textures_lock);
    struct texture* t = g_textures;
    while (t && (t->drawn || !t->attachment || t->group != c->group || t->framebuffer != (GLuint)bound)) t = t->next;
    if (t) t->drawn = true;
    os_unfair_lock_unlock(&g_textures_lock);
    if (!t) return;
    if (t->seed != IOSurfaceGetSeed(t->surface)) take(c, t, 0);
  }
}

// A size for the unsized formats that are no 8 bits in desktop OpenGL as they are in OpenGL ES.
static GLint sized(GLint internal, GLenum format, GLenum type) {
  const int channels = format == GL_RED ? 0 : format == GL_RG ? 1 : format == GL_RGBA || format == GL_BGRA_EXT ? 2 : -1;
  const bool unsized = internal == (GLint)format || internal == GL_RGBA || internal == GL_RED || internal == GL_RG;
  if (channels < 0 || !unsized) return internal;
  // GL_RGBA16F and GL_RGBA32F by number, as macOS's gl.h has them only in ARB's name.
  static const GLint half[] = {GL_R16F, GL_RG16F, 0x881A}, whole[] = {GL_R32F, GL_RG32F, 0x8814},
                     bytes[] = {GL_R8, GL_RG8, GL_RGBA8};
  return type == GL_HALF_FLOAT ? half[channels] : type == GL_FLOAT ? whole[channels]
         : type == GL_UNSIGNED_BYTE ? bytes[channels] : internal;
}

// CGLTexImageIOSurface2D and EAGLContext's texImageIOSurface: the surface's id, then glTexImage2D's
// arguments and the plane.
static int texture(struct gl* c, const uint32_t* v) {
  GLint name = 0;
  const GLenum binding = v[1] == GL_TEXTURE_2D ? GL_TEXTURE_BINDING_2D : v[1] == 0x84F5 /*RECTANGLE*/ ? 0x84F6
                         : v[1] == GL_RENDERBUFFER ? GL_RENDERBUFFER_BINDING : 0;
  use(c);
  if (binding) REAL(void, glGetIntegerv, (GLenum, GLint*), binding, &name);
  IOSurfaceRef from = name ? IOSurfaceLookup(v[0]) : NULL;
  struct texture* t = from ? calloc(1, sizeof *t) : NULL;
  if (!t) {
    if (from) CFRelease(from);
    return kBadAttribute;
  }
  *t = (struct texture){.group = c->group, .surface = from, .plane = v[7], .name = (GLuint)name, .target = v[1],
                        .format = v[5], .type = v[6] == 0x8D61 /*HALF_FLOAT_OES*/ ? GL_HALF_FLOAT : v[6],
                        .width = (GLsizei)v[3], .height = (GLsizei)v[4]};
  forget_one(c->group, t->name, t->target == GL_RENDERBUFFER);
  if (!take(c, t, sized((GLint)v[2], t->format, t->type))) {
    CFRelease(from);
    free(t);
    return kBadAttribute;
  }
  add_texture(t);
  return 0;
}

static void add_texture(struct texture* t) {
  os_unfair_lock_lock(&g_textures_lock);
  t->next = g_textures;
  __atomic_store_n(&g_textures, t, __ATOMIC_RELEASE);
  os_unfair_lock_unlock(&g_textures_lock);
}

// How glTexImage2D takes a window's picture.
static void picture_format(IOSurfaceRef picture, GLenum* format, GLenum* type) {
  const uint32_t of = IOSurfaceGetPixelFormat(picture);
  *format = of == 'RGhA' ? GL_RGBA : GL_BGRA_EXT;
  *type = of == 'RGhA' ? GL_HALF_FLOAT : of == 'l10r' ? 0x8368 /*2_10_10_10_REV*/ : 0x8367 /*8_8_8_8_REV*/;
}

// The picture that the texture's window shows now, into the texture.
static bool follow(struct gl* c, struct texture* t) {
  IOSurfaceRef now = g_front(t->window);
  if (!now) return false;
  IOSurfaceRef before = t->surface;
  const GLsizei width = (GLsizei)IOSurfaceGetWidth(now), height = (GLsizei)IOSurfaceGetHeight(now);
  const bool same = before && t->width == width && t->height == height;
  t->surface = now, t->width = width, t->height = height;
  picture_format(now, &t->format, &t->type);
  const bool taken = take(c, t, same ? 0 : t->internal);
  if (before) CFRelease(before);
  return taken;
}

// A texture of a window's own surface: its number, then the target, the format and the size. AppKit copies a
// frame by it to the window's layer (NSCGLSurface).
__attribute__((unused)) static int texture_of_window(struct gl* c, const uint32_t* v) {
  GLint name = 0;
  const GLenum binding = v[1] == GL_TEXTURE_2D ? GL_TEXTURE_BINDING_2D : v[1] == 0x84F5 /*RECTANGLE*/ ? 0x84F6 : 0;
  use(c);
  if (binding) REAL(void, glGetIntegerv, (GLenum, GLint*), binding, &name);
  struct texture* t = name && g_front ? calloc(1, sizeof *t) : NULL;
  if (!t) return kBadAttribute;
  *t = (struct texture){.group = c->group, .name = (GLuint)name, .target = v[1], .window = v[0], .internal = (GLint)v[2]};
  forget_one(c->group, t->name, false);
  if (!follow(c, t)) {
    if (t->surface) CFRelease(t->surface);
    free(t);
    return kBadAttribute;
  }
  add_texture(t);
  return 0;
}

// ---- OpenGL's functions that have to do with them (gen_dispatch.py, OWN) -------------------------------

static void bind_texture(struct gl* c, GLenum target, GLuint name) {
  struct texture* t = texture_of(c, name);
  // Who else draws into the surface may leave no word of it: only what this program draws is known.
  if (t && t->window) follow(c, t);
  else if (t && !t->drawn && (!t->framebuffer || t->seed != IOSurfaceGetSeed(t->surface))) take(c, t, 0);
  use(c);
  REAL(void, glBindTexture, (GLenum, GLuint), target, name);
}
static void delete_textures(struct gl* c, GLsizei n, const GLuint* names) {
  for (GLsizei i = 0; names && i < n; i++)
    if (names[i]) forget(c->group, names[i]);
  use(c);
  REAL(void, glDeleteTextures, (GLsizei, const GLuint*), n, names);
}
// The table has one place for glDeleteShader, glDeleteProgram and glDeleteObjectARB, whose name is a pointer.
static void delete_object(struct gl* c, uintptr_t object) {
  const GLuint name = (GLuint)object;
  use(c);
  if (REAL(GLboolean, glIsProgram, (GLuint), name)) REAL(void, glDeleteProgram, (GLuint), name);
  else REAL(void, glDeleteShader, (GLuint), name);
}
static void bind_framebuffer(struct gl* c, GLenum target, GLuint name) {
  use(c);
  REAL(void, glBindFramebuffer, (GLenum, GLuint), target, name);
  c->drew = false;
}
// The bound framebuffer has `t` there now, where that is a surface's, and no longer what it had: AppKit has one
// framebuffer for all of a layer's surfaces.
static void attached(struct gl* c, GLenum target, GLenum attachment, struct texture* t) {
  if (target == GL_READ_FRAMEBUFFER) return;
  c->drew = false;
  if (!__atomic_load_n(&g_textures, __ATOMIC_RELAXED)) return;
  GLint bound = 0;
  REAL(void, glGetIntegerv, (GLenum, GLint*), GL_FRAMEBUFFER_BINDING, &bound);
  os_unfair_lock_lock(&g_textures_lock);
  for (struct texture* o = g_textures; o; o = o->next)
    if (o->group == c->group && o->framebuffer == (GLuint)bound && o->attachment == attachment) o->attachment = 0;
  if (t) t->framebuffer = (GLuint)bound, t->attachment = attachment;
  os_unfair_lock_unlock(&g_textures_lock);
}
static void framebuffer_texture(struct gl* c, GLenum target, GLenum attachment, GLenum kind, GLuint name, GLint level) {
  use(c);
  REAL(void, glFramebufferTexture2D, (GLenum, GLenum, GLenum, GLuint, GLint), target, attachment, kind, name, level);
  attached(c, target, attachment, texture_of(c, name));
}
static void framebuffer_renderbuffer(struct gl* c, GLenum target, GLenum attachment, GLenum kind, GLuint name) {
  use(c);
  REAL(void, glFramebufferRenderbuffer, (GLenum, GLenum, GLenum, GLuint), target, attachment, kind, name);
  attached(c, target, attachment, find_texture(c, name, true));
}
static void delete_renderbuffers(struct gl* c, GLsizei n, const GLuint* names) {
  for (GLsizei i = 0; names && i < n; i++)
    if (names[i]) forget_one(c->group, names[i], true);
  use(c);
  REAL(void, glDeleteRenderbuffers, (GLsizei, const GLuint*), n, names);
}
static void renderbuffer_storage(struct gl* c, GLenum target, GLenum internal, GLsizei width, GLsizei height) {
  use(c);
  if (__atomic_load_n(&g_textures, __ATOMIC_RELAXED)) {
    GLint name = 0;
    REAL(void, glGetIntegerv, (GLenum, GLint*), GL_RENDERBUFFER_BINDING, &name);
    if (name) forget_one(c->group, (GLuint)name, true);
  }
  REAL(void, glRenderbufferStorage, (GLenum, GLenum, GLsizei, GLsizei), target, internal, width, height);
}
static void flush(struct gl* c) {
  give(c);
  flushed(c);
  use(c);
  REAL(void, glFlush, (void), );
}
static void finish(struct gl* c) {
  give(c);
  flushed(c);
  use(c);
  REAL(void, glFinish, (void), );
}
// A texture given other pixels is no longer a surface's.
static void image_given(struct gl* c, GLenum target) {
  if (!__atomic_load_n(&g_textures, __ATOMIC_RELAXED)) return;
  GLint name = 0;
  if (target == GL_TEXTURE_2D || target == 0x84F5)
    REAL(void, glGetIntegerv, (GLenum, GLint*), target == GL_TEXTURE_2D ? GL_TEXTURE_BINDING_2D : 0x84F6, &name);
  if (name) forget(c->group, (GLuint)name);
}
