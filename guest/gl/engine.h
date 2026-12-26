// SPDX-License-Identifier: GPL-3.0-or-later

// What the engines of macOS (glengine.c) and iOS (glengine_es.c) have in common: Apple's own engine,
// which every call goes on to where Mesa has no GPU, Mesa's EGL, and the table of OpenGL's functions.
// An engine defines kApple and kSlots before, and `struct gl` and use() after, then includes surface.h.
#pragma once
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <os/lock.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OUT __attribute__((visibility("default")))

// CGLError.h, by number: a bad attribute, context, drawable and allocation.
enum { kBadAttribute = 10000, kBadContext = 10004, kBadDrawable = 10005, kBadAlloc = 10016 };

// IDROID_GL_LOG=1 says what becomes of windows.
#define LOG(...)                                                             \
  do {                                                                       \
    if (getenv("IDROID_GL_LOG")) fprintf(stderr, "iDroid GL: " __VA_ARGS__); \
  } while (0)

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

// Surfaces whose memory is the GPU's too (surface.h), kept for the next frame: a window has two or three, and its
// layer as many.
enum { kPins = 8 };
struct pins {
  struct pin { IOSurfaceRef surface; GLuint buffer; uintptr_t start; } of[kPins];
  int next;
};

// What a context says it has (offered.h).
struct offered {
  int version;
  unsigned count;
  char *names, *text, gl[160], language[160];
  const char** each;
};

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
  // A fence, which any thread may wait for: made (display, kind, attributes), waited for by the program or by what
  // the GPU does next in the current context, and destroyed.
  void* (*fence)(EGLDisplay, unsigned, const intptr_t*);
  int (*wait)(EGLDisplay, void*, int, uint64_t);
  unsigned (*order)(EGLDisplay, void*, int);
  unsigned (*destroy_fence)(EGLDisplay, void*);
} egl;
static EGLDisplay g_display;
static void* g_table[kSlots];

// The functions of the table, each of which makes its context current and calls Mesa's: written by
// gen_dispatch.py from the SDK's headers.
struct gl;
static void use(struct gl* c);
static void bind_texture(struct gl* c, GLenum target, GLuint name);
static void delete_textures(struct gl* c, GLsizei n, const GLuint* names);
static void delete_object(struct gl* c, uintptr_t object);
static void bind_framebuffer(struct gl* c, GLenum target, GLuint name);
static void framebuffer_texture(struct gl* c, GLenum target, GLenum attachment, GLenum kind, GLuint name, GLint level);
static void framebuffer_renderbuffer(struct gl* c, GLenum target, GLenum attachment, GLenum kind, GLuint name);
static void delete_renderbuffers(struct gl* c, GLsizei n, const GLuint* names);
static void renderbuffer_storage(struct gl* c, GLenum target, GLenum internal, GLsizei width, GLsizei height);
static void draws(struct gl* c);
static void flush(struct gl* c);
static void finish(struct gl* c);
static void flushed(struct gl* c);  // what an engine has to do besides where its program flushes
static void image(struct gl* c, GLenum target, GLint level, GLint internal, GLsizei width, GLsizei height,
                  GLint border, GLenum format, GLenum type, const void* pixels);
static long none(void) { return 0; }
#include "dispatch.inc"

// Whether the program is arm64e, as Apple's own are. It is not the first image where libraries are put in
// beside it, as iDroid does for some of iOS's.
static bool program_is_arm64e(void) {
  for (uint32_t i = 0; i < _dyld_image_count(); i++) {
    const struct mach_header* h = _dyld_get_image_header(i);
    if (h && h->filetype == 2 /*MH_EXECUTE*/) return (h->cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E;
  }
  return false;
}

static bool native(void) {
  static bool ok;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    // Apple's own programs take only arm64e libraries, which are beside the others, in arm64e/. It is the
    // program that counts: dyld takes this file's arm64e half in an arm64 one too, its keys off.
    const char* path = getenv("IDROID_GL_DRIVER");
    const char* name = path ? strrchr(path, '/') : NULL;
    char other[1024];
    if (name && program_is_arm64e() &&
        snprintf(other, sizeof other, "%.*s/arm64e%s", (int)(name - path), path, name) < (int)sizeof other)
      path = other;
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
        {"eglGetError", (void**)&egl.error}, {"eglCreateSync", (void**)&egl.fence},
        {"eglClientWaitSync", (void**)&egl.wait}, {"eglWaitSync", (void**)&egl.order},
        {"eglDestroySync", (void**)&egl.destroy_fence}};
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
