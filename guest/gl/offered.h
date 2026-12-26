// SPDX-License-Identifier: GPL-3.0-or-later

// What an engine says of itself: Mesa, but of the version Apple's OpenGL is of, and with those extensions
// alone whose functions Apple's framework has (offered.inc, gen_offered.py). A program looks at either before
// it takes a function out of the framework, and one it finds promised but not there it calls at address 0.
//
// An engine has defined kExtensions, what it adds, and gives its contexts `struct offered offered`, with the
// version set: 41 or 21 for macOS, 30, 20 or 11 for iOS.
#include "offered.inc"

#ifndef GL_NUM_EXTENSIONS  // <OpenGL/gl.h> ends before OpenGL 3
#define GL_MAJOR_VERSION 0x821B
#define GL_MINOR_VERSION 0x821C
#define GL_NUM_EXTENSIONS 0x821D
#endif

static int by_name(const void* a, const void* b) { return strcmp(a, *(const char* const*)b); }
static bool hidden(const char* name) {
  return bsearch(name, kHidden, sizeof kHidden / sizeof *kHidden, sizeof *kHidden, by_name) != NULL;
}

static GLint mesa_integer(GLenum name) {
  GLint n = 0;
  REAL(void, glGetIntegerv, (GLenum, GLint*), name, &n);
  return n;
}

// The extensions, in one string and each alone, made where they are first asked for.
static void offer(struct offered* o) {
  if (o->text) return;
  const bool each = o->version >= 30;  // a core context has them one by one alone
  const char* all = each ? "" : REAL(const char*, glGetString, (GLenum), GL_EXTENSIONS);
  const GLint n = each ? mesa_integer(GL_NUM_EXTENSIONS) : 0;
  size_t size = strlen(all ? all : "") + 1, most = kAdded + 1;
  for (GLint i = 0; i < n; i++) size += strlen(REAL(const char*, glGetStringi, (GLenum, GLuint), GL_EXTENSIONS, i)) + 1;
  for (int i = 0; i < kAdded; i++) size += strlen(kExtensions[i]) + 1;
  for (const char* p = all; p && *p; p++) most += *p == ' ' || !p[1];
  char* names = o->names = malloc(size);
  o->text = malloc(size);
  o->each = calloc(most + (size_t)n, sizeof *o->each);
  if (!names || !o->text || !o->each) abort();
  char *to = names, *end = o->text;
  *end = 0;
#define NAME(from, length)                                        \
  do {                                                            \
    memcpy(to, from, length), to[length] = 0;                     \
    if (!*to || hidden(to)) break;                                \
    end += sprintf(end, "%s%s", end > o->text ? " " : "", to);    \
    o->each[o->count++] = to, to += (length) + 1;                 \
  } while (0)
  for (const char* p = all; p && *p;) {
    const size_t length = strcspn(p, " ");
    NAME(p, length);
    p += length + (p[length] == ' ');
  }
  for (GLint i = 0; i < n; i++) {
    const char* p = REAL(const char*, glGetStringi, (GLenum, GLuint), GL_EXTENSIONS, i);
    NAME(p, strlen(p));
  }
  for (int i = 0; i < kAdded; i++) NAME(kExtensions[i], strlen(kExtensions[i]));
#undef NAME
}

// A version string of Mesa's, "OpenGL ES 3.2 Mesa 27.0", with another number for the first in it.
static const char* renumbered(char (*to)[160], const char* from, const char* number) {
  const size_t at = strcspn(from, "0123456789");
  if (!**to) snprintf(*to, sizeof *to, "%.*s%s%s", (int)at, from, number, from + at + strspn(from + at, "0123456789."));
  return *to;
}

static const GLubyte* string(struct gl* c, GLenum name) {
  use(c);
  struct offered* o = &c->offered;
  const char* own = REAL(const char*, glGetString, (GLenum), name);
  if (!own) return NULL;  // as for a core context's extensions, an error
  if (name == GL_EXTENSIONS) return offer(o), (const GLubyte*)o->text;
  char number[8];
  if (name == GL_VERSION && o->version != 11) {
    snprintf(number, sizeof number, "%d.%d", o->version / 10, o->version % 10);
    return (const GLubyte*)renumbered(&o->gl, own, number);
  }
  if (name == GL_SHADING_LANGUAGE_VERSION) {
    const char* language = o->version == 41 ? "4.10" : o->version == 30 ? "3.00" : o->version == 21 ? "1.20" : "1.00";
    return (const GLubyte*)renumbered(&o->language, own, language);
  }
  return (const GLubyte*)own;
}

static const GLubyte* string_at(struct gl* c, GLenum name, GLuint index) {
  use(c);
  if (name == GL_EXTENSIONS) {
    offer(&c->offered);
    if (index < c->offered.count) return (const GLubyte*)c->offered.each[index];
    index = ~0u;  // past the end for Mesa too
  }
  return REAL(const GLubyte*, glGetStringi, (GLenum, GLuint), name, index);
}

// Whether a number is one of these, and what it is then.
static bool offered_integer(struct gl* c, GLenum name, GLint* value) {
  if (name == GL_NUM_EXTENSIONS) offer(&c->offered);
  const GLint is = name == GL_MAJOR_VERSION ? c->offered.version / 10 : name == GL_MINOR_VERSION ? c->offered.version % 10
                   : name == GL_NUM_EXTENSIONS ? (GLint)c->offered.count : -1;
  if (is < 0 || !value) return false;
  *value = is;
  return true;
}
