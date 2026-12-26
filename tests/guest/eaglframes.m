// SPDX-License-Identifier: GPL-3.0-or-later
// OpenGL ES as a program of iOS uses it: contexts, a layer's renderbuffer drawn into and presented, what
// Apple's OpenGL ES has of its own (BGRA pixels in an RGBA texture, the multisample resolve, PVRTC), textures
// made of pictures (CVOpenGLESTextureCache), and objects two contexts share. True of Apple's engine and of
// iDroid's (guest/gl/glengine_es.c), for which:
//   scripts/test-gpu.sh --opengl -e IDROID_GL_DRIVER=/usr/local/lib/idroid/gl/libEGL.1.dylib
//       /usr/local/bin/eaglframes
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <OpenGLES/EAGL.h>
#import <OpenGLES/EAGLDrawable.h>
#import <OpenGLES/ES3/gl.h>
#import <OpenGLES/ES2/glext.h>  // Apple's multisample calls: ES3/glext.h has not got them
#import <OpenGLES/ES3/glext.h>
#import <QuartzCore/QuartzCore.h>

static int failures;
static void check(const char* what, bool ok) {
  printf("%-52s %s\n", what, ok ? "ok" : "FAIL");
  fflush(stdout);
  if (!ok) failures++;
}

static GLuint program(const char* vertex, const char* fragment) {
  const char* source[] = {vertex, fragment};
  GLuint p = glCreateProgram();
  for (int i = 0; i < 2; i++) {
    GLuint s = glCreateShader(i ? GL_FRAGMENT_SHADER : GL_VERTEX_SHADER);
    glShaderSource(s, 1, &source[i], NULL);
    glCompileShader(s);
    glAttachShader(p, s);
  }
  glBindAttribLocation(p, 0, "at");
  glLinkProgram(p);
  GLint linked = 0;
  glGetProgramiv(p, GL_LINK_STATUS, &linked);
  check("shaders", linked);
  return p;
}

static uint32_t pixel(int x, int y) {
  uint32_t p = 0;
  glReadPixels(x, y, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, &p);
  return p;
}

enum { kWide = 100, kHigh = 60 };
static uint32_t* row(CVPixelBufferRef picture, int y) {
  return (uint32_t*)((uint8_t*)CVPixelBufferGetBaseAddress(picture) + (size_t)y * CVPixelBufferGetBytesPerRow(picture));
}

// A picture's texture drawn with the program in use: its pixels, those it has after they change, and what
// is drawn into it. Leaves its own framebuffer and texture bound.
static void of_a_picture(EAGLContext* context) {
  CVPixelBufferRef picture = NULL;
  CVOpenGLESTextureCacheRef cache = NULL;
  CVOpenGLESTextureRef texture = NULL;
  CVPixelBufferCreate(NULL, kWide, kHigh, kCVPixelFormatType_32BGRA,
                      (__bridge CFDictionaryRef)@{(id)kCVPixelBufferIOSurfacePropertiesKey : @{}}, &picture);
  CVOpenGLESTextureCacheCreate(NULL, NULL, context, NULL, &cache);
  static uint32_t got[kWide * kHigh];
  for (uint32_t round = 0; round < 2; round++) {
    CVPixelBufferLockBaseAddress(picture, 0);
    for (int i = 0; i < kWide * kHigh; i++)
      row(picture, i / kWide)[i % kWide] = 0xff000000u | (uint32_t)(i % kWide) << 16 | (uint32_t)(i / kWide) << 8 | round;
    CVPixelBufferUnlockBaseAddress(picture, 0);
    if (!round)
      CVOpenGLESTextureCacheCreateTextureFromImage(NULL, cache, picture, NULL, GL_TEXTURE_2D, GL_RGBA, kWide, kHigh,
                                                   GL_BGRA, GL_UNSIGNED_BYTE, 0, &texture);
    if (!texture) return check("a picture's texture", false);
    glBindTexture(GL_TEXTURE_2D, CVOpenGLESTextureGetName(texture));
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glViewport(0, 0, kWide, kHigh);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    glReadPixels(0, 0, kWide, kHigh, GL_RGBA, GL_UNSIGNED_BYTE, got);
    int right = 0;
    for (int i = 0; i < kWide * kHigh; i++)
      right += got[i] == (0xff000000u | round << 16 | (uint32_t)(i / kWide) << 8 | (uint32_t)(i % kWide));
    check(round ? "it follows the picture" : "a picture's texture, every pixel", right == kWide * kHigh);
  }
  GLuint framebuffer;
  glBindTexture(GL_TEXTURE_2D, 0);
  glGenFramebuffers(1, &framebuffer);
  glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
  glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, CVOpenGLESTextureGetName(texture), 0);
  check("it can be drawn into", glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE);
  glClearColor(1, 0.2f, 0, 1);
  glClear(GL_COLOR_BUFFER_BIT);
  glFlush();
  CVPixelBufferLockBaseAddress(picture, kCVPixelBufferLock_ReadOnly);
  int right = 0;
  for (int i = 0; i < kWide * kHigh; i++) right += row(picture, i / kWide)[i % kWide] == 0xffff3300u;
  CVPixelBufferUnlockBaseAddress(picture, kCVPixelBufferLock_ReadOnly);
  check("the picture has what is drawn", right == kWide * kHigh);
  CFRelease(texture);
  CFRelease(cache);
  CVPixelBufferRelease(picture);
}

int main(void) {
  @autoreleasepool {
    enum { kWidth = 128, kHeight = 96 };
    for (int api = kEAGLRenderingAPIOpenGLES3; api >= kEAGLRenderingAPIOpenGLES1; api--) {
      EAGLContext* c = [[EAGLContext alloc] initWithAPI:(EAGLRenderingAPI)api];
      [EAGLContext setCurrentContext:c];
      const char* version = (const char*)glGetString(GL_VERSION);
      printf("API %d: %s, %s\n", api, version ?: "none", (const char*)glGetString(GL_RENDERER) ?: "none");
      check("a context", c && version);
    }
    EAGLContext* c = [[EAGLContext alloc] initWithAPI:kEAGLRenderingAPIOpenGLES2];
    [EAGLContext setCurrentContext:c];
    if (!c) return 1;

    CAEAGLLayer* layer = [CAEAGLLayer layer];
    layer.bounds = CGRectMake(0, 0, kWidth, kHeight);
    layer.opaque = YES;
    GLuint color, framebuffer;
    glGenRenderbuffers(1, &color);
    glBindRenderbuffer(GL_RENDERBUFFER, color);
    const BOOL stored = [c renderbufferStorage:GL_RENDERBUFFER fromDrawable:layer];
    GLint width = 0, height = 0;
    glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_WIDTH, &width);
    glGetRenderbufferParameteriv(GL_RENDERBUFFER, GL_RENDERBUFFER_HEIGHT, &height);
    check("a layer's storage", stored && width == kWidth && height == kHeight);
    glGenFramebuffers(1, &framebuffer);
    glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, color);
    check("a framebuffer of it", glCheckFramebufferStatus(GL_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE);

    // Four texels, given as BGRA: red and green below, blue and white above.
    const uint32_t texels[] = {0xffff0000, 0xff00ff00, 0xff0000ff, 0xffffffff};
    GLuint texture;
    glGenTextures(1, &texture);
    glBindTexture(GL_TEXTURE_2D, texture);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 2, 2, 0, GL_BGRA_EXT, GL_UNSIGNED_BYTE, texels);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    check("BGRA pixels into an RGBA texture", glGetError() == GL_NO_ERROR);
    glUseProgram(program("attribute vec2 at; varying highp vec2 t;"
                         "void main() { t = at * 0.5 + 0.5; gl_Position = vec4(at, 0.0, 1.0); }",
                         "varying highp vec2 t; uniform sampler2D s; void main() { gl_FragColor = texture2D(s, t); }"));
    const GLfloat corners[] = {-1, -1, 3, -1, -1, 3};
    glEnableVertexAttribArray(0);
    glVertexAttribPointer(0, 2, GL_FLOAT, GL_FALSE, 0, corners);
    glViewport(0, 0, kWidth, kHeight);

    int presented = 0;
    for (int i = 0; i < 20; i++) {
      glClear(GL_COLOR_BUFFER_BIT);
      glDrawArrays(GL_TRIANGLES, 0, 3);
      presented += [c presentRenderbuffer:GL_RENDERBUFFER];
    }
    check("20 frames presented", presented == 20);
    glClear(GL_COLOR_BUFFER_BIT);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    check("the picture", pixel(10, 10) == 0xff0000ff && pixel(100, 10) == 0xff00ff00 &&
                         pixel(10, 80) == 0xffff0000 && pixel(100, 80) == 0xffffffff);

    GLuint samples, multisampled;
    glGenFramebuffers(1, &multisampled);
    glBindFramebuffer(GL_FRAMEBUFFER, multisampled);
    glGenRenderbuffers(1, &samples);
    glBindRenderbuffer(GL_RENDERBUFFER, samples);
    glRenderbufferStorageMultisampleAPPLE(GL_RENDERBUFFER, 4, GL_RGBA8, kWidth, kHeight);
    glFramebufferRenderbuffer(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_RENDERBUFFER, samples);
    glClearColor(1, 0, 1, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    glBindFramebuffer(GL_DRAW_FRAMEBUFFER_APPLE, framebuffer);
    glBindFramebuffer(GL_READ_FRAMEBUFFER_APPLE, multisampled);
    glResolveMultisampleFramebufferAPPLE();
    glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);
    check("Apple's multisample resolve", pixel(60, 50) == 0xffff00ff);

    if (strstr((const char*)glGetString(GL_EXTENSIONS), "GL_IMG_texture_compression_pvrtc")) {
      uint8_t red[32];
      for (int i = 0; i < 4; i++) memcpy(red + 8 * i, "\0\0\0\0\0\xfc\0\xfc", 8);
      GLuint pvrtc;
      glGenTextures(1, &pvrtc);
      glBindTexture(GL_TEXTURE_2D, pvrtc);
      glCompressedTexImage2D(GL_TEXTURE_2D, 0, GL_COMPRESSED_RGBA_PVRTC_4BPPV1_IMG, 8, 8, 0, sizeof red, red);
      glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
      glDrawArrays(GL_TRIANGLES, 0, 3);
      check("a PVRTC texture", pixel(60, 50) == 0xff0000ff);
    } else {
      check("PVRTC is there", false);
    }
    of_a_picture(c);
    glBindFramebuffer(GL_FRAMEBUFFER, framebuffer);

    @autoreleasepool {
      EAGLContext* second = [[EAGLContext alloc] initWithAPI:kEAGLRenderingAPIOpenGLES2 sharegroup:c.sharegroup];
      [EAGLContext setCurrentContext:second];
      check("a second context of the group has the texture", second && glIsTexture(texture));
      [EAGLContext setCurrentContext:c];
    }
    check("the first has it when that one is gone", glIsTexture(texture));
    check("no error", glGetError() == GL_NO_ERROR);
  }
  if (!failures) printf("done\n");
  return failures != 0;
}
