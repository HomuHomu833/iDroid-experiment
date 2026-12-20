// SPDX-License-Identifier: GPL-3.0-or-later
#include <arm_neon.h>
#include <jni.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/mman.h>
#include <string.h>

// For source triples a b c, the two destination centres lie at
// a + (b-a)/4 and c + (b-c)/4. Round once per axis.
static inline uint8x16_t blend(uint8x16_t a, uint8x16_t b) {
  return vrhaddq_u8(a, vhaddq_u8(a, b));
}

static inline uint8x16x2_t pair(const uint8_t* row, int uv) {
  uint8x16_t a, b, c;
  if (uv) {
    uint16x8x3_t pixels = vld3q_u16((const uint16_t*)row);
    a = vreinterpretq_u8_u16(pixels.val[0]);
    b = vreinterpretq_u8_u16(pixels.val[1]);
    c = vreinterpretq_u8_u16(pixels.val[2]);
  } else {
    uint8x16x3_t pixels = vld3q_u8(row);
    a = pixels.val[0];
    b = pixels.val[1];
    c = pixels.val[2];
  }
  uint8x16x2_t output = {{blend(a, b), blend(c, b)}};
  return output;
}

static inline void store(uint8_t* dst, uint8x16x2_t a, uint8x16x2_t b, int uv) {
  uint8x16_t left = blend(a.val[0], b.val[0]), right = blend(a.val[1], b.val[1]);
  if (uv) {
    uint16x8x2_t pixels = {{vreinterpretq_u16_u8(left), vreinterpretq_u16_u8(right)}};
    vst2q_u16((uint16_t*)dst, pixels);
  } else {
    uint8x16x2_t pixels = {{left, right}};
    vst2q_u8(dst, pixels);
  }
}

static void scale(uint8_t* dst, const uint8_t* src, int w, int h, int uv) {
  int out = w / 3 * 2;
  for (int y = 0; y < h; y += 3) {
    for (int x = 0; x < w; x += 48) {
      uint8x16x2_t a = pair(src + x, uv);
      uint8x16x2_t b = pair(src + w + x, uv);
      uint8x16x2_t c = pair(src + 2 * w + x, uv);
      store(dst + (x / 3) * 2, a, b, uv);
      store(dst + out + (x / 3) * 2, c, b, uv);
    }
    dst += 2 * out;
    src += 3 * w;
  }
}

// Convert full range to 420v/x420 with the same integer rounding as AvcProtocol.
// The spans are constant at each call site so clang can vectorize the loops.
static inline void video_row(uint8_t* dst, const uint8_t* src, size_t bytes,
    int ten, int full, int chroma) {
  if (!full) {
    memcpy(dst, src, bytes);
  } else if (ten) {
    const unsigned span = chroma ? 896 : 876;
    for (size_t i = 0; i < bytes; i += 2) {
      uint16_t input, output;
      memcpy(&input, src + i, 2);
      output = (uint16_t)((64 + ((input >> 6) * span + 511) / 1023) << 6);
      memcpy(dst + i, &output, 2);
    }
  } else {
    const unsigned span = chroma ? 224 : 219;
    for (size_t i = 0; i < bytes; i++)
      dst[i] = (uint8_t)(16 + (src[i] * span + 127) / 255);
  }
}

// The caller passes slices starting at the crop. Only the final Cr sample in
// each row needs its own view, since the Cb buffer can end before that sample.
JNIEXPORT jboolean JNICALL Java_dev_idroid_panel_AvcProtocol_packNative(JNIEnv* env, jclass type,
    jobject dst, jint offset, jobject y, jint ry, jobject u, jint ru, jobject v, jint rv,
    jint w, jint h, jboolean ten, jboolean full) {
  (void)type;
  if (w <= 0 || h <= 0 || w > 4096 || h > 4096 || ((w | h) & 1)) return JNI_FALSE;
  const int unit = ten ? 2 : 1, row = w * unit, size = row * h;
  if (ry < row || ru < row || rv < row || offset < size ||
      (*env)->GetDirectBufferCapacity(env, dst) < (jlong)offset + size / 2 ||
      (*env)->GetDirectBufferCapacity(env, y) < (jlong)(h - 1) * ry + row ||
      (*env)->GetDirectBufferCapacity(env, u) < (jlong)(h / 2 - 1) * ru + row - unit ||
      (*env)->GetDirectBufferCapacity(env, v) < (jlong)(h / 2 - 1) * rv + row - unit)
    return JNI_FALSE;
  uint8_t* out = (*env)->GetDirectBufferAddress(env, dst);
  const uint8_t* py = (*env)->GetDirectBufferAddress(env, y);
  const uint8_t* pu = (*env)->GetDirectBufferAddress(env, u);
  const uint8_t* pv = (*env)->GetDirectBufferAddress(env, v);
  if (!out || !py || !pu || !pv) return JNI_FALSE;
  if (ry == row) {
    video_row(out, py, size, ten, full, 0);
  } else {
    for (size_t i = 0; i < (size_t)h; i++)
      video_row(out + i * row, py + i * ry, row, ten, full, 0);
  }
  out += offset;
  for (size_t i = 0; i < (size_t)h / 2; i++) {
    video_row(out, pu + i * ru, row - unit, ten, full, 1);
    video_row(out + row - unit, pv + i * rv + row - 2 * unit, unit, ten, full, 1);
    out += row;
  }
  return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL Java_dev_idroid_panel_CameraYuv_sameBytes(JNIEnv* env, jclass type,
    jobject a, jint first, jobject b, jint second, jint length) {
  (void)type;
  if (first < 0 || second < 0 || length <= 0 ||
      (*env)->GetDirectBufferCapacity(env, a) < (jlong)first + length ||
      (*env)->GetDirectBufferCapacity(env, b) < (jlong)second + length)
    return JNI_FALSE;
  const uint8_t* u = (*env)->GetDirectBufferAddress(env, a);
  const uint8_t* v = (*env)->GetDirectBufferAddress(env, b);
  if (!u || !v) return JNI_FALSE;
  // Two views of the same decoder memory need no reads at all.
  return u + first == v + second || memcmp(u + first, v + second, (size_t)length) == 0;
}

JNIEXPORT jboolean JNICALL Java_dev_idroid_panel_VideoFrames_reduce(JNIEnv* env, jclass type,
    jobject dst, jobject y, jobject u, jobject v, jint w, jint h) {
  (void)type;
  if (w <= 0 || h <= 0 || w > 4096 || h > 4096 || w % 48 || h % 6) return JNI_FALSE;
  uint8_t* planeY = (*env)->GetDirectBufferAddress(env, y);
  uint8_t* planeU = (*env)->GetDirectBufferAddress(env, u);
  uint8_t* planeV = (*env)->GetDirectBufferAddress(env, v);
  uint8_t* out = (*env)->GetDirectBufferAddress(env, dst);
  int source = w * h, luma = w / 3 * 2 * (h / 3 * 2);
  if (!out || !planeY || !planeU || !planeV || ((uintptr_t)planeU & 1) || ((uintptr_t)out & 1) ||
      (*env)->GetDirectBufferCapacity(env, y) < source ||
      (*env)->GetDirectBufferCapacity(env, u) < source / 2 - 1 ||
      (*env)->GetDirectBufferCapacity(env, v) < source / 2 - 1 || planeV != planeU + 1 ||
      (*env)->GetDirectBufferCapacity(env, dst) < luma + luma / 2)
    return JNI_FALSE;
  scale(out, planeY, w, h, 0);
  scale(out + luma, planeU, w, h / 2, 1);
  return JNI_TRUE;
}

JNIEXPORT jobject JNICALL Java_dev_idroid_panel_VideoFrames_map(JNIEnv* e, jclass type, jint fd, jint bytes) {
  (void)type;
  if (fd < 0 || bytes <= 0) return NULL;
  void* p = mmap(NULL, (size_t)bytes, PROT_WRITE | PROT_READ, MAP_SHARED, fd, 0);
  if (p == MAP_FAILED) return NULL;
  jobject result = (*e)->NewDirectByteBuffer(e, p, bytes);
  if (!result) munmap(p, (size_t)bytes);
  return result;
}

JNIEXPORT void JNICALL Java_dev_idroid_panel_VideoFrames_unmap(JNIEnv* e, jclass type, jobject data) {
  (void)type;
  void* p = (*e)->GetDirectBufferAddress(e, data);
  jlong bytes = (*e)->GetDirectBufferCapacity(e, data);
  if (p && bytes > 0) munmap(p, (size_t)bytes);
}
