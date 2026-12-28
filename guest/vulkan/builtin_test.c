// SPDX-License-Identifier: GPL-3.0-or-later

// Checks builtin.c in a program so large that no free memory beside it is in a branch's reach of its
// functions (Shadow Engine's iOS build). In the guest's macOS, with Apple's clang:
//
//   clang -arch arm64 -dynamiclib -DLIBRARY builtin.c builtin_test.c -o /Users/darwin/t/libMoltenVK.dylib
//   clang -arch arm64 -O1 builtin_test.c -o /Users/darwin/t/builtin_test
//   ikernel --root ROOT --scratch DIR --moltenvk /Users/darwin/t/libMoltenVK.dylib /Users/darwin/t/builtin_test
#include <stdio.h>

#ifdef LIBRARY
enum { kWhose = 2 };
#define WORK(x) (x)
#else
enum { kWhose = 1 };
static volatile int g_work;
#define WORK(x) (g_work += (x), g_work *= 3, g_work ^= (x), g_work -= 7, g_work = 0, (x))  // long enough for a jump
#endif
#define FUNCTION __attribute__((noinline, visibility("default"))) int

FUNCTION vkCreateInstance(void) { return WORK(kWhose); }
FUNCTION vkGetBufferOpaqueCaptureAddress(void) { return kWhose; }  // two instructions
FUNCTION vkGetDeviceMemoryOpaqueCaptureAddress(void) { return kWhose + 10; }
FUNCTION vkCmdDraw(void) { return WORK(kWhose + 20); }
FUNCTION vkGetMoltenVKConfigurationMVK(void) { return WORK(kWhose + 30); }

#ifndef LIBRARY
// 75 MB of code and 70 MB of data after it: the first free memory is past a branch's 128 MB.
__asm__(".section __TEXT,__large\n.space 75 << 20\n.text\n");
static char g_large[70 << 20];
static int own(void) { return WORK(5); }

int main(void) {
  int (*volatile f[])(void) = {vkCreateInstance, vkGetBufferOpaqueCaptureAddress, vkGetDeviceMemoryOpaqueCaptureAddress,
                               vkCmdDraw, vkGetMoltenVKConfigurationMVK, own};
  static const int want[] = {2, 2, 12, 22, 32, 5};
  *(volatile char*)&g_large[sizeof g_large - 1] = 1;
  int bad = 0;
  for (int i = 0; i < 6; i++) {
    const int got = f[i]();
    if (got != want[i]) printf("FAIL function %d: %d, not %d\n", i, got, want[i]), bad = 1;
  }
  puts(bad ? "FAILED" : "done");
  return bad;
}
#endif
