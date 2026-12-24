// SPDX-License-Identifier: GPL-3.0-or-later

// What libpthread takes from the kernel's answer to bsdthread_register, seen from outside:
// the policy of a mutex that asked for none, and where the stacks of new threads go (the
// kernel's hint puts them by the main thread's).

#include <pthread.h>
#include <stdint.h>

#include "abi.h"

static void* stack_top(void* arg) {
  *(uintptr_t*)arg = (uintptr_t)pthread_get_stackaddr_np(pthread_self());
  return NULL;
}

int main(void) {
  pthread_mutexattr_t attr;
  int policy = -1;
  pthread_mutexattr_init(&attr);
  int result = pthread_mutexattr_getpolicy_np(&attr, &policy);
  REC("default mutex policy", "return %d policy %d", result, policy);
  pthread_mutexattr_destroy(&attr);

  // The main thread's stack and the hint are slid, so only the distance is recorded, against
  // a bound far above the few stacks there are.
  uintptr_t top = 0, main_top = (uintptr_t)pthread_get_stackaddr_np(pthread_self());
  pthread_t thread;
  result = pthread_create(&thread, NULL, stack_top, &top);
  if (result == 0) pthread_join(thread, NULL);
  uintptr_t apart = top > main_top ? top - main_top : main_top - top;
  REC("a thread's stack", "create %d, %s the main thread's", result,
      apart < (256u << 20) ? "within 256 MB of" : "far from");
  ABI_END();
  return 0;
}
