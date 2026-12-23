// SPDX-License-Identifier: GPL-3.0-or-later

// bsdthread_create given an unmapped or read-only pthread pointer returns EFAULT
// instead of faulting inside ikernel.
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

// Origin of these constants:
// - BSD_bsdthread_create (360) matches B_bsdthread_create in kernel/gen/trap_names.inc,
//   generated from XNU's syscall table by tools/gen_trap_names.py.
// - PTHREAD_START_CUSTOM (0x01000000) from XNU bsd/sys/pthread_shims.h.
#define BSD_bsdthread_create 360
#define PTHREAD_START_CUSTOM 0x01000000u

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int sys_bsdthread_create(uint64_t func, uint64_t arg, void* stack, void* pthread,
                                uint32_t flags) {
  return syscall(BSD_bsdthread_create, func, arg, stack, pthread, flags);
}
#pragma clang diagnostic pop

static void* worker(void* arg) { return (void*)((uintptr_t)arg + 1); }

int main(void) {
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  void* ro = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(bad != MAP_FAILED && ro != MAP_FAILED);

  errno = 0;
  assert(sys_bsdthread_create(0x100000000ULL, 0, bad, bad, PTHREAD_START_CUSTOM) == -1 &&
         errno == EFAULT);
  errno = 0;
  assert(sys_bsdthread_create(0x100000000ULL, 0, ro, ro, PTHREAD_START_CUSTOM) == -1 &&
         errno == EFAULT);

  pthread_t t;
  void* out = NULL;
  assert(pthread_create(&t, NULL, worker, (void*)41) == 0);
  assert(pthread_join(t, &out) == 0 && out == (void*)42);

  printf("done\n");
  return 0;
}
