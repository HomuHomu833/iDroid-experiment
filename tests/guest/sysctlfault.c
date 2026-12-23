// SPDX-License-Identifier: GPL-3.0-or-later

// sysctl and sysctlbyname given unmapped or read-only guest pointers return EFAULT
// instead of faulting inside ikernel.
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <unistd.h>

// Darwin libc entrypoints corresponding to B_sysctl (202) and B_sysctlbyname (274) in
// kernel/gen/trap_names.inc, generated from XNU's syscall table by tools/gen_trap_names.py.
extern int __sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
extern int __sysctlbyname(const char* name, size_t namelen, void* oldp, size_t* oldlenp, void* newp,
                          size_t newlen);

int main(void) {
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  void* ro = mmap(NULL, page, PROT_READ, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(bad != MAP_FAILED && ro != MAP_FAILED);

  int mib[2] = {CTL_HW, HW_NCPU};
  int val = 0;
  size_t len = sizeof val;
  assert(__sysctl(mib, 2, &val, &len, NULL, 0) == 0 && val > 0);

  errno = 0;
  assert(__sysctl(bad, 2, &val, &len, NULL, 0) == -1 && errno == EFAULT);
  len = sizeof val;
  errno = 0;
  assert(__sysctl(mib, 2, bad, &len, NULL, 0) == -1 && errno == EFAULT);
  len = sizeof val;
  errno = 0;
  assert(__sysctl(mib, 2, ro, &len, NULL, 0) == -1 && errno == EFAULT);

  int n2o[2] = {0, 3};
  int oid[8];
  size_t olen = sizeof oid;
  errno = 0;
  assert(__sysctl(n2o, 2, oid, &olen, bad, 7) == -1 && errno == EFAULT);

  val = 0;
  len = sizeof val;
  assert(__sysctlbyname("hw.ncpu", 7, &val, &len, NULL, 0) == 0 && val > 0);
  len = sizeof val;
  errno = 0;
  assert(__sysctlbyname(bad, 7, &val, &len, NULL, 0) == -1 && errno == EFAULT);
  len = sizeof val;
  errno = 0;
  assert(__sysctlbyname("hw.ncpu", 7, bad, &len, NULL, 0) == -1 && errno == EFAULT);
  len = sizeof val;
  errno = 0;
  assert(__sysctlbyname("hw.ncpu", 7, ro, &len, NULL, 0) == -1 && errno == EFAULT);

  printf("done\n");
  return 0;
}
