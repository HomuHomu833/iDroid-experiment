// SPDX-License-Identifier: GPL-3.0-or-later

// A small BSD call given a pointer that is not mapped answers EFAULT, as XNU's copyin/copyout
// does, and the process goes on: getrusage, gethostuuid, memorystatus_get_level and
// iopolicysys. A good pointer still gets its answer. csrctl is ENOSYS whatever its pointer:
// CONFIG_CSR is in macOS's kernel configuration alone (tests/guest/nosys.c).
#include <TargetConditionals.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

// The BSD numbers are called directly: syscall(2) is deprecated on Darwin, and gethostuuid
// (142), memorystatus_get_level (453) and csrctl (483) are not all in the iOS SDK's headers,
// so no libc wrapper stands between the pointer and the kernel's EFAULT.
// Origin of these numbers: the BSD system call numbers in kernel/gen/trap_names.inc
// (B_gethostuuid, B_iopolicysys, B_memorystatus_get_level, B_csrctl), which
// tools/gen_trap_names.py generates from XNU's system call table. The four values below
// (142, 322, 453, 483) agree with that table.
#define BSD_read 3
#define BSD_write 4
#define BSD_readv 120
#define BSD_writev 121
#define BSD_gethostuuid 142
#define BSD_pread 153
#define BSD_pwrite 154
#define BSD_thread_selfcounts 186
#define BSD_iopolicysys 322
#define BSD_auditon 351
#define BSD_getaudit_addr 357
#define BSD_memorystatus_get_level 453
#define BSD_csrctl 483
#define BSD_preadv 540
#define BSD_pwritev 541
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static long bsd(int number, long a, long b, long c) { return syscall(number, a, b, c); }
static long bsd4(int number, long a, long b, long c, long d) { return syscall(number, a, b, c, d); }
#pragma clang diagnostic pop

static void check_io_bounds(void* bad, void* ro) {
  char path[] = "/tmp/idroid-miscfault-io-XXXXXX";
  int fd = mkstemp(path);
  assert(fd >= 0);
  unlink(path);

  const char msg[] = "hello world";
  assert(bsd(BSD_write, fd, (long)msg, 11) == 11);
  assert(bsd4(BSD_pwrite, fd, (long)msg, 11, 0) == 11);

  char buf[16] = {0};
  assert(bsd4(BSD_pread, fd, (long)buf, 11, 0) == 11);
  assert(lseek(fd, 0, SEEK_SET) == 0);
  assert(bsd(BSD_read, fd, (long)buf, 11) == 11);

  char w1[] = "hello ", w2[] = "world";
  struct iovec wiov[2] = {{.iov_base = w1, .iov_len = 6}, {.iov_base = w2, .iov_len = 5}};
  assert(bsd4(BSD_pwritev, fd, (long)wiov, 2, 0) == 11);
  assert(lseek(fd, 0, SEEK_SET) == 0);
  assert(bsd(BSD_writev, fd, (long)wiov, 2) == 11);
  char r1[6] = {0}, r2[5] = {0};
  struct iovec riov[2] = {{.iov_base = r1, .iov_len = 6}, {.iov_base = r2, .iov_len = 5}};
  assert(bsd4(BSD_preadv, fd, (long)riov, 2, 0) == 11);
  assert(__builtin_memcmp(r1, "hello ", 6) == 0 && __builtin_memcmp(r2, "world", 5) == 0);
  __builtin_memset(r1, 0, sizeof r1);
  __builtin_memset(r2, 0, sizeof r2);
  assert(lseek(fd, 0, SEEK_SET) == 0);
  assert(bsd(BSD_readv, fd, (long)riov, 2) == 11);
  assert(__builtin_memcmp(r1, "hello ", 6) == 0 && __builtin_memcmp(r2, "world", 5) == 0);

  void* bad_ptrs[] = {bad, (void*)0x7fffff000000ULL};
  void* bad_wptrs[] = {bad, ro, (void*)0x7fffff000000ULL};
  for (size_t i = 0; i < 2; ++i) {
    errno = 0;
    assert(bsd(BSD_write, fd, (long)bad_ptrs[i], 4) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd4(BSD_pwrite, fd, (long)bad_ptrs[i], 4, 0) == -1 && errno == EFAULT);
    struct iovec iv = {.iov_base = bad_ptrs[i], .iov_len = 4};
    errno = 0;
    assert(bsd(BSD_writev, fd, (long)&iv, 1) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd4(BSD_pwritev, fd, (long)&iv, 1, 0) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd(BSD_writev, fd, (long)bad_ptrs[i], 1) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd4(BSD_pwritev, fd, (long)bad_ptrs[i], 1, 0) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd(BSD_readv, fd, (long)bad_ptrs[i], 1) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd4(BSD_preadv, fd, (long)bad_ptrs[i], 1, 0) == -1 && errno == EFAULT);
  }
  for (size_t i = 0; i < 3; ++i) {
    assert(lseek(fd, 0, SEEK_SET) == 0);
    errno = 0;
    assert(bsd(BSD_read, fd, (long)bad_wptrs[i], 4) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd4(BSD_pread, fd, (long)bad_wptrs[i], 4, 0) == -1 && errno == EFAULT);
    struct iovec iv = {.iov_base = bad_wptrs[i], .iov_len = 4};
    assert(lseek(fd, 0, SEEK_SET) == 0);
    errno = 0;
    assert(bsd(BSD_readv, fd, (long)&iv, 1) == -1 && errno == EFAULT);
    errno = 0;
    assert(bsd4(BSD_preadv, fd, (long)&iv, 1, 0) == -1 && errno == EFAULT);
  }
  errno = 0;
  assert(bsd(BSD_readv, fd, (long)bad, 0) == -1 && errno == EINVAL);
  errno = 0;
  assert(bsd(BSD_writev, fd, (long)bad, 0) == -1 && errno == EINVAL);
  errno = 0;
  assert(bsd4(BSD_preadv, fd, (long)bad, 0, 0) == -1 && errno == EINVAL);
  errno = 0;
  assert(bsd4(BSD_pwritev, fd, (long)bad, 0, 0) == -1 && errno == EINVAL);
  close(fd);
}

int main(void) {
  size_t page = (size_t)getpagesize();
  void* bad = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
  void* ro = mmap(NULL, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(bad != MAP_FAILED && ro != MAP_FAILED);
  struct timespec timeout = {0, 0};

  struct rusage ru;
  assert(getrusage(RUSAGE_SELF, &ru) == 0);
  errno = 0;
  assert(getrusage(RUSAGE_SELF, bad) == -1 && errno == EFAULT);

  uint8_t uuid[16] = {0};
  assert(bsd(BSD_gethostuuid, (long)uuid, (long)&timeout, 0) == 0);
  errno = 0;
  assert(bsd(BSD_gethostuuid, (long)bad, (long)&timeout, 0) == -1 && errno == EFAULT);

  int level = -1;
  assert(bsd(BSD_memorystatus_get_level, (long)&level, 0, 0) == 0 && level >= 0);
  errno = 0;
  assert(bsd(BSD_memorystatus_get_level, (long)bad, 0, 0) == -1 && errno == EFAULT);

  int param[3] = {0, 0, 0};  // IOPOL_CMD_GET, scope process, type default
  assert(bsd(BSD_iopolicysys, 1, (long)param, 0) == 0);
  errno = 0;
  assert(bsd(BSD_iopolicysys, 1, (long)bad, 0) == -1 && errno == EFAULT);

  errno = 0;
  assert(bsd(BSD_csrctl, 1, (long)bad, 4) == -1 && errno == (TARGET_OS_OSX ? EFAULT : ENOSYS));

  uint8_t ainfo[48] = {0};
#if TARGET_OS_OSX
  assert(bsd(BSD_getaudit_addr, (long)ainfo, sizeof ainfo, 0) == 0);
#else  // AUDIT is in macOS's kernel configuration alone, as CSR is
  errno = 0;
  assert(bsd(BSD_getaudit_addr, (long)ainfo, sizeof ainfo, 0) == -1 && errno == ENOSYS);
  assert(bsd(BSD_auditon, 32 /*A_GETSINFO_ADDR*/, (long)ainfo, sizeof ainfo) == -1 && errno == ENOSYS);
#endif
  /* Seed valid auditinfo_addr_t (including asid at +36) before making ro read-only. */
  __builtin_memcpy(ro, ainfo, sizeof ainfo);
  assert(mprotect(ro, page, PROT_READ) == 0);

#if TARGET_OS_OSX
  errno = 0;
  assert(bsd(BSD_getaudit_addr, (long)bad, sizeof ainfo, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_getaudit_addr, (long)ro, sizeof ainfo, 0) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_getaudit_addr, 0, sizeof ainfo, 0) == -1 && errno == EFAULT);

  assert(bsd(BSD_auditon, 32 /*A_GETSINFO_ADDR*/, (long)ainfo, sizeof ainfo) == 0);
  errno = 0;
  assert(bsd(BSD_auditon, 32, (long)bad, sizeof ainfo) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_auditon, 32, (long)ro, sizeof ainfo) == -1 && errno == EFAULT);

  // Keep byte-prefix copy semantics on 44-byte buffer (verified on arm64 macOS XNU:
  // getaudit_addr(rw, 44) returns 0 and writes the low 4 bytes of flags at offset 40).
  uint8_t ainfo44[44] = {0};
  assert(bsd(BSD_getaudit_addr, (long)ainfo44, sizeof ainfo44, 0) == 0);
#endif

  uint8_t counts[16] = {0};
  assert(bsd(BSD_thread_selfcounts, 1, (long)counts, sizeof counts) == 0);
  void* big_rw = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  assert(big_rw != MAP_FAILED);
  assert(bsd(BSD_thread_selfcounts, 1, (long)big_rw, 16384) == 0);
  assert(munmap(big_rw, 16384) == 0);
  errno = 0;
  assert(bsd(BSD_thread_selfcounts, 1, (long)bad, sizeof counts) == -1 && errno == EFAULT);
  errno = 0;
  assert(bsd(BSD_thread_selfcounts, 1, (long)ro, sizeof counts) == -1 && errno == EFAULT);

  // os_fault_with_payload (B_os_fault_with_payload = 529 in kernel/gen/trap_names.inc):
  // real arm64 macOS XNU returns 0 without failing when the reason string is unreadable.
  #pragma clang diagnostic push
  #pragma clang diagnostic ignored "-Wdeprecated-declarations"
  assert(syscall(529, 0, 0, 0, 0, bad, 0) == 0);
  #pragma clang diagnostic pop

  check_io_bounds(bad, ro);

  assert(munmap(bad, page) == 0);
  assert(munmap(ro, page) == 0);
  puts("done");
}
