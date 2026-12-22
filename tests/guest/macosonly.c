// SPDX-License-Identifier: GPL-3.0-or-later

// What a release Mac's kernel has and a release iPhone's does not, and the other way: sysctl
// names (XNU config/MASTER.arm64.MacOSX, bsd/kern/kern_sysctl.c) and file leases
// (CONFIG_FILE_LEASES, bsd/kern/kern_descrip.c). startupsysctl and fcntlcmds check iOS's side.
// Run in macOS mode by hand, as sendfile.c is: not in scripts/test-guest.sh.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int fails(int err, int r) { return r == -1 && errno == err; }

int main(void) {
  static const struct { const char* name; unsigned long size; long long value; } mac[] = {
      {"kern.coredump", 4, 1}, {"kern.sugid_coredump", 4, 0}, {"kern.ucoredump", 4, 0},
      {"kern.netboot", 4, 0}, {"vm.cs_system_enforcement", 4, 1}, {"vm.cs_process_enforcement", 4, 0},
      {"kern.sysv.semume", 4, 10}, {"kern.sysv.semmns", 4, 87381}, {"kern.sysv.shmmax", 8, 4 << 20}};
  for (unsigned i = 0; i < sizeof mac / sizeof mac[0]; ++i) {
    long long v = 0;
    size_t len = sizeof v;
    check(mac[i].name, sysctlbyname(mac[i].name, &v, &len, NULL, 0) == 0 && len == mac[i].size && v == mac[i].value);
  }
  char text[128] = "";
  size_t len = sizeof text;
  check("kern.kdp_corefile", sysctlbyname("kern.kdp_corefile", text, &len, NULL, 0) == 0 &&
                                 strcmp(text, "/System/Volumes/VM/kernelcore") == 0);
  long long all = 0, usable = 0;
  len = sizeof all;
  check("hw.memsize_usable is at most hw.memsize",
        sysctlbyname("hw.memsize", &all, &len, NULL, 0) == 0 &&
            sysctlbyname("hw.memsize_usable", &usable, &len, NULL, 0) == 0 && usable > 0 && usable <= all);
  int two = 2, one = 1, v = 0;
  check("kern.coredump: 2 is refused", sysctlbyname("kern.coredump", NULL, NULL, &two, sizeof two) == -1 &&
                                           errno == (geteuid() ? EPERM : EINVAL));
  len = sizeof v;
  check("kern.system_version_compat: any user sets it",
        sysctlbyname("kern.system_version_compat", NULL, NULL, &one, sizeof one) == 0 &&
            sysctlbyname("kern.system_version_compat", &v, &len, NULL, 0) == 0 && v == 1);
  static const char* const ios[] = {"kern.memorystatus_freeze_count", "vm.page_secluded_target",
                                    "vm.malloc_ranges", "hw.memsize_physical"};
  for (unsigned i = 0; i < sizeof ios / sizeof ios[0]; ++i) {
    len = sizeof text;
    check(ios[i], fails(ENOENT, sysctlbyname(ios[i], text, &len, NULL, 0)));
  }

  char path[] = "/tmp/macosonlyXXXXXX";
  int fd = mkstemp(path), dir = open("/tmp", O_RDONLY), p[2];
  if (fd < 0 || pipe(p) != 0) return 1;
  unlink(path);
  check("F_GETLEASE with no lease is F_UNLCK", fcntl(fd, 107) == 2);
  check("F_SETLEASE without its entitlement is EPERM", fails(EPERM, fcntl(fd, 106, 1)));
  check("F_SETLEASE of no type is EINVAL", fails(EINVAL, fcntl(fd, 106, 0)));
  check("F_SETLEASE to write a directory is ENOTSUP", fails(ENOTSUP, fcntl(dir, 106, 3)));
  check("F_SETLEASE of a pipe is EBADF", fails(EBADF, fcntl(p[0], 106, 1)));

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
