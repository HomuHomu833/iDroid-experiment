// SPDX-License-Identifier: GPL-3.0-or-later

// The kernel is the system's, not the program's: on a Mac a program built for Mac Catalyst or iOS
// gets macOS's kernel too (audit sessions, csrctl, sysctls), and on an iPhone none has them. Built
// here for iOS; for Mac Catalyst use -target arm64e-apple-ios27.0-macabi and run it in a Mac's root.
// Behavior: XNU config/MASTER.arm64.MacOSX and MASTER.arm64.iPhoneOS (CONFIG_AUDIT, CONFIG_CSR),
// bsd/kern/kern_mib.c (HW_MACHINE).
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// The errno of a system call, 0 for none.
static int call(long number, const void* a, uint64_t b, uint64_t c, uint64_t d) {
  register uint64_t x0 __asm("x0") = (uint64_t)a;
  register uint64_t x1 __asm("x1") = b;
  register uint64_t x2 __asm("x2") = c;
  register uint64_t x3 __asm("x3") = d;
  register long x16 __asm("x16") = number;
  uint64_t failed;
  __asm volatile("svc #0x80\n cset %1, cs" : "+r"(x0), "=r"(failed), "+r"(x1)
                 : "r"(x2), "r"(x3), "r"(x16) : "memory", "cc");
  return failed ? (int)x0 : 0;
}

int main(int argc, char** argv) {
  enum { kNoSys = 78, kGetauditAddr = 357, kCsrctl = 483, kIos = 2 };
  const int mac = access("/System/Library/CoreServices/Finder.app", F_OK) == 0;
  const int platform = argc > 1 ? argv[1][0] - '0' : mac ? 0 : kIos;
  uint32_t session[12] = {0}, config = 0;

  const int audit = call(kGetauditAddr, session, sizeof session, 0, 0);
  const int csr = call(kCsrctl, 0, (uint64_t)&config, sizeof config, 0);
  printf("  %s, getaudit_addr errno %d session %u, csrctl errno %d\n", mac ? "a Mac" : "not a Mac", audit,
         session[9], csr);
  check("getaudit_addr is there on a Mac alone", mac ? audit == 0 && session[9] != 0 : audit == kNoSys);
  check("csrctl is there on a Mac alone", mac ? csr != kNoSys : csr == kNoSys);

  char version[256] = "", machine[64] = "";
  size_t n = sizeof version;
  check("kern.version is read", sysctlbyname("kern.version", version, &n, NULL, 0) == 0);
  check("  and is a Mac's on a Mac alone", !strstr(version, "T8103") == !mac);
  n = sizeof machine;
  check("hw.machine is read", sysctlbyname("hw.machine", machine, &n, NULL, 0) == 0);
  printf("  %s\n", machine);
  if (mac && platform)
    check("  and fits the program", !strcmp(machine, platform == kIos ? "iPad8,6" : "arm64"));
  if (!mac) check("  and is no Mac's elsewhere", strcmp(machine, "arm64") != 0);

  puts(bad ? "FAILED" : "done");
  fflush(stdout);
  _exit(bad != 0);
}
