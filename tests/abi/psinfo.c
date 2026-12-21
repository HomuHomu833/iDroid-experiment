// SPDX-License-Identifier: GPL-3.0-or-later

// What ps reads of a process: when it started (kinfo_proc's p_starttime, from which it
// reckons ELAPSED and STARTED, and proc_bsdinfo's pbi_start_tvsec), and the arguments of
// its exec (KERN_PROCARGS2, which ps -o args shows and pkill -f matches). The test runs
// itself again with arguments and reads its own.
//
// The iOS SDK has no <sys/proc_info.h>: the flavor and the offsets are those of XNU's
// bsd/sys/proc_info.h (pbi_start_tvsec 120, pbi_start_tvusec 128).
#include <errno.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/time.h>

#include "abi.h"

#ifndef KERN_PROCARGS2
#define KERN_PROCARGS2 49
#endif

extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void* buffer, int buffersize);

static const char kSecond[] = "two words";

static const char* when(int64_t start, int64_t now) {
  if (start <= 0) return "none";
  if (start > now) return "later";
  return now - start <= 600 ? "within ten minutes" : "earlier";
}

static void start_time(void) {
  struct timeval now;
  gettimeofday(&now, NULL);
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
  struct kinfo_proc kp;
  size_t len = sizeof kp;
  memset(&kp, 0, sizeof kp);
  int r = sysctl(mib, 4, &kp, &len, NULL, 0);
  REC("kinfo_proc", "r=%d errno=%d", r, r ? errno : 0);
  const int64_t kp_sec = kp.kp_proc.p_starttime.tv_sec;
  REC("p_starttime", "%s", when(kp_sec, now.tv_sec));
  REC("p_starttime usec", "%s",
      kp.kp_proc.p_starttime.tv_usec >= 0 && kp.kp_proc.p_starttime.tv_usec < 1000000 ? "in range" : "out of range");

  uint8_t bsd[136];
  memset(bsd, 0, sizeof bsd);
  int n = proc_pidinfo(getpid(), 3 /*PROC_PIDTBSDINFO*/, 0, bsd, sizeof bsd);
  REC("bsdinfo", "%s", n == (int)sizeof bsd ? "whole" : "short");
  uint64_t sec, usec;
  memcpy(&sec, bsd + 120, 8);
  memcpy(&usec, bsd + 128, 8);
  REC("pbi_start_tvsec", "%s", when((int64_t)sec, now.tv_sec));
  REC("pbi_start_tvusec", "%s", usec < 1000000 ? "in range" : "out of range");
  // Both are p_start: the same second, or the next where the two were reckoned apart.
  const int64_t apart = (int64_t)sec - kp_sec;
  REC("pbi_start_tvsec is p_starttime", "%d", apart >= -1 && apart <= 1);
}

static void arguments(const char* self) {
  int mib[3] = {CTL_KERN, KERN_PROCARGS2, getpid()};
  char buf[16384];
  size_t len = sizeof buf;
  memset(buf, 0, sizeof buf);
  int r = sysctl(mib, 3, buf, &len, NULL, 0);
  REC("procargs2", "r=%d errno=%d", r, r ? errno : 0);
  if (r) return;
  int argc = 0;
  memcpy(&argc, buf, sizeof argc);
  REC("argc", "%d", argc);
  size_t pos = sizeof argc;
  REC("executable path", "%s", !strcmp(buf + pos, self) ? "this program" : "another");
  const size_t path_size = strlen(buf + pos) + 1;
  pos += path_size;
  while (pos < len && !buf[pos]) ++pos;
  REC("path padded to 8 bytes", "%d", pos == sizeof argc + ((path_size + 7) & ~(size_t)7));
  const char* want[3] = {self, "child", kSecond};
  for (int i = 0; i < 3; ++i) {
    char key[32];
    snprintf(key, sizeof key, "argv[%d]", i);
    const char* got = pos < len ? buf + pos : "";
    REC(key, "%s", !strcmp(got, want[i]) ? "as given" : "another");
    pos += strlen(got) + 1;
  }
}

int main(int argc, char** argv) {
  char raw[PATH_MAX], self[PATH_MAX];
  uint32_t size = sizeof raw;
  if (_NSGetExecutablePath(raw, &size) != 0 || !realpath(raw, self)) return 1;
  if (argc == 1) {
    char* const args[] = {self, "child", (char*)kSecond, NULL};
    execv(self, args);
    return 2;
  }
  start_time();
  arguments(self);
  ABI_END();
  return 0;
}
