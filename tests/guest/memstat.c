// SPDX-License-Identifier: GPL-3.0-or-later

// memorystatus_control's commands as a release kernel answers them (XNU
// bsd/kern/kern_memorystatus.c and kern_memorystatus_freeze.c; the numbers are those of
// bsd/sys/kern_memorystatus.h, which the SDK lacks), and csops' CS_OPS_CDHASH_WITH_INFO.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern int syscall(int, ...);
enum { SYS_csops = 169, SYS_memorystatus_control = 440 };

static int bad;
static void check(const char* what, int ok) {
  printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int ms(uint32_t cmd, int pid, uint32_t flags, void* buf, uint64_t size) {
  errno = 0;
  return syscall(SYS_memorystatus_control, cmd, pid, flags, buf, size);
}
static int fails(int r, int error) { return r == -1 && errno == error; }

struct entry { int32_t pid, priority; uint64_t user_data; int32_t limit; uint32_t state; };
struct group { int32_t version, pid, priority; uint32_t probability; uint64_t user_data; uint8_t rest[32]; };
static int band(int pid) {
  struct entry e = {0, -9, 0, 0, 0};
  return ms(1, pid, 0, &e, sizeof e) == sizeof e ? e.priority : -9;
}

static void unprivileged(int parent) {
  bad = 0;
  uint32_t b[8] = {0};
  const int me = getpid();
  check("without privilege: EPERM", fails(ms(1, me, 0, b, 24), EPERM) && fails(ms(5, me, 10, NULL, 0), EPERM));
  check("before an unknown command's EINVAL", fails(ms(999, me, 0, NULL, 0), EPERM));
  check("not to be frozen, of oneself", ms(18, me, 0, NULL, 0) == 0 && ms(19, me, 0, NULL, 0) == 0);
  check("to be frozen takes privilege", fails(ms(18, me, 1, NULL, 0), EPERM));
  check("another's preference too", fails(ms(18, parent, 0, NULL, 0), EPERM));
}

int main(void) {
  const int me = getpid(), none = 99999;
  uint8_t b[4096] = {0};
  if (geteuid()) return puts("needs euid 0"), 1;

  check("an unknown command is EINVAL", fails(ms(999, me, 0, NULL, 0), EINVAL) && fails(ms(27, me, 0, NULL, 0), EINVAL));
  check("a development kernel's too", fails(ms(1000, me, 0, NULL, 0), EINVAL) && fails(ms(22, me, 0, NULL, 0), EINVAL) &&
                                          fails(ms(32, me, 0, NULL, 0), EINVAL));
  check("a buffer over 64 KB is EINVAL", fails(ms(9, me, 0, b, 65537), EINVAL));

  struct { int32_t priority; uint32_t pad; uint64_t user_data; } p = {100, 0, 77};
  check("SET_PRIORITY_PROPERTIES", ms(2, me, 0, &p, 16) == 0 && band(me) == 100);
  check("of the wrong size is EINVAL", fails(ms(2, me, 0, &p, 4), EINVAL));
  check("of pid 0 is EINVAL", fails(ms(2, 0, 0, &p, 16), EINVAL));
  check("of no process is ESRCH", fails(ms(2, none, 0, &p, 16), ESRCH));
  check("an assertion of an unmanaged process is EPERM", fails(ms(2, me, 1, &p, 16), EPERM));
  check("GET_PROCESS_IS_MANAGED: no", ms(17, me, 0, NULL, 0) == 0);
  check("not freezable unasked", ms(19, me, 0, NULL, 0) == 0);
  check("SET_PROCESS_IS_MANAGED", ms(16, me, 1, NULL, 0) == 0 && ms(17, me, 0, NULL, 0) == 1);
  check("makes it freezable", ms(19, me, 0, NULL, 0) == 1);
  check("and lets it take an assertion", ms(2, me, 1, &p, 16) == 0);
  check("SET_PROCESS_IS_FREEZABLE", ms(18, me, 0, NULL, 0) == 0 && ms(19, me, 0, NULL, 0) == 0 &&
                                        ms(18, me, 1, NULL, 0) == 0 && ms(19, me, 0, NULL, 0) == 1);
  check("GET_PROCESS_IS_FROZEN: no", ms(24, me, 0, NULL, 0) == 0);
  check("of another is EPERM", fails(ms(24, none, 0, NULL, 0), EPERM));
  check("not managed any more", ms(16, me, 0, NULL, 0) == 0 && ms(17, me, 0, NULL, 0) == 0);
  check("managed: pid 0 EINVAL, none ESRCH", fails(ms(17, 0, 0, NULL, 0), EINVAL) && fails(ms(16, none, 1, NULL, 0), ESRCH));

  int32_t lim[4] = {500, 1, 200, 0}, got[4] = {0};
  check("SET_MEMLIMIT_PROPERTIES", ms(7, me, 0, lim, 16) == 0 && ms(8, me, 0, got, 16) == 0 && !memcmp(lim, got, 16));
  lim[1] = 2;
  check("an unknown attribute is EINVAL", fails(ms(7, me, 0, lim, 16), EINVAL));
  check("SET_JETSAM_HIGH_WATER_MARK: neither fatal", ms(5, me, 300, NULL, 0) == 0 && ms(8, me, 0, got, 16) == 0 &&
                                                         got[0] == 300 && !got[1] && got[2] == 300 && !got[3]);
  check("SET_JETSAM_TASK_LIMIT: both fatal", ms(6, me, 400, NULL, 0) == 0 && ms(8, me, 0, got, 16) == 0 &&
                                                 got[0] == 400 && got[1] == 1 && got[2] == 400 && got[3] == 1);
  uint64_t excess = 1;
  check("GET_MEMLIMIT_EXCESS: none", ms(13, me, 0, &excess, 8) == 0 && excess == 0);
  check("a limit of 1 MB is exceeded", ms(5, me, 1, NULL, 0) == 0 && ms(13, me, 0, &excess, 8) == 0 && excess > 0);
  check("the default limit, fatal", ms(5, me, -1, NULL, 0) == 0 && ms(8, me, 0, got, 16) == 0 && got[0] > 1 && got[1] == 1);
  check("CONVERT_MEMLIMIT_MB", ms(28, me, 123, NULL, 0) == 123 && ms(28, me, 0, NULL, 0) == got[0]);
  check("REARM_MEMLIMIT", ms(36, -1, 0, NULL, 0) == 0 && ms(36, me, 0, NULL, 0) == 0 && fails(ms(36, none, 0, NULL, 0), ESRCH));

  check("GET_AGGRESSIVE_JETSAM_LENIENT_MODE", ms(12, 0, 0, NULL, 0) == 0 && ms(21, 0, 0, NULL, 0) == 0);
  check("enabled once", ms(11, 0, 0, NULL, 0) == 0 && ms(21, 0, 0, NULL, 0) == 1 && fails(ms(11, 0, 0, NULL, 0), EINVAL));
  check("disabled", ms(12, 0, 0, NULL, 0) == 0 && ms(21, 0, 0, NULL, 0) == 0);
  check("a listener", ms(9, 0, 0, NULL, 0) == 0 && ms(10, 0, 0, NULL, 0) == 0);
  const int pressure = ms(4, 0, 0, NULL, 0);
  check("GET_PRESSURE_STATUS", pressure == 0 || pressure == 1);

  p.priority = 21;
  ms(2, me, 0, &p, 16);
  check("ELEVATED_INACTIVEJETSAMPRIORITY now", ms(14, me, 1, NULL, 0) == 0 && band(me) == 40);
  // memstat_update_priority_locked: idle is for a clean idle-exit daemon, or a managed process without
  // assertions; another is JETSAM_PRIORITY_BACKGROUND.
  check("and back, to the background", ms(15, me, 1, NULL, 0) == 0 && band(me) == 30);
  check("without the flag the band stays", ms(14, me, 0, NULL, 0) == 0 && band(me) == 30 && ms(15, me, 0, NULL, 0) == 0);
  p.priority = 0;
  check("idle where it is managed", ms(16, me, 1, NULL, 0) == 0 && ms(2, me, 1, &p, 16) == 0 && band(me) == 0 &&
                                        ms(16, me, 0, NULL, 0) == 0);
  check("launchd's band is its own", fails(ms(2, 1, 0, &p, 16), EPERM) || errno == ESRCH || me == 1);

  struct group g[2] = {{1, me, 180, 0, 0, {0}}, {1, none, 100, 0, 0, {0}}};
  check("GRP_SET_PRIORITY passes over who is not there", ms(100, 0, 8, g, sizeof g) == 0 && band(me) == 180);
  struct entry e;
  check("and keeps the user data", ms(1, me, 0, &e, sizeof e) == sizeof e && e.user_data == 77);
  g[0].priority = 30, g[1].priority = 211;
  check("one bad band changes nothing", fails(ms(100, 0, 8, g, sizeof g), EINVAL) && band(me) == 180);
  g[1].probability = 2;
  check("a probability is 0 or 1", fails(ms(100, 0, 0x10, g, sizeof g), EINVAL) && ms(100, 0, 0x10, g, sizeof g[0]) == 0);
  check("GRP_SET_PROPERTIES of nothing is EINVAL", fails(ms(100, 0, 0, g, sizeof g), EINVAL) && fails(ms(100, 0, 8, NULL, 0), EINVAL));
  check("freeze candidates come in 48 bytes", ms(100, 0, 0x100, b, 96) == 0 && fails(ms(100, 0, 0x100, b, 56), EINVAL));

  uint32_t kills[20];
  memset(kills, 0xff, sizeof kills);
  check("GET_KILL_COUNTS of a band", ms(37, 0, 0, kills, sizeof kills) == 0 && kills[17] != ~0u && kills[18] == ~0u);
  check("of no band is EINVAL", fails(ms(37, 211, 0, kills, sizeof kills), EINVAL) && fails(ms(37, 0, 0, kills, 3), EINVAL));
  check("a snapshot takes one flag it knows", ms(3, 0, 0, NULL, 0) >= 0 && fails(ms(3, 0, 3, NULL, 0), EINVAL) &&
                                                  fails(ms(3, 0, 4, NULL, 0), EINVAL));
  check("no swappable coalitions", fails(ms(25, me, 0, NULL, 0), ENOTSUP) && fails(ms(26, me, 0, NULL, 0), ENOTSUP));
  check("GET_CONCLAVE_LIMIT", ms(38, me, 0, NULL, 0) == 0 && fails(ms(38, none, 0, NULL, 0), ESRCH));
  memset(b, 0, 84);
  b[0] = 1;
  check("FREEZER_CONTROL: trial identifiers", ms(20, 0, 3, b, 84) == 0 && fails(ms(20, 0, 3, b, 80), EINVAL));
  check("its other commands need swap", fails(ms(20, 0, 2, b, sizeof b), ENOTSUP) && fails(ms(20, 0, 9, b, 84), ENOTSUP));

  uint8_t plain[20], info[22];
  memset(info, 0xee, sizeof info);
  errno = 0;
  check("CS_OPS_CDHASH_WITH_INFO", syscall(SYS_csops, me, 5, plain, 20ull) == 0 && syscall(SYS_csops, me, 18, info, 21ull) == 0 &&
                                       !memcmp(plain, info, 20) && info[20] == 2 /*CS_HASHTYPE_SHA256*/ && info[21] == 0xee);
  check("of another size is EINVAL", fails(syscall(SYS_csops, me, 18, info, 22ull), EINVAL));

  fflush(stdout);
  const int child = fork();
  if (!child) {
    setuid(501);
    unprivileged(me);
    fflush(stdout);
    _exit(bad);
  }
  int status = 1;
  waitpid(child, &status, 0);
  bad += status != 0;
  if (bad) return printf("%d failed\n", bad), 1;
  puts("done");
  return 0;
}
