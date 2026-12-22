// SPDX-License-Identifier: GPL-3.0-or-later

// host_info and host_statistics give the same numbers different meanings (XNU osfmk/kern/host.c);
// their flavors here with vm.loadavg, and the last of task_info and thread_info.
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

typedef kern_return_t (*query)(mach_port_t, int, int*, unsigned*);
static int bad, v[128];
static unsigned n;
static void check(const char* what, int ok) {
  printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int ask(query q, int flavor, unsigned room) {
  memset(v, 0xff, sizeof v);
  n = room;
  return q(mach_host_self(), flavor, v, &n);
}

int main(void) {
  enum { FAILURE = 5, INVALID = 4, UNSUPPORTED = 46 };
  check("HOST_BASIC_INFO", ask(host_info, 1, 12) == 0 && n == 12 && v[1] > 0);
  const int cpus = v[1];
  check("its old form", ask(host_info, 1, 11) == 0 && n == 5);
  check("less is KERN_FAILURE", ask(host_info, 1, 4) == FAILURE);
  check("HOST_SCHED_INFO", ask(host_info, 3, 2) == 0 && n == 2 && v[0] > 0 && ask(host_info, 3, 1) == FAILURE);
  check("HOST_PRIORITY_INFO", ask(host_info, 5, 8) == 0 && n == 8 && v[0] == 80 && v[3] == 31 && v[7] == 79);
  check("HOST_MACH_MSG_TRAP: nothing but success", ask(host_info, 8, 0) == 0 && n == 0);
  check("HOST_VM_PURGABLE", ask(host_info, 9, 68) == 0 && n == 68 && ask(host_info, 9, 67) == FAILURE);
  check("HOST_DEBUG_INFO_INTERNAL is not supported", ask(host_info, 10, 16) == UNSUPPORTED);
  check("no such host_info is invalid", ask(host_info, 2, 64) == INVALID && ask(host_info, 4, 64) == INVALID &&
                                            ask(host_info, 77, 64) == INVALID);

  check("HOST_LOAD_INFO", ask(host_statistics, 1, 6) == 0 && n == 6 && v[0] >= 0 && v[3] > 0 && v[3] <= cpus * 1000);
  const int load = v[0];
  check("less is KERN_FAILURE", ask(host_statistics, 1, 5) == FAILURE);
  check("HOST_CPU_LOAD_INFO", ask(host_statistics, 3, 4) == 0 && n == 4 && ((unsigned)v[2] > 1 || (unsigned)v[0] > 1));
  check("of host_statistics64 as well", ask(host_statistics64, 3, 4) == 0 && n == 4 && ask(host_statistics64, 3, 3) == FAILURE);
  check("HOST_EXTMOD_INFO64 is the wide call's", ask(host_statistics64, 5, 12) == 0 && n == 12 && ask(host_statistics, 5, 12) == INVALID);
  check("HOST_EXPIRED_TASK_INFO, both forms", ask(host_statistics, 6, 12) == 0 && n == 12 && ask(host_statistics, 6, 26) == 0 &&
                                                  n == 26 && ask(host_statistics, 6, 11) == FAILURE);
  check("no such host_statistics is invalid", ask(host_statistics, 77, 64) == INVALID && ask(host_statistics, 4, 64) == INVALID);

  struct { uint32_t average[3], pad; int64_t scale; } avg = {{0}, 0, 0};
  size_t size = sizeof avg;
  check("vm.loadavg", sysctlbyname("vm.loadavg", &avg, &size, NULL, 0) == 0 && size == 24 && avg.scale == 2048);
  const long same = (long)avg.average[0] * 1000 / 2048 - load;
  check("agrees with HOST_LOAD_INFO", same > -2000 && same < 2000);

  n = 1;
  check("TASK_IPC_SPACE_POLICY_INFO", task_info(mach_task_self(), 33, v, &n) == 0 && n == 1 && (v[0] & 1));
  n = 64;
  check("a development kernel's task_info", task_info(mach_task_self(), 27, v, &n) == UNSUPPORTED &&
                                                task_info(mach_task_self(), 29, v, &n) == UNSUPPORTED);
  check("no such task_info is invalid", task_info(mach_task_self(), 77, v, &n) == INVALID);
  n = 32;
  check("THREAD_DEBUG_INFO_INTERNAL", thread_info(mach_thread_self(), 6, v, &n) == UNSUPPORTED);
  if (bad) return printf("%d failed\n", bad), 1;
  puts("done");
  return 0;
}
