// SPDX-License-Identifier: GPL-3.0-or-later

// The sysctls libraries read at startup, as a release iPhone kernel answers them:
// security.codesigning.* (XNU bsd/kern/kern_codesigning.c), kern.grade_cputype (dyld ranks
// fat slices by it; bsd/dev/arm/kern_machdep.c), the workqueue limits libdispatch and
// libpthread read (bsd/pthread/pthread_workqueue.c), and three names only DEVELOPMENT or
// Rosetta kernels have. Also TASK_SECURITY_CONFIG_INFO, which libplatform reads at startup.
#include <errno.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static int grade(int32_t type, uint32_t subtype) {
  int32_t t[2] = {type, (int32_t)subtype};
  int g = -1;
  size_t len = sizeof g;
  if (sysctlbyname("kern.grade_cputype", &g, &len, t, sizeof t) != 0) return -errno;
  return len == sizeof g ? g : -1000;
}

static int absent(const char* name) {
  int v;
  size_t len = sizeof v;
  return sysctlbyname(name, &v, &len, NULL, 0) == -1 && errno == ENOENT;
}

int main(void) {
  uint32_t v = 0;
  size_t len = sizeof v;
  check("security.codesigning.monitor is TXM",
        sysctlbyname("security.codesigning.monitor", &v, &len, NULL, 0) == 0 && v == 2);
  len = sizeof v;
  check("security.codesigning.config: monitor on, every feature, no exemption",
        sysctlbyname("security.codesigning.config", &v, &len, NULL, 0) == 0 && v == 0xFC000000u);

  const int32_t arm64 = 0x0100000c;
  check("grade: arm64e with the ptrauth ABI is preferred", grade(arm64, 0x80000002u) == 12);
  check("grade: a later ptrauth ABI version runs as arm64", grade(arm64, 0x81000002u) == 11);
  check("grade: unversioned arm64e is refused", grade(arm64, 2) == 0);
  check("grade: arm64 v8", grade(arm64, 1) == 10);
  check("grade: arm64 all", grade(arm64, 0) == 9);
  check("grade: x86_64 is refused", grade(0x01000007, 3) == 0);
  int g = -1;
  len = 2;
  int32_t t[2] = {arm64, 0};
  check("grade: a short buffer is ENOMEM",
        sysctlbyname("kern.grade_cputype", &g, &len, t, sizeof t) == -1 && errno == ENOMEM);
  check("grade: a short new value is EINVAL",
        sysctlbyname("kern.grade_cputype", &g, &len, t, 4) == -1 && errno == EINVAL);

  int n = 0;
  len = sizeof n;
  check("kern.wq_max_constrained_threads is 64",
        sysctlbyname("kern.wq_max_constrained_threads", &n, &len, NULL, 0) == 0 && n == 64);
  int bogus = 5;
  check("kern.wq_limit_cooperative_threads takes only 0 or -1",
        sysctlbyname("kern.wq_limit_cooperative_threads", NULL, NULL, &bogus, sizeof bogus) == -1 &&
            errno == EINVAL);
  n = -1;
  len = sizeof n;
  check("kern.wq_limit_cooperative_threads reads 0",
        sysctlbyname("kern.wq_limit_cooperative_threads", &n, &len, NULL, 0) == 0 && n == 0);

  check("vm.reclaim.enabled is DEVELOPMENT only", absent("vm.reclaim.enabled"));
  check("vm.footprint_suspend is DEVELOPMENT only", absent("vm.footprint_suspend"));
  check("sysctl.proc_translated needs Rosetta", absent("sysctl.proc_translated"));

  uint32_t config[4] = {0xdead};
  mach_msg_type_number_t count = 4;
  kern_return_t kr = task_info(mach_task_self(), 32 /*TASK_SECURITY_CONFIG_INFO*/, (task_info_t)config, &count);
  check("TASK_SECURITY_CONFIG_INFO: a platform binary gets restrictions level 3",
        kr == KERN_SUCCESS && count == 1 && config[0] == (3u << 3));
  count = 0;
  check("TASK_SECURITY_CONFIG_INFO: no room is KERN_INVALID_ARGUMENT",
        task_info(mach_task_self(), 32, (task_info_t)config, &count) == KERN_INVALID_ARGUMENT);

  // Tier 2: what the firmware's frameworks read.
  int vas = 0;
  len = sizeof vas;
  check("machdep.virtual_address_size is 39 (T0SZ 25)",
        sysctlbyname("machdep.virtual_address_size", &vas, &len, NULL, 0) == 0 && vas == 39);
  int done_ = 0;
  len = sizeof done_;
  check("kern.entropy.health.startup_done is 1",
        sysctlbyname("kern.entropy.health.startup_done", &done_, &len, NULL, 0) == 0 && done_ == 1);
  uint64_t rejected = 1;
  len = sizeof rejected;
  check("kern.entropy.filter.rejected_sample_count is a quad",
        sysctlbyname("kern.entropy.filter.rejected_sample_count", &rejected, &len, NULL, 0) == 0 &&
            len == 8);
  check("kern.corefile: none on a release iPhone", absent("kern.corefile"));
  // Names a release Mac's kernel has and a release iPhone's does not, and the other way.
  static const char* const mac[] = {"kern.coredump", "kern.ucoredump", "kern.kdp_corefile",
      "kern.osproductversioncompat", "kern.system_version_compat", "kern.sysv.shmmax",
      "hw.memsize_usable", "vm.cs_process_enforcement"};
  for (unsigned i = 0; i < sizeof mac / sizeof mac[0]; ++i) check(mac[i], absent(mac[i]));
  int zero = 0;
  check("a Mac's name is ENOENT to a write too",
        sysctlbyname("kern.coredump", NULL, NULL, &zero, sizeof zero) == -1 && errno == ENOENT);
  static const struct { const char* name; unsigned long size; long long value; } ios[] = {
      {"kern.memorystatus_freeze_count", 4, 0}, {"kern.memorystatus_thaw_count_since_boot", 8, 0},
      {"kern.memorystatus_freezer_thaw_percentage", 4, 100}, {"vm.page_secluded_target", 4, 0},
      {"vm.phantom_cache_thrashing_threshold", 4, 500}, {"net.inet.apn_fallback.enable", 4, 1},
      {"hw.use_kernelmanagerd", 4, 0}, {"kern.ipc.njclbytes", 4, 16384},
      {"net.qos.policy.restricted", 4, 0}, {"net.qos.policy.restrict_avapps", 4, 0},
      {"net.qos.policy.wifi_enabled", 4, 0}, {"net.qos.policy.capable_enabled", 4, 0}};
  for (unsigned i = 0; i < sizeof ios / sizeof ios[0]; ++i) {
    long long v = 0;
    len = sizeof v;
    check(ios[i].name, sysctlbyname(ios[i].name, &v, &len, NULL, 0) == 0 && len == ios[i].size && v == ios[i].value);
  }
  int clock[5] = {0};
  len = sizeof clock;
  check("kern.clockrate: 100 Hz",
        sysctlbyname("kern.clockrate", clock, &len, NULL, 0) == 0 && len == sizeof clock && clock[0] == 100 &&
            clock[1] == 10000 && clock[2] == 0 && clock[3] == 100 && clock[4] == 100);
  char swap[64] = "";
  len = sizeof swap;
  check("vm.swapfileprefix", sysctlbyname("vm.swapfileprefix", swap, &len, NULL, 0) == 0 &&
                                 !strcmp(swap, "/private/var/vm/swapfile"));
  unsigned pages = 0;
  len = sizeof pages;
  check("kern.memorystatus_available_pages",
        sysctlbyname("kern.memorystatus_available_pages", &pages, &len, NULL, 0) == 0 && pages > 0);
  check("kern.memorystatus_do_fastwake_warmup_all is write only",
        sysctlbyname("kern.memorystatus_do_fastwake_warmup_all", NULL, NULL, NULL, 0) == -1 && errno == EINVAL);
  int fp = -1, one = 1;
  len = sizeof fp;
  check("vm.self_region_footprint starts 0",
        sysctlbyname("vm.self_region_footprint", &fp, &len, NULL, 0) == 0 && fp == 0);
  len = sizeof fp;
  check("vm.self_region_footprint: set, then read back",
        sysctlbyname("vm.self_region_footprint", &fp, &len, &one, sizeof one) == 0 && fp == 0 &&
            sysctlbyname("vm.self_region_footprint", &fp, &len, NULL, 0) == 0 && fp == 1);

  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
