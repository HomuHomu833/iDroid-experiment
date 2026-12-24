// SPDX-License-Identifier: GPL-3.0-or-later

// The numbers Apple's programs ask the kernel for (XNU bsd/netinet/tcp_*.c, bsd/kern/kern_sysctl.c,
// bsd/vm/vm_unix.c, ...): their first values, who may write them, what a new value may be, and
// that every process then reads it. Also the names only one of iOS and macOS has.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// The value, or minus the error.
static int64_t get(const char* name) {
  int64_t v = 0;
  size_t len = sizeof v;
  if (sysctlbyname(name, &v, &len, NULL, 0) != 0) return -1000 - errno;
  return len == 4 ? (int32_t)v : v;
}
static int set(const char* name, int v) { return sysctlbyname(name, NULL, NULL, &v, sizeof v) == 0 ? 0 : errno; }

static void is(const char* name, int64_t want) {
  char what[128];
  const int64_t v = get(name);
  snprintf(what, sizeof what, "%s is %lld", name, (long long)want);
  if (v != want) printf("  %s: %lld\n", name, (long long)v);
  check(what, v == want);
}

int main(void) {
  char type[16] = "";
  size_t len = sizeof type;
  sysctlbyname("kern.osproductversion", type, &len, NULL, 0);
  int unused;
  len = sizeof unused;
  const int mac = sysctlbyname("hw.optional.arm.FEAT_AES", &unused, &len, NULL, 0) == 0 && get("kern.hibernatecount") == 0;
  printf("version %s, %s\n", type, mac ? "a Mac" : "an iPhone");

  is("net.inet.tcp.keepidle", 7200000);
  is("net.inet.tcp.keepcnt", 8);
  is("net.inet.tcp.sendspace", 131072);
  is("net.inet.tcp.rfc3465", 1);
  is("net.inet.udp.maxdgram", 9216);
  is("net.inet.ip.forwarding", 0);
  is("kern.ipc.maxsendmsgx", 256);
  is("kern.aioprocmax", mac ? 16 : 8);
  is("kern.aiomax", mac ? 90 : 20);
  is("kern.aiothreads", mac ? 4 : 2);
  is("kern.page_protection_type", mac ? 1 : 2);
  is("kern.exclaves_boot_stage", -1);
  is("kern.trial_deployment_id", -1);
  is("vm.pagesize", 16384);
  is("vm.compressor.pages_swap", 0);
  is("hw.packages", 1);
  is("sysctl.proc_native", 1);
  is("vfs.generic.nfs.server.wg_delay", mac ? 1000 : -1000 - ENOENT);
  is("kern.hv_support", mac ? 0 : -1000 - ENOENT);
  is("kern.imgsrcinfo", -1000 - ENXIO);
  // Only DEVELOPMENT kernels have these.
  is("vm.reclaim.enabled", -1000 - ENOENT);
  is("vm.footprint_suspend", -1000 - ENOENT);

  int64_t pages = get("vm.pages"), mem = get("hw.memsize");
  check("vm.pages is hw.memsize in pages", pages == mem / 16384);
  uint64_t cache[10];
  len = sizeof cache;
  check("hw.cachesize: ten sizes, memory first",
        sysctlbyname("hw.cachesize", cache, &len, NULL, 0) == 0 && len == 80 && (int64_t)cache[0] == mem && cache[1] == 65536);

  int mib[3];
  size_t n = 3;
  int v = 0, me = getpid();
  check("sysctl.proc_native has a number", sysctlnametomib("sysctl.proc_native", mib, &n) == 0 && n == 1);
  mib[n] = me;
  len = sizeof v;
  check("... which takes a pid", sysctl(mib, 2, &v, &len, NULL, 0) == 0 && v == 1);
  mib[1] = 0x7ffffff0;
  check("... and refuses one that is not there", sysctl(mib, 2, &v, &len, NULL, 0) == -1 && errno == ESRCH);

  int oid[8] = {0, 4};  // sysctl.oidfmt
  n = 6;
  char fmt[64];
  len = sizeof fmt;
  check("net.inet.tcp.keepidle says it can be written",
        sysctlnametomib("net.inet.tcp.keepidle", oid + 2, &n) == 0 &&
            sysctl(oid, (unsigned)n + 2, fmt, &len, NULL, 0) == 0 && *(uint32_t*)fmt == 0xc0000002u && !strcmp(fmt + 4, "I"));

  check("a write to a number that is read only is EPERM", set("hw.packages", 2) == EPERM && get("hw.packages") == 1);
  check("the experiment names need an entitlement", set("kern.trial_deployment_id", 5) == EPERM);
  char id[40];
  len = sizeof id;
  check("kern.trial_treatment_id is empty", sysctlbyname("kern.trial_treatment_id", id, &len, NULL, 0) == 0 && len == 1);
  check("... and needs it too", sysctlbyname("kern.trial_treatment_id", NULL, NULL, "x", 1) == -1 && errno == EPERM);
  check("only launchd writes kern.iossupportversion",
        sysctlbyname("kern.iossupportversion", NULL, NULL, "1.0", 3) == -1 && errno == EPERM);
  check("reading kern.roots_installed needs an entitlement", get("kern.roots_installed") == -1000 - EPERM);
  check("... and kern.userspacereboottime", get("kern.userspacereboottime") == -1000 - EPERM);

  const char* const name = "net.inet.tcp.keepintvl";
  if (geteuid() == 0) {
    check("root sets it", set(name, 60000) == 0 && get(name) == 60000);
    check("aio threads are only added", set("kern.aiothreads", 1) == EINVAL && set("kern.aiothreads", 6) == 0 &&
                                              set("kern.aiothreads", 5) == EINVAL && get("kern.aiothreads") == 6);
    check("0 is EINVAL", set(name, 0) == EINVAL && get(name) == 60000);
    check("two bytes are EINVAL", sysctlbyname(name, NULL, NULL, &v, 2) == -1 && errno == EINVAL);
    int old = 0, new = 61000;
    len = sizeof old;
    check("the old value comes with a write", sysctlbyname(name, &old, &len, &new, sizeof new) == 0 && old == 60000);
    if (fork() == 0) _exit(get(name) == 61000 && set(name, 62000) == 0 ? 0 : 1);
    int st = 1;
    wait(&st);
    check("a child reads it, and its own write is seen here", st == 0 && get(name) == 62000);
    check("a send space beyond the limit is ERANGE", set("net.inet.tcp.sendspace", 1 << 30) == ERANGE);
    check("a port beyond the limit becomes the last", set("net.inet.ip.portrange.hilast", 70000) == 0 &&
                                                          get("net.inet.ip.portrange.hilast") == 65535);
    check("kern.zones_collectable_bytes is root's to read", get("kern.zones_collectable_bytes") == 0);
    if (seteuid(501) != 0) check("seteuid", 0);
  }
  check("another user's write is EPERM", set(name, 63000) == EPERM);
  check("... and kern.zones_collectable_bytes", get("kern.zones_collectable_bytes") == -1000 - EPERM);

  // A process's own switches, which any user sets.
  check("kern.rage_vnode for the process", set("kern.rage_vnode", 1) == 0 && get("kern.rage_vnode") == 1);
  check("... then for the thread", set("kern.rage_vnode", 2) == 0 && get("kern.rage_vnode") == 2);
  check("... and off again", set("kern.rage_vnode", 4) == 0 && set("kern.rage_vnode", 3) == 0 && get("kern.rage_vnode") == 0);
  check("kern.check_openevt on and off", set("kern.check_openevt", 1) == 0 && get("kern.check_openevt") == 1 &&
                                             set("kern.check_openevt", 2) == 0 && get("kern.check_openevt") == 0);
  check("... 3 is EINVAL", set("kern.check_openevt", 3) == EINVAL);
  check("vfs.nspace.prevent_materialization is on at first", get("vfs.nspace.prevent_materialization") == 1);
  check("... off, as set", set("vfs.nspace.prevent_materialization", 0) == 0 && get("vfs.nspace.prevent_materialization") == 0);
  check("vfs.nspace.resolver needs an entitlement", set("vfs.nspace.resolver", 1) == EPERM && get("vfs.nspace.resolver") == 0);
  check("vm.self_region_page_size takes 4096", set("vm.self_region_page_size", 4096) == 0 && get("vm.self_region_page_size") == 4096);
  check("... not 8192", set("vm.self_region_page_size", 8192) == EINVAL);
  check("vm.shared_region_pivot is launchd's", set("vm.shared_region_pivot", 1) == EPERM);

  if (bad) return printf("%d failed\n", bad), 1;
  printf("done\n");
  return 0;
}
