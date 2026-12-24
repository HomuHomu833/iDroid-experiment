// SPDX-License-Identifier: GPL-3.0-or-later

// The settings Apple's programs write (hw.mempath, kern.progressoptions, net.necp.drop_dest_level and
// so on: XNU bsd/kern, bsd/net, iokit/Kernel/IOPMrootDomain.cpp), and a name no kernel has, which is
// ENOENT to read, to write and to look up.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef EVFILT_MEMORYSTATUS
#define EVFILT_MEMORYSTATUS (-14)
#endif

static int bad;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static int set(const char* name, const void* v, size_t len) {
  return sysctlbyname(name, NULL, NULL, (void*)v, len) == 0 ? 0 : errno;
}
static int set_int(const char* name, int v) { return set(name, &v, sizeof v); }
static int get(const char* name, void* v, size_t* len) { return sysctlbyname(name, v, len, NULL, 0) == 0 ? 0 : errno; }
static int get_int(const char* name) {
  int v = -1000;
  size_t len = sizeof v;
  const int e = get(name, &v, &len);
  return e ? -e : v;
}

// A number of the whole system: a child's write is seen here.
static void tunable(const char* name, int first, int next) {
  char what[128];
  const int was = get_int(name);
  if (fork() == 0) _exit(set_int(name, next));
  int status = -1;
  wait(&status);
  snprintf(what, sizeof what, "%s: %d, then %d", name, first, next);
  check(what, was == first && status == 0 && get_int(name) == next && set_int(name, first) == 0);
}

int main(void) {
  const int mac = access("/System/Library/CoreServices/Finder.app", F_OK) == 0;
  unsigned char buf[5000];
  size_t len;

  int mib[12];
  len = 12;
  check("a name no kernel has: no number", sysctlnametomib("kern.nosuchname", mib, &len) == -1 && errno == ENOENT);
  check("  not written", set_int("kern.nosuchname", 1) == ENOENT);
  check("  and still not there", get_int("kern.nosuchname") == -ENOENT);

  tunable("net.inet.tcp.link_heuristics_flags", 0x3f, 1);
  tunable("net.link.generic.system.companion_sndbuf_limit", 0, 4096);
  tunable("kern.ipc.throttle_best_effort", 0, 1);
  tunable("kern.skywalk.ring_stat_enable", 0, 1);
  tunable("kern.consoleoptions", 0, 3);
  tunable("kern.suspend_cluster_powerdown", 0, 1);
  check("companion_sndbuf_limit below 0: EINVAL", set_int("net.link.generic.system.companion_sndbuf_limit", -1) == EINVAL);
  check("suspend_cluster_powerdown of 5 is 1", set_int("kern.suspend_cluster_powerdown", 5) == 0 &&
                                                   get_int("kern.suspend_cluster_powerdown") == 1 &&
                                                   set_int("kern.suspend_cluster_powerdown", 0) == 0);

  uint32_t spin[11] = {1, 0x80000000u, 0x40000000u}, back[11] = {0};
  len = sizeof back;
  check("kern.progressoptions: written whole and read back",
        set("kern.progressoptions", spin, sizeof spin) == 0 && get("kern.progressoptions", back, &len) == 0 &&
            len == sizeof back && !memcmp(spin, back, sizeof back));
  check("kern.progressoptions: a part is EINVAL", set("kern.progressoptions", spin, 8) == EINVAL);
  memset(spin, 0, sizeof spin);
  set("kern.progressoptions", spin, sizeof spin);

  len = sizeof buf;
  check("hw.mempath: launchd's to write, and no one's to read",
        set("hw.mempath", "x", 1) == EPERM && get("hw.mempath", buf, &len) == EPERM);
  len = sizeof buf;
  check("kern.workload_config: launchd's to write, nothing to read",
        set("kern.workload_config", "x", 1) == EINVAL && get("kern.workload_config", buf, &len) == 0 && len == 0);
  len = sizeof buf;
  buf[0] = 0;
  check("kern.preoslog: nothing in it",
        set("kern.preoslog", buf, 1) == 0 && get("kern.preoslog", buf, &len) == 0 && len == 0);
  check("kern.coredump_encryption_key: taken", set("kern.coredump_encryption_key", buf, 65) == 0);
  check("  too long: EINVAL", set("kern.coredump_encryption_key", buf, 70000) == EINVAL);

  // memory_pressure -S -l warn.
  const int kq = kqueue();
  struct kevent ev;
  EV_SET(&ev, 0, EVFILT_MEMORYSTATUS, EV_ADD | EV_CLEAR, 0x1 | 0x2 | 0x4, 0, NULL);
  const int added = kevent(kq, &ev, 1, NULL, 0, NULL) == 0;
  const struct timespec wait_for = {5, 0};
  check("memorypressure_manual_trigger: critical", set_int("kern.memorypressure_manual_trigger", 2 << 16 | 4) == 0 &&
                                                       get_int("kern.memorystatus_vm_pressure_level") == 4);
  check("  tells who waits for it", added && kevent(kq, NULL, 0, &ev, 1, &wait_for) == 1 && ev.fflags == 4);
  check("  a level or a kind there is not: EINVAL", set_int("kern.memorypressure_manual_trigger", 2 << 16 | 3) == EINVAL &&
                                                        set_int("kern.memorypressure_manual_trigger", 7 << 16 | 2) == EINVAL);
  check("  back to normal", set_int("kern.memorypressure_manual_trigger", 2 << 16 | 1) == 0 &&
                                get_int("kern.memorystatus_vm_pressure_level") == 1);

  check("debug.toggle_address_reuse: this process's", set_int("debug.toggle_address_reuse", 1) == 0 &&
                                                          get_int("debug.toggle_address_reuse") == 1 &&
                                                          set_int("debug.toggle_address_reuse", 7) == 4 &&
                                                          set_int("debug.toggle_address_reuse", 0) == 0);
  if (mac)
    check("kern.curproc_arch_affinity: arch(1) sets it", set_int("kern.curproc_arch_affinity", 0x0100000c) == 0);
  else
    check("kern.curproc_arch_affinity: not on iOS", set_int("kern.curproc_arch_affinity", 0x0100000c) == ENOENT);

  int64_t families = 8;
  const char* kDelay = "net.link.generic.system.port_used.wake_pkt_event_delay_if_families";
  const char* kNotify = "net.link.generic.system.port_used.wake_pkt_event_notify";
  check("wake_pkt_event_*: for who is entitled to it",
        set(kDelay, &families, 8) == EPERM && set(kNotify, &families, 8) == EPERM);
  check("  0 for anyone to say", set_int(kNotify, 0) == 0 && get_int(kNotify) == 0);
  check("enable_netagent: no agent to turn on", set_int("net.link.generic.system.enable_netagent", 1) == ENOTSUP &&
                                                    set_int("net.link.generic.system.enable_netagent", 2) == EINVAL &&
                                                    set_int("net.link.generic.system.enable_netagent", 0) == 0);

  // struct necp_drop_dest_policy: a count, then a level, an order, a prefix and an address each.
  unsigned char drop[324] = {1}, kept[324];
  drop[4] = 10;                                           // NECP_SESSION_PRIORITY_DEFAULT
  drop[12] = 24, drop[13] = 16, drop[14] = 2, drop[17] = 192, drop[18] = 0, drop[19] = 2;  // 192.0.2.0/24
  len = sizeof kept;
  uint32_t order = 0;
  int e = set("net.necp.drop_dest_level", drop, sizeof drop);
  const int e2 = get("net.necp.drop_dest_level", kept, &len);
  memcpy(&order, kept + 8, 4);
  check("net.necp.drop_dest_level: kept, with the level's order",
        !e && !e2 && len == 324 && order == 9001 && kept[12] == 24);
  drop[12] = 33;
  check("  a prefix past the address: EINVAL", set("net.necp.drop_dest_level", drop, sizeof drop) == EINVAL);
  check("  another size: EINVAL", set("net.necp.drop_dest_level", drop, 100) == EINVAL);
  memset(drop, 0, sizeof drop);
  check("  none again", set("net.necp.drop_dest_level", drop, sizeof drop) == 0);

  // A modifier and a level (32 bytes), then the private and the public key, each after its length.
  const char* kCga = "net.inet6.send.cga_parameters";
  memset(buf, 0, sizeof buf);
  buf[0] = 0xab, buf[32] = 3, buf[34] = 'k', buf[37] = 5, buf[39] = 'p';
  e = set(kCga, buf, 32 + 2 + 3 + 2 + 5);
  unsigned char pub[200] = {0};
  len = sizeof pub;
  check("cga_parameters: the public key is given back", !e && !get(kCga, pub, &len) && len == 39 && pub[0] == 0xab &&
                                                            pub[32] == 5 && pub[34] == 'p');
  check("  cut short: ENOMEM", set(kCga, buf, 40) == ENOMEM);
  check("  too long: EINVAL", set(kCga, buf, 4133) == EINVAL);
  len = sizeof pub;
  check("  forgotten", sysctlbyname(kCga, NULL, NULL, buf, 0) == 0 && !get(kCga, pub, &len) && len == 0);

  check("vfs.nspace.complete: for who fetches files", set("vfs.nspace.complete", buf, 8) == EPERM);
  check("ktrace.init_background: only written", set_int("ktrace.init_background", 1) == 0 &&
                                                    get_int("ktrace.init_background") == -EINVAL);

  printf("%s\n", bad ? "failed" : "done");
  return bad != 0;
}
