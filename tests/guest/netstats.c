// SPDX-License-Identifier: GPL-3.0-or-later

// What netstat -s, -m, -i and -a ask for (network_cmds netstat.tproj): the statistics structures,
// by name and by number, the interface MIB's supplemental data, and the lists of local and
// routing sockets. Sizes and record layouts: XNU bsd/netinet/*_var.h, bsd/sys/mbuf.h, unpcb.h,
// socketvar.h, bsd/net/route_private.h, if_mib_private.h.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static uint32_t u32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }

static uint8_t buf[16384];

// `cuts`: a short buffer takes what fits (SYSCTL_PROC with MIN), else it is ENOMEM.
static const struct stat_name { const char* name; size_t size; int cuts, mib[4]; } kStats[] = {
  {"net.inet.ip.stats", 196, 1, {4, 2, 0, 12}},       {"net.inet.icmp.stats", 368, 0, {4, 2, 1, 2}},
  {"net.inet.igmp.v3stats", 168, 0, {0}},             {"net.inet.tcp.stats", 912, 1, {4, 2, 6, 4}},
  {"net.inet.udp.stats", 104, 1, {4, 2, 17, 2}},      {"net.inet.ipsec.stats", 12432, 0, {0}},
  {"net.inet6.ip6.stats", 3592, 1, {4, 30, 41, 6}},   {"net.inet6.ip6.rip6stats", 56, 0, {4, 30, 41, 36}},
  {"net.inet6.icmp6.stats", 4344, 0, {4, 30, 58, 1}}, {"net.link.ether.inet.stats", 64, 1, {0}},
  {"net.key.pfkeystat", 4240, 1, {0}},                {"net.stats.stats", 64, 0, {0}},
  {"net.api_stats", 416, 0, {0}},                     {"kern.ipc.mbstat", 584, 0, {0}},
  {"kern.ipc.mb_stat", 960, 0, {0}},                  {"kern.ipc.extbkidlestat", 60, 0, {0}},
};

static void statistics(void) {
  char what[96];
  for (size_t i = 0; i < sizeof kStats / sizeof *kStats; ++i) {
    const struct stat_name* s = &kStats[i];
    size_t len = 0, full = sizeof buf, small = 8;
    int ok = !sysctlbyname(s->name, NULL, &len, NULL, 0) && len == s->size;
    ok = ok && !sysctlbyname(s->name, buf, &full, NULL, 0) && full == s->size;
    const int r = sysctlbyname(s->name, buf, &small, NULL, 0);
    ok = ok && (s->cuts ? !r && small == 8 : r == -1 && errno == ENOMEM);
    if (s->mib[0]) {
      int mib[4], got[6];
      size_t n = 6;
      memcpy(mib, s->mib, sizeof mib);
      full = sizeof buf;
      ok = ok && !sysctl(mib, 4, buf, &full, NULL, 0) && full == s->size;
      ok = ok && !sysctlnametomib(s->name, got, &n) && n == 4 && !memcmp(got, mib, sizeof mib);
    }
    snprintf(what, sizeof what, "%s", s->name);
    check(what, ok);
  }
  int one = 1;
  check("a statistic cannot be written", sysctlbyname("net.inet.tcp.stats", NULL, NULL, &one, sizeof one) == -1 && errno == EPERM);
  size_t len = sizeof buf;
  sysctlbyname("kern.ipc.mb_stat", buf, &len, NULL, 0);
  check("seven classes of network buffer", u32(buf) == 7 && !strcmp((char*)buf + 8, "mbuf") && u32(buf + 24) == 512 &&
                                              !strcmp((char*)buf + 8 + 6 * 136, "mbuf_16kcl"));
  int en0[6] = {4, 18, 0, 2, 1, 5};  // CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, lo0, IFDATA_SUPPLEMENTAL
  len = sizeof buf;
  check("an interface's supplemental data", !sysctl(en0, 6, buf, &len, NULL, 0) && len == 712);
  len = 100;
  check("as much of it as fits", !sysctl(en0, 6, buf, &len, NULL, 0) && len == 100);
  en0[4] = 77;
  len = sizeof buf;
  check("no such interface", sysctl(en0, 6, buf, &len, NULL, 0) == -1 && errno == ENOENT);
}

// The record of `kind` whose bytes at `at` are `want`, and the XSO_SOCKET after it.
static const uint8_t* find(const uint8_t* list, size_t len, size_t head, uint32_t kind, size_t at, const void* want,
                           size_t n, const uint8_t** so) {
  const uint8_t* hit = NULL;
  for (size_t p = head; p + 8 < len && u32(list + p) >= 8 && p + u32(list + p) <= len; p += (u32(list + p) + 7) & ~7u) {
    if (hit && u32(list + p + 4) == 1) { *so = list + p; return hit; }
    if (u32(list + p + 4) == kind && !memcmp(list + p + at, want, n)) hit = list + p;
  }
  return NULL;
}

static uint8_t* list(const char* name, size_t* len) {
  if (sysctlbyname(name, NULL, len, NULL, 0)) return NULL;
  uint8_t* out = calloc(1, *len + 1);
  if (sysctlbyname(name, out, len, NULL, 0)) { free(out); return NULL; }
  return out;
}

static void ports(void) {
  uint8_t head[64];
  size_t len = sizeof head;
  const int r = sysctlbyname("net.link.generic.system.port_used.list", head, &len, NULL, 0);
  if (geteuid()) check("the ports in use are root's to read", r == -1 && errno == EPERM);
  else check("no port is kept for a sleeping interface", !r && len == 32 && u32(head) == 32 && !u32(head + 8) && u32(head + 12) == 140);
}

static void sockets(void) {
  struct sockaddr_un name = {.sun_family = AF_UNIX};
  snprintf(name.sun_path, sizeof name.sun_path, "/private/var/tmp/netstats.%d", getpid());
  unlink(name.sun_path);
  int server = socket(AF_UNIX, SOCK_STREAM, 0), client = socket(AF_UNIX, SOCK_STREAM, 0), pair[2];
  check("a listener, its client and a datagram pair",
        !bind(server, (struct sockaddr*)&name, sizeof name) && !listen(server, 4) &&
            !connect(client, (struct sockaddr*)&name, sizeof name) && !socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) &&
            write(pair[0], "12345", 5) == 5);
  const int route = socket(PF_ROUTE, SOCK_RAW, 0), pid = getpid();

  size_t len = 0;
  const uint8_t* so = NULL;
  uint8_t* l = list("net.local.stream.pcblist_n", &len);
  const size_t path = strlen(name.sun_path) + 1;
  const uint8_t* r = l ? find(l, len, 24, 0x200, 76 + 2, name.sun_path, path, &so) : NULL;  // XSO_UNPCB, xu_addr
  check("the listener is listed under its name", r && u32(r) == 588 && r[77] == AF_UNIX);
  check("as this process's stream that accepts", r && so[16] == SOCK_STREAM && (u32(so + 20) & SO_ACCEPTCONN) &&
                                                     (int)u32(so + 72) == pid);
  r = l ? find(l, len, 24, 0x200, 332 + 2, name.sun_path, path, &so) : NULL;  // xu_caddr
  check("the client is listed with its peer's name", r && (so[26] & 2) && r[76] == 0);
  check("the list ends as it began", l && len > 48 && !memcmp(l, l + len - 24, 8));
  free(l);

  l = list("net.local.dgram.pcblist_n", &len);
  int waiting = 0;
  for (size_t p = 24; l && p + 24 < len; p += (u32(l + p) + 7) & ~7u) waiting += u32(l + p + 4) == 0x200 && u32(l + p + 56) == 5;
  check("the pair's five waiting bytes are listed", waiting > 0);
  free(l);

  uint32_t count = 0;
  len = sizeof count;
  check("net.local.pcbcount counts them", !sysctlbyname("net.local.pcbcount", &count, &len, NULL, 0) && count >= 4);

  const uint16_t family = PF_ROUTE;
  l = list("net.route.pcblist", &len);
  r = l ? find(l, len, 32, 0x400, 16, &family, 2, &so) : NULL;  // XSO_ROUTEPCB, xrp_family
  check("the routing socket is listed", route >= 0 && r && u32(r) == 536 && so[16] == SOCK_RAW);
  free(l);
  l = list("net.key.pcblist", &len);
  check("no key socket is", l && len == 32 && u32(l) == 32 && !u32(l + 8));
  free(l);
  unlink(name.sun_path);
}

int main(void) {
  statistics();
  ports();
  sockets();
  printf(bad ? "FAILED\n" : "done\n");
  return bad;
}
