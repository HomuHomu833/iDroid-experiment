// SPDX-License-Identifier: GPL-3.0-or-later

// Adding and removing addresses of lo0 and en0 (XNU bsd/netinet/in.c in_control, bsd/netinet6/in6.c
// in6_control): what is refused, what the lists and events then say, and that programs reach each
// other at an added address. The numbers are of bsd/sys/sockio.h and bsd/netinet6/in6_var.h.
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad, s4, s6;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

struct in4 { uint8_t len, family; uint16_t port; uint8_t ip[4]; uint8_t zero[8]; };
struct in6 { uint8_t len, family; uint16_t port; uint32_t flow; uint8_t ip[16]; uint32_t scope; };
static struct in4 v4(int a, int b, int c, int d) {
  struct in4 s = {16, 2, 0, {(uint8_t)a, (uint8_t)b, (uint8_t)c, (uint8_t)d}, {0}};
  return s;
}
static struct in6 v6(int first, int second, int last) {
  struct in6 s = {28, 30, 0, 0, {(uint8_t)first, (uint8_t)second}, 0};
  s.ip[15] = (uint8_t)last;
  return s;
}

static struct { char name[16]; struct in4 addr, dst, mask; } a4;
static union {
  struct {
    char name[16];
    struct in6 addr, dst, mask;
    int32_t flags;
    int64_t expire, preferred_end;
    uint32_t valid, preferred;
  } add;
  struct { char name[16]; int64_t expire, preferred_end; uint32_t valid, preferred; } life;
  uint8_t bytes[288];
} a6;

static int ask4(const char* name, unsigned request, struct in4 addr) {
  memset(a4.name, 0, 16);
  strcpy(a4.name, name);
  a4.addr = addr;
  return ioctl(s4, (unsigned long)request, &a4) ? errno : 0;
}
static int add4(const char* name, struct in4 addr, struct in4 mask) {
  memset(&a4, 0, sizeof a4);
  a4.mask = mask;
  return ask4(name, 0x8040691au, addr);
}
static int ask6(const char* name, unsigned request, struct in6 addr) {
  memset(a6.add.name, 0, 16);
  strcpy(a6.add.name, name);
  a6.add.addr = addr;
  return ioctl(s6, (unsigned long)request, &a6) ? errno : 0;
}
static int add6(const char* name, struct in6 addr, int length, uint32_t valid) {
  memset(&a6, 0, sizeof a6);
  a6.add.mask = v6(0, 0, 0);
  for (int i = 0; i < length; ++i) a6.add.mask.ip[i / 8] |= (uint8_t)(0x80 >> i % 8);
  a6.add.valid = a6.add.preferred = valid;
  return ask6(name, 0x8080691au, addr);
}
enum { kAddr = (int)0xc0206921, kMask = (int)0xc0206925, kBroadcast = (int)0xc0206923, kRemove = (int)0x80206919 };
enum { kAddr6 = (int)0xc1206921, kMask6 = (int)0xc1206925, kFlags6 = (int)0xc1206949, kLife6 = (int)0xc1206951,
       kRemove6 = (int)0x81206919 };

// Whether NET_RT_IFLIST (what getifaddrs reads) has the address, on the interface `index`
static int listed(int family, int index, const void* ip) {
  static uint8_t list[16384];
  size_t len = sizeof list;
  int mib[] = {4, 17, 0, family, 3, 0};
  if (sysctl(mib, 6, list, &len, NULL, 0)) return -1;
  int found = 0;
  for (size_t at = 0; at + 20 < len && *(uint16_t*)&list[at]; at += *(uint16_t*)&list[at])
    if (list[at + 3] == 12 && *(uint16_t*)&list[at + 12] == index)  // RTM_NEWADDR: the mask, the address
      found += family == 2 ? !memcmp(&list[at + 40], ip, 4) : !memcmp(&list[at + 56], ip, 16);
  return found;
}

static int bound(struct in4 at) {
  const int s = socket(AF_INET, SOCK_DGRAM, 0);
  const int error = bind(s, (struct sockaddr*)&at, sizeof at) ? errno : 0;
  close(s);
  return error;
}

// A server at `at`, or at every address, and a client of another process that chooses none: each
// sees the other at `at`, over a stream and over datagrams, whose answer arrives too.
static int reached(const void* at, int everywhere) {
  const int six = ((const struct in4*)at)->family == 30, family = six ? 30 : 2;
  const socklen_t size = six ? 28 : 16;
  const int ip = six ? 8 : 4, ip_size = six ? 16 : 4;
  uint8_t self[28], seen[28];
  socklen_t len = size;
  char got = 0;
  const int stream = socket(family, SOCK_STREAM, 0), dgram = socket(family, SOCK_DGRAM, 0);
  memcpy(self, at, size);
  if (everywhere) memset(self + ip, 0, (size_t)(size - ip));
  if (bind(stream, (struct sockaddr*)self, size) || listen(stream, 1) || getsockname(stream, (struct sockaddr*)self, &len) ||
      len != size || (!everywhere && memcmp(self + ip, (const uint8_t*)at + ip, (size_t)(size - ip))) ||
      bind(dgram, (struct sockaddr*)self, size)) {
    printf("server: %d\n", errno);
    return 0;
  }
  memcpy(self + ip, (const uint8_t*)at + ip, (size_t)(size - ip));
  const pid_t child = fork();
  if (!child) {
    for (int type = SOCK_STREAM; type <= SOCK_DGRAM; ++type) {
      const int c = socket(family, type, 0);
      len = size;
      if (connect(c, (struct sockaddr*)self, size)) _exit(10 * type + 1);
      if (getpeername(c, (struct sockaddr*)seen, &len) || memcmp(seen, self, size)) _exit(10 * type + 2);
      len = size;
      if (getsockname(c, (struct sockaddr*)seen, &len) || memcmp(seen + ip, self + ip, (size_t)(size - ip))) _exit(10 * type + 3);
      struct pollfd p = {c, POLLIN, 0};
      if (write(c, "q", 1) != 1 || poll(&p, 1, 5000) != 1 || read(c, &got, 1) != 1 || got != 'a') _exit(10 * type + 4);
    }
    const int c = socket(family, SOCK_DGRAM, 0);  // and one that does not connect
    struct pollfd p = {c, POLLIN, 0};
    len = size;
    if (sendto(c, "q", 1, 0, (struct sockaddr*)self, size) != 1) _exit(31);
    if (poll(&p, 1, 5000) != 1 || recvfrom(c, &got, 1, 0, (struct sockaddr*)seen, &len) != 1 || memcmp(seen, self, size)) _exit(32);
    _exit(0);
  }
  int bad_peers = 0;
  struct pollfd p = {stream, POLLIN, 0};
  if (poll(&p, 1, 5000) == 1) {
    len = size;
    const int c = accept(stream, (struct sockaddr*)seen, &len);
    bad_peers += len != size || memcmp(seen + ip, self + ip, (size_t)ip_size);
    if (read(c, &got, 1) != 1 || write(c, "a", 1) != 1) ++bad_peers;
    close(c);
  }
  for (int i = 0; i < 2; ++i) {
    p.fd = dgram;
    if (poll(&p, 1, 5000) != 1) break;
    len = size;
    if (recvfrom(dgram, &got, 1, 0, (struct sockaddr*)seen, &len) != 1 || memcmp(seen + ip, self + ip, (size_t)ip_size)) ++bad_peers;
    sendto(dgram, "a", 1, 0, (struct sockaddr*)seen, len);
  }
  int status = -1;
  waitpid(child, &status, 0);
  close(stream);
  close(dgram);
  if (status || bad_peers) printf("client %d, %d wrong peers\n", status >> 8, bad_peers);
  return !status && !bad_peers;
}

// IPV6_V6ONLY changes nothing of it, and reads back as it was set
static void only_six(struct in6 at) {
  const int s = socket(AF_INET6, SOCK_STREAM, 0);
  int on = 1, got = 0;
  socklen_t len = sizeof got;
  check("  with IPV6_V6ONLY", !setsockopt(s, 41, 27, &on, sizeof on) && !bind(s, (struct sockaddr*)&at, sizeof at) &&
                                  !getsockopt(s, 41, 27, &got, &len) && got == 1 && len == sizeof got);
  close(s);
}

static uint32_t event[64];
static int next_event(int listener, unsigned size, unsigned subclass, unsigned code) {
  struct pollfd p = {listener, POLLIN, 0};
  memset(event, 0, sizeof event);
  const long n = poll(&p, 1, 5000) == 1 ? recv(listener, event, sizeof event, 0) : -1;
  if (n == size && event[3] == subclass && event[5] == code) return 1;
  printf("event of %ld bytes, subclass %u code %u\n", n, event[3], event[5]);
  return 0;
}

int main(void) {
  s4 = socket(AF_INET, SOCK_DGRAM, 0);
  s6 = socket(AF_INET6, SOCK_DGRAM, 0);
  const int listener = socket(32, SOCK_RAW, 1);  // PF_SYSTEM, SYSPROTO_EVENT
  const uint32_t filter[3] = {1, 1, 1}, filter6[3] = {1, 1, 6};  // KEV_INET_SUBCLASS, KEV_INET6_SUBCLASS
  check("an event socket", listener >= 0 && !ioctl(listener, 0x800c6502ul, filter));
  const struct in4 none = {0}, second = v4(127, 0, 0, 2), own = v4(10, 99, 88, 77), wide = v4(255, 0, 0, 0);

  puts("IPv4");
  check("127.0.0.2 is no address yet", bound(second) == EADDRNOTAVAIL && listed(2, 1, second.ip) == 0);
  check("  nor one to remove", ask4("lo0", (unsigned)kRemove, second) == EADDRNOTAVAIL);
  check("added", !add4("lo0", second, wide));
  check("  its event", next_event(listener, 76, 1, 1) && !strcmp((char*)&event[8], "lo") && !memcmp(&event[12], second.ip, 4));
  check("  listed, and bound", listed(2, 1, second.ip) == 1 && !bound(second));
  check("  its mask, and not its broadcast address", !ask4("lo0", (unsigned)kMask, second) && !memcmp(a4.addr.ip, wide.ip, 4) &&
                                                      ask4("lo0", (unsigned)kBroadcast, second) == EINVAL);
  check("the first is still 127.0.0.1", !ask4("lo0", (unsigned)kAddr, none) && a4.addr.ip[3] == 1);
  check("added again: only changed", !add4("lo0", second, v4(255, 255, 255, 0)) && next_event(listener, 76, 1, 2) &&
                                         listed(2, 1, second.ip) == 1);
  check("reached at 127.0.0.2", reached(&second, 0));
  check("  by a server on every address", reached(&second, 1));

  check("10.99.88.77 has its class's mask", !add4("lo0", own, none) && next_event(listener, 76, 1, 1) &&
                                                !ask4("lo0", (unsigned)kMask, own) && !memcmp(a4.addr.ip, wide.ip, 4));
  check("reached at 10.99.88.77", reached(&own, 0));
  check("  by a server on every address", reached(&own, 1));
  const pid_t child = fork();
  if (!child) _exit(ask4("lo0", (unsigned)kRemove, own));
  int status = -1;
  waitpid(child, &status, 0);
  check("another process removes it", !status && next_event(listener, 76, 1, 3) && !memcmp(&event[12], own.ip, 4));
  check("  gone", bound(own) == EADDRNOTAVAIL && listed(2, 1, own.ip) == 0);
  check("127.0.0.2 removed", !ask4("lo0", (unsigned)kRemove, second) && bound(second) == EADDRNOTAVAIL);
  check("on en0, with a broadcast address", !add4("en0", own, v4(255, 255, 255, 0)) && listed(2, 4, own.ip) == 1 &&
                                                !ask4("en0", (unsigned)kBroadcast, own) && a4.addr.ip[3] == 255);
  check("  reached there", reached(&own, 0));
  check("  removed", !ask4("en0", (unsigned)kRemove, own) && listed(2, 4, own.ip) == 0);

  struct in4 other = second;
  other.family = 30;
  check("no address of another family", add4("lo0", other, wide) == EINVAL);
  check("nor 0.0.0.0, a group or everyone's", add4("lo0", v4(0, 0, 0, 0), wide) == EINVAL && add4("lo0", v4(224, 0, 0, 1), wide) == EINVAL &&
                                                 add4("lo0", v4(255, 255, 255, 255), wide) == EINVAL);
  check("neither is point-to-point", ask4("lo0", 0xc0206922u, none) == EINVAL && ask4("en0", 0xc0206922u, none) == EINVAL);
  check("an IPv6 socket asks nothing of IPv4", ioctl(s6, 0xc0206921ul, &a4) == -1 && errno == EINVAL);

  puts("IPv6");
  const struct in6 loop = v6(0, 0, 1), unique = v6(0xfd, 0x99, 7);
  struct in6 local = v6(0xfe, 0x80, 1);
  check("lo0 has ::1 and fe80::1", listed(30, 1, loop.ip) == 1 && listed(30, 1, local.ip) == 1);
  memset(&a6, 0, sizeof a6);
  check("  fe80::1 with its scope", !ask6("lo0", (unsigned)kAddr6, local) && a6.add.addr.scope == 1);
  local.scope = 4;
  check("  and no other's", ask6("lo0", (unsigned)kAddr6, local) == EINVAL);
  check("  of 64 bits", (local.scope = 0, !ask6("lo0", (unsigned)kMask6, local)) && a6.add.addr.ip[7] == 255 && !a6.add.addr.ip[8]);
  check("  that last", !ask6("lo0", (unsigned)kLife6, loop) && !a6.life.expire && a6.life.valid == ~0u);
  check("an IPv4 socket asks nothing of IPv6", ioctl(s4, 0xc1206921ul, &a6) == -1 && errno == EOPNOTSUPP);
  struct pollfd old = {listener, POLLIN, 0};  // IPv4's, not read above
  while (poll(&old, 1, 200) == 1) recv(listener, event, sizeof event, 0);
  check("events of IPv6", !ioctl(listener, 0x800c6502ul, filter6));
  check("fd99::7 on en0", !add6("en0", unique, 64, 1000) && listed(30, 4, unique.ip) == 1);
  check("  its event", next_event(listener, 192, 6, 1) && !strcmp((char*)&event[8], "en") && !memcmp(&event[14], unique.ip, 16) &&
                           event[40] == 64);
  check("  reached there", reached(&unique, 0));
  check("  by a server on every address", reached(&unique, 1));
  only_six(unique);
  local.scope = 1;
  check("  and at fe80::1%lo0", reached(&local, 0));
  check("  its flags", !ask6("en0", (unsigned)kFlags6, unique) && *(int32_t*)&a6.add.addr == 0);
  check("  its end", !ask6("en0", (unsigned)kLife6, unique) && a6.life.valid == 1000 && a6.life.expire > 1700000000);
  check("  removed", !ask6("en0", (unsigned)kRemove6, unique) && listed(30, 4, unique.ip) == 0 && next_event(listener, 192, 6, 3));
  const int late = socket(AF_INET6, SOCK_DGRAM, 0);
  check("  not to be bound", bind(late, (struct sockaddr*)&unique, sizeof unique) && errno == EADDRNOTAVAIL);
  check("  once", ask6("en0", (unsigned)kRemove6, unique) == EADDRNOTAVAIL);
  check("one of no time is gone at once", !add6("lo0", unique, 128, 0) && listed(30, 1, unique.ip) == 0);
  check("no group, no ::, no empty prefix", add6("lo0", v6(0xff, 2, 1), 64, 1) == EINVAL && add6("lo0", v6(0, 0, 0), 64, 1) == EINVAL &&
                                               add6("lo0", unique, 0, 1) == EINVAL);
  struct in6 shorter = unique;
  shorter.len = 16;
  check("nor one cut short", add6("lo0", shorter, 64, 1) == EAFNOSUPPORT);
  check("  the old way is no more", ask6("lo0", 0x8120690cu, unique) == EOPNOTSUPP);

  puts("Not root");
  check("nothing is changed", !seteuid(501) && add4("lo0", second, wide) == EPERM && ask4("lo0", (unsigned)kRemove, v4(127, 0, 0, 1)) == EPERM &&
                                  add6("lo0", unique, 64, 1) == EPERM);
  check("  but asked", !ask4("lo0", (unsigned)kAddr, none));
  if (bad) printf("%d failed\n", bad);
  else puts("done");
  return bad != 0;
}
