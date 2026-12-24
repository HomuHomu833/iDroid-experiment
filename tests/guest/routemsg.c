// SPDX-License-Identifier: GPL-3.0-or-later

// What routing sockets hear when an address of lo0 or en0, or the interface, changes (XNU
// bsd/net/rtsock.c rt_newaddrmsg, rt_ifmsg): each message in full, in XNU's order, in another
// process than the one that asks. The numbers are of bsd/net/route.h and bsd/sys/sockio.h.
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// ioctls by a child, which says how they went
static int change4(const char* name, unsigned request, int last, int length) {
  fflush(stdout);
  const pid_t child = fork();
  if (!child) {
    uint8_t r[64] = {0};  // in_aliasreq: name, address, broadcast, mask
    const uint8_t ip[] = {16, 2, 0, 0, 10, 9, 8, (uint8_t)last};
    strcpy((char*)r, name);
    memcpy(r + 16, ip, 8);
    r[48] = 16;
    r[49] = 2;
    for (int i = 0; i < length; ++i) r[52 + i / 8] |= (uint8_t)(0x80 >> i % 8);
    _exit(ioctl(socket(AF_INET, SOCK_DGRAM, 0), (unsigned long)request, r) ? errno : 0);
  }
  int status = -1;
  return waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
static int change6(const char* name, unsigned request, int last, int length) {
  fflush(stdout);
  const pid_t child = fork();
  if (!child) {
    uint8_t r[288] = {0};  // in6_aliasreq_64: name, address, destination, mask, flags, times
    const uint32_t forever = 0xffffffff;
    strcpy((char*)r, name);
    r[16] = r[72] = 28;
    r[17] = r[73] = 30;
    r[24] = 0xfd;
    r[39] = (uint8_t)last;
    for (int i = 0; i < length; ++i) r[80 + i / 8] |= (uint8_t)(0x80 >> i % 8);
    memcpy(r + 120, &forever, 4);
    memcpy(r + 124, &forever, 4);
    _exit(ioctl(socket(AF_INET6, SOCK_DGRAM, 0), (unsigned long)request, r) ? errno : 0);
  }
  int status = -1;
  return waitpid(child, &status, 0) == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
#define ADD4 0x8040691au
#define REMOVE4 0x80206919u
#define ADD6 0x8080691au
#define REMOVE6 0x81206919u

static uint8_t got[2048];
static int next(int fd) {  // the next message's size, or 0
  struct pollfd p = {fd, POLLIN, 0};
  return poll(&p, 1, 300) == 1 ? (int)read(fd, got, sizeof got) : 0;
}

enum { ADD = 1, DELETE = 2, NEWADDR = 12, DELADDR = 13, IFINFO = 14 };
struct part { int size; uint8_t bytes[28]; };

// Whether the next message has this header and these addresses. A size of -1 ends them.
static int is(int fd, int type, int index, uint32_t flags, uint32_t addrs, const struct part* parts) {
  uint8_t want[512] = {0};
  const int address = type == NEWADDR || type == DELADDR;
  int at = address ? 20 : 92, size = at;
  for (; parts->size >= 0; ++parts) {
    memcpy(want + at, parts->bytes, (size_t)parts->size);
    size = at + parts->size;
    at += parts->size ? (parts->size + 3) & ~3 : 4;
    if (!parts->size) size = at - 4;
  }
  *(uint16_t*)want = (uint16_t)size;
  want[2] = 5;
  want[3] = (uint8_t)type;
  *(uint16_t*)&want[address ? 12 : 4] = (uint16_t)index;
  *(uint32_t*)&want[8] = flags;
  *(uint32_t*)&want[address ? 4 : 12] = addrs;
  const int n = next(fd);
  if (n == size && !memcmp(got, want, (size_t)size)) return 1;
  printf("  wanted %d bytes of type %d, got %d:", size, type, n);
  for (int i = 0; i < n; ++i) printf("%s%02x", i % 4 ? "" : " ", got[i]);
  printf("\n");
  return 0;
}

#define END {-1, {0}}
#define V6(first, last) {28, {28, 30, 0, 0, 0, 0, 0, 0, first, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last}}
#define ONES 255, 255, 255, 255, 255, 255, 255, 255
#define LO0 {20, {20, 18, 1, 0, 24, 3, 0, 0, 'l', 'o', '0'}}
static struct part en0 = {20, {20, 18, 4, 0, 6, 3, 6, 0, 'e', 'n', '0'}};

static int quiet(int fd) {
  const int n = next(fd);
  if (n) printf("  a message of type %d\n", got[3]);
  return !n;
}

static void loopback4(int all) {
  const struct part address[] = {{7, {7, 2, 0, 0, 255, 255, 255}}, LO0, {16, {16, 2, 0, 0, 10, 9, 8, 1}},
                                 {16, {16, 2, 0, 0, 10, 9, 8, 1}}, END};
  const struct part route[] = {{16, {16, 2, 0, 0, 10, 9, 8, 1}}, {16, {16, 2, 0, 0, 10, 9, 8, 1}}, END};
  check("lo0 takes an IPv4 address", !change4("lo0", ADD4, 1, 24));
  check("it is told of, then the route to it",
        is(all, NEWADDR, 1, 0, 0xb4, address) && is(all, ADD, 1, 0x200005, 3, route));
  check("and removed", !change4("lo0", REMOVE4, 1, 24));
  check("the route goes, then the address",
        is(all, DELETE, 1, 0x2200004, 3, route) && is(all, DELADDR, 1, 1, 0xb4, address));
  check("once more it is refused", change4("lo0", REMOVE4, 1, 24) == EADDRNOTAVAIL);
  check("which nobody hears of", quiet(all));
}

static void ethernet4(int all) {
  const struct part address[] = {{7, {7, 2, 0, 0, 255, 255, 255}}, en0, {16, {16, 2, 0, 0, 10, 9, 8, 1}},
                                 {16, {16, 2, 0, 0, 10, 9, 8, 255}}, END};
  const struct part route[] = {{16, {16, 2, 0, 0, 10, 9, 8, 0}}, {20, {20, 18, 4, 0, 6}},
                               {7, {7, 255, 255, 255, 255, 255, 255}}, END};
  check("en0 takes an IPv4 address", !change4("en0", ADD4, 1, 24));
  check("it is told of, then the route to its subnet",
        is(all, NEWADDR, 4, 0x100, 0xb4, address) && is(all, ADD, 4, 0x101, 7, route));
  check("another of that subnet comes and goes unheard",
        !change4("en0", ADD4, 2, 24) && !change4("en0", REMOVE4, 2, 24) && quiet(all));
  check("the first is removed", !change4("en0", REMOVE4, 1, 24));
  check("the route goes, then the address",
        is(all, DELETE, 4, 0x2000100, 7, route) && is(all, DELADDR, 4, 0x101, 0xb4, address));
}

static void loopback6(int all) {
  const struct part address[] = {{28, {28, 30, 0, 0, 0, 0, 0, 0, ONES}}, LO0, V6(0xfd, 1), {0, {0}}, END};
  const struct part route[] = {V6(0xfd, 1), {20, {20, 18, 1, 0, 24}}, END};
  struct part prefix[] = {V6(0xfd, 0), V6(0xfe, 1), {28, {28, 255, 255, 255, 255, 255, 255, 255, ONES}},
                          LO0, V6(0xfe, 1), END};
  prefix[1].bytes[9] = prefix[4].bytes[9] = 0x80;  // fe80::1, with its interface inside
  prefix[1].bytes[11] = prefix[4].bytes[11] = 1;
  check("lo0 takes an IPv6 address", !change6("lo0", ADD6, 1, 64));
  check("it is told of, the route to it, that to its prefix",
        is(all, NEWADDR, 1, 0x100, 0xb4, address) && is(all, ADD, 1, 0x200405, 3, route) &&
            is(all, ADD, 0, 0x10041, 0x37, prefix));
  check("another of that prefix brings no other of those",
        !change6("lo0", ADD6, 2, 64) && next(all) && got[3] == NEWADDR && next(all) && got[3] == ADD && quiet(all) &&
            !change6("lo0", REMOVE6, 2, 64) && next(all) && got[3] == DELETE && next(all) && got[3] == DELADDR && quiet(all));
  check("the first is removed", !change6("lo0", REMOVE6, 1, 64));
  check("its route goes, the address, the prefix's route",
        is(all, DELETE, 1, 0x2200004, 3, route) && is(all, DELADDR, 1, 0x100, 0xb4, address) &&
            is(all, DELETE, 0, 0x2010040, 0x37, prefix));
}

static void ethernet6(int all) {
  const struct part address[] = {{28, {28, 30, 0, 0, 0, 0, 0, 0, ONES, ONES}}, en0, V6(0xfd, 1), END};
  struct part route[] = {V6(0xfd, 1), {20, {20, 18, 4, 0, 6, 0, 6}}, END};
  memcpy(route[1].bytes + 8, en0.bytes + 11, 6);
  check("en0 takes an IPv6 address of no prefix", !change6("en0", ADD6, 1, 128));
  check("it is told of, then the route to it",
        is(all, NEWADDR, 4, 0, 0x34, address) && is(all, ADD, 4, 0x200405, 3, route) && quiet(all));
  check("and both go",
        !change6("en0", REMOVE6, 1, 128) && is(all, DELETE, 4, 0x2200004, 3, route) &&
            is(all, DELADDR, 4, 0, 0x34, address) && quiet(all));
}

static void interface(int all) {
  const int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct { char name[16]; int32_t value, rest[3]; } r = {"lo0", 0, {0}};
  ioctl(s, 0xc0206933ul, &r);  // SIOCGIFMTU
  const int mtu = r.value;
  r.value = 4000;
  check("lo0 takes another MTU", !ioctl(s, 0x80206934ul, &r));
  const int n = next(all);
  check("which its message has", n == 112 && *(uint16_t*)got == 112 && got[2] == 5 && got[3] == IFINFO && !*(int*)&got[4] &&
                                     (got[8] & 9) == 9 && *(uint16_t*)&got[12] == 1 && got[16] == 24 && *(int*)&got[24] == 4000);
  r.value = mtu;
  check("and its own again", !ioctl(s, 0x80206934ul, &r) && next(all) == 112 && *(int*)&got[24] == mtu);
  ioctl(s, 0xc0206911ul, &r);  // SIOCGIFFLAGS
  r.value &= ~1;
  check("lo0 goes down, which is told", !ioctl(s, 0x80206910ul, &r) && next(all) == 112 && got[3] == IFINFO && !(got[8] & 1));
  check("again, which is not", !ioctl(s, 0x80206910ul, &r) && quiet(all));
  r.value |= 1;
  check("and up", !ioctl(s, 0x80206910ul, &r) && next(all) == 112 && (got[8] & 1));
  close(s);
}

// A request's answer, which everyone hears unless it asks for silence.
static void requests(int all, int only4, int only6) {
  uint8_t get[108] = {108, 0, 5, 4};  // RTM_GET of 127.0.0.1 (routeget.c has the answers)
  get[12] = 1;
  get[92] = 16;
  get[93] = 2;
  get[96] = 127;
  get[99] = 1;
  check("a request is answered", write(only4, get, sizeof get) == sizeof get && next(only4) == 124 && (got[8] & 0x40));
  check("everyone hears of it", next(all) == 124 && *(int*)&got[16] == getpid());
  check("but one that hears of another family", quiet(only6));
  get[3] = 0x11;  // RTM_GET_SILENT
  check("a silent one", write(only4, get, sizeof get) == sizeof get && next(only4) == 124 && quiet(all));
}

int main(void) {
  const int first = socket(PF_ROUTE, SOCK_RAW, 0), all = dup(first);
  const int only4 = socket(PF_ROUTE, SOCK_RAW, AF_INET), only6 = socket(PF_ROUTE, SOCK_RAW, AF_INET6);
  check("sockets for every family, IPv4, IPv6", all >= 0 && only4 >= 0 && only6 >= 0 && !close(first));
  check("which are raw ones", socket(PF_ROUTE, SOCK_DGRAM, 0) == -1 && errno == EPROTONOSUPPORT);

  // en0's own address, for its messages
  const int s = socket(AF_INET, SOCK_DGRAM, 0);
  uint8_t mac[32] = "en0";
  check("en0 has an address of its link", !ioctl(s, 0xc020699eul, mac));  // SIOCGIFLLADDR
  memcpy(en0.bytes + 11, mac + 18, 6);
  close(s);

  loopback4(all);
  check("the IPv4 socket heard the same four",
        next(only4) && got[3] == NEWADDR && next(only4) && got[3] == ADD && next(only4) && got[3] == DELETE &&
            next(only4) && got[3] == DELADDR && quiet(only4));
  check("the IPv6 one none", quiet(only6));
  ethernet4(all);
  while (next(only4)) {}
  loopback6(all);
  ethernet6(all);
  check("the IPv4 socket hears nothing of IPv6", quiet(only4));
  while (next(only6)) {}
  interface(all);
  check("a socket of one family hears nothing of interfaces", quiet(only4) && quiet(only6));
  requests(all, only4, only6);

  printf("%s\n", bad ? "failed" : "done");
  return bad != 0;
}
