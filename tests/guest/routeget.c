// SPDX-License-Identifier: GPL-3.0-or-later

// The routes `netstat -rn` lists (sysctl_rtsock), and RTM_GET, which `route get` asks with: the route XNU finds for an address (bsd/net/rtsock.c
// route_output, bsd/net/route.c rt_lookup_common), each answer in full. The numbers are of
// bsd/net/route.h and bsd/sys/sockio.h.
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int bad, fd, mtu_lo, mtu_en;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

struct part { int size; uint8_t bytes[28]; };
#define END {-1, {0}}
#define V4(a, b, c, d) {16, {16, 2, 0, 0, a, b, c, d}}
#define V6(a, b, scope, last) {28, {28, 30, 0, 0, 0, 0, 0, 0, a, b, 0, scope, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last}}
#define LO0 {20, {20, 18, 1, 0, 24, 3, 0, 0, 'l', 'o', '0'}}
static struct part en0 = {20, {20, 18, 4, 0, 6, 3, 6, 0, 'e', 'n', '0'}};
enum { DST = 1, MASK = 4, IFP = 0x10, SCOPED = 0x1000000 };

static uint8_t got[2048];
static int length, error;  // of the answer, and of the request
static int put(uint8_t* m, int at, const struct part* p) {
  memcpy(m + at, p->bytes, (size_t)p->size);
  return at + (p->size ? (p->size + 3) & ~3 : 4);
}
static void ask(int type, uint32_t flags, int index, uint32_t addrs, const struct part* parts) {
  uint8_t m[512] = {0};
  int size = 92;
  for (; parts->size >= 0; ++parts) size = put(m, size, parts);
  *(uint16_t*)m = (uint16_t)size;
  m[2] = 5;
  m[3] = (uint8_t)type;
  *(uint16_t*)&m[4] = (uint16_t)index;
  *(uint32_t*)&m[8] = flags;
  *(uint32_t*)&m[12] = addrs;
  *(int*)&m[20] = 77;  // rtm_seq
  struct pollfd p = {fd, POLLIN, 0};
  while (poll(&p, 1, 0) == 1 && read(fd, got, sizeof got) > 0) {}  // of the addresses changed here
  memset(got, 0, sizeof got);
  error = write(fd, m, (size_t)size) == size ? 0 : errno;
  length = poll(&p, 1, 300) == 1 ? (int)read(fd, got, sizeof got) : 0;
}
// Whether that was answered with these
static int is(int index, uint32_t flags, uint32_t addrs, const struct part* parts) {
  uint8_t want[512] = {0};
  int size = 92;
  for (; parts->size >= 0; ++parts) size = put(want, size, parts);
  *(uint16_t*)want = (uint16_t)size;
  want[2] = 5;
  want[3] = 4;
  *(uint16_t*)&want[4] = (uint16_t)index;
  *(uint32_t*)&want[8] = flags | 0x40;  // RTF_DONE
  *(uint32_t*)&want[12] = addrs;
  *(int*)&want[16] = getpid();
  *(int*)&want[20] = 77;
  *(int*)&want[40] = index == 1 ? mtu_lo : mtu_en;
  if (!error && length == size && !memcmp(got, want, (size_t)size)) return 1;
  printf("  error %d; wanted, then got %d bytes:", error, length);
  for (int i = 0; i < size; ++i) printf("%s%02x", i % 4 ? "" : " ", want[i]);
  printf("\n ");
  for (int i = 0; i < length; ++i) printf("%s%02x", i % 4 ? "" : " ", got[i]);
  printf("\n");
  return 0;
}
static int refused(int why) {
  if (error == why && got[3] == 4 && *(int*)&got[24] == why && !(got[8] & 0x40)) return 1;
  printf("  error %d, in the answer %d, flags %x\n", error, *(int*)&got[24], *(unsigned*)&got[8]);
  return 0;
}

static void loopback(void) {
  const struct part self[] = {V4(127, 0, 0, 1), END}, other[] = {V4(127, 9, 9, 9), LO0, END};
  const struct part host[] = {V4(127, 0, 0, 1), V4(127, 0, 0, 1), END};
  const struct part net[] = {V4(127, 0, 0, 0), V4(127, 0, 0, 1), {5, {5, 255, 255, 255, 255}}, LO0, V4(127, 0, 0, 1), END};
  ask(4, 0, 0, DST, self);
  check("127.0.0.1: a host route, of no mask", is(1, 0x200005, 3, host));
  ask(4, 0, 0, DST | IFP, other);
  check("others of 127/8: the network's, with its interface", is(1, 0x901, 0x37, net));
  const struct part whole[] = {V4(127, 0, 0, 0), {5, {5, 0, 0, 0, 255}}, LO0, END};
  ask(4, 0, 0, DST | MASK | IFP, whole);
  check("127/8 by its mask", is(1, 0x901, 0x37, net));
}

static int change(const char* name, unsigned request, int family) {
  uint8_t r[128] = {0};  // in_aliasreq, 10.9.8.1/24, or in6_aliasreq_64, fd00::1/64
  strcpy((char*)r, name);
  if (family == AF_INET) {
    memcpy(r + 16, (uint8_t[]){16, 2, 0, 0, 10, 9, 8, 1}, 8);
    memcpy(r + 48, (uint8_t[]){16, 2, 0, 0, 255, 255, 255, 0}, 8);
  } else {
    r[16] = r[72] = 28;
    r[17] = r[73] = 30;
    r[24] = 0xfd;
    r[39] = 1;
    memset(r + 80, 255, 8);
    memset(r + 120, 255, 8);
  }
  uint8_t room[288] = {0};
  memcpy(room, r, sizeof r);
  const int s = socket(family, SOCK_DGRAM, 0), result = ioctl(s, (unsigned long)request, room);
  close(s);
  return !result;
}

static void subnet(void) {
  const struct part near[] = {V4(10, 9, 8, 77), LO0, END}, self[] = {V4(10, 9, 8, 1), LO0, END};
  const struct part net[] = {V4(10, 9, 8, 0), {20, {20, 18, 4, 0, 6}}, {7, {7, 255, 255, 255, 255, 255, 255}}, en0, V4(10, 9, 8, 1), END};
  struct part host[] = {V4(10, 9, 8, 1), {20, {20, 18, 4, 0, 6, 0, 6}}, LO0, V4(10, 9, 8, 1), END};
  memcpy(host[1].bytes + 8, en0.bytes + 11, 6);
  check("en0 takes 10.9.8.1/24", change("en0", 0x8040691au, AF_INET));
  ask(4, 0, 0, DST | IFP, near);
  check("a host of its subnet", is(4, 0x101, 0x37, net));
  ask(4, 0, 0, DST | IFP, self);
  check("itself, by lo0", is(1, 0x1220405, 0x33, host));
  ask(4, SCOPED, 4, DST | IFP, near);
  check("the host, asked of en0", is(4, 0x101, 0x37, net));
  ask(4, SCOPED, 1, DST | IFP, near);
  check("and of lo0: no route", refused(ESRCH));
  check("10.9.8.1 is gone", change("en0", 0x80206919u, AF_INET));
}

static void ipv6(void) {
  const struct part one[] = {V6(0, 0, 0, 1), LO0, END}, host[] = {V6(0, 0, 0, 1), V6(0, 0, 0, 1), LO0, V6(0, 0, 0, 1), END};
  ask(4, 0, 0, DST | IFP, one);
  check("::1", is(1, 0x200405, 0x33, host));
  const struct part local[] = {V6(0xfe, 0x80, 1, 9), LO0, END};
  const struct part net[] = {V6(0xfe, 0x80, 1, 0), V6(0xfe, 0x80, 1, 1),
                             {16, {16, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}}, LO0, V6(0xfe, 0x80, 1, 1), END};
  ask(4, 0, 0, DST | IFP, local);
  check("fe80::9%lo0: its link's", is(1, 0x1010001, 0x37, net));
  struct part beside[] = {V6(0xfe, 0x80, 0, 9), LO0, END};
  beside[0].bytes[24] = 1;
  ask(4, 0, 0, DST | IFP, beside);
  check("with the interface beside the address", is(1, 0x1010001, 0x37, net));

  const struct part near[] = {V6(0xfd, 0, 0, 5), END};
  check("lo0 takes fd00::1/64", change("lo0", 0x8080691au, AF_INET6));
  ask(4, 0, 0, DST, near);
  const struct part prefix[] = {V6(0xfd, 0, 0, 0), V6(0xfe, 0x80, 1, 1), net[2], END};
  check("a host of its prefix", is(1, 0x10001, 7, prefix));
  check("fd00::1 is gone", change("lo0", 0x81206919u, AF_INET6));
}

// The table as sysctl gives it, by CTL_NET (4) and PF_ROUTE (17): DUMP 1, FLAGS 2, DUMP2 7. Its size, checked to be of whole messages
static uint8_t table[16384];
static int list(int family, int op, int flags) {
  int mib[] = {4, 17, 0, family, op, flags}, at = 0;
  size_t need = 0, size = sizeof table;
  memset(table, 0, sizeof table);
  if (sysctl(mib, 6, NULL, &need, NULL, 0) || sysctl(mib, 6, table, &size, NULL, 0) || need < size) return -1;
  while (at < (int)size && *(uint16_t*)&table[at] >= 92 + 16 && table[at + 2] == 5 && table[at + 3] == (op == 7 ? 0x14 : 4))
    at += *(uint16_t*)&table[at];
  return at == (int)size ? at : -1;
}
// Where in it that route is, or -1
static int at(int size, int type, int index, uint32_t flags, uint32_t parent, uint32_t addrs, const struct part* parts) {
  uint8_t want[512] = {0};
  int length = 92;
  for (; parts->size >= 0; ++parts) length = put(want, length, parts);
  *(uint16_t*)want = (uint16_t)length;
  want[2] = 5;
  want[3] = (uint8_t)type;
  *(uint16_t*)&want[4] = (uint16_t)index;
  *(uint32_t*)&want[8] = flags;
  *(uint32_t*)&want[12] = addrs;
  *(uint32_t*)&want[20] = parent;
  *(int*)&want[40] = index == 1 ? mtu_lo : mtu_en;
  for (int i = 0; i + length <= size; i += *(uint16_t*)&table[i])
    if (!memcmp(table + i, want, (size_t)length)) return i;
  return -1;
}
static void dump(void) {
  const struct part one = V4(127, 0, 0, 1), five = {5, {5, 255, 255, 255, 255}}, all = V6(0, 0, 0, 1);
  const struct part net[] = {V4(127, 0, 0, 0), one, five, one, END}, host[] = {one, one, one, END}, host6[] = {all, all, all, END};
  int size = list(AF_INET, 1, 0), first = at(size, 4, 1, 0x901, 0, 0x27, net);
  check("the table has 127/8, then 127.0.0.1", first >= 0 && at(size, 4, 1, 0x200005, 0, 0x23, host) == first + *(uint16_t*)&table[first]);
  check("and IPv4's routes alone", at(size, 4, 1, 0x200405, 0, 0x23, host6) == -1);
  size = list(AF_INET6, 1, 0);
  check("IPv6's has ::1", at(size, 4, 1, 0x200405, 0, 0x23, host6) >= 0 && at(size, 4, 1, 0x200005, 0, 0x23, host) == -1);
  size = list(0, 7, 0);
  first = at(size, 0x14, 1, 0x200005, 0, 0x23, host);
  check("all of them, IPv4's first (netstat's)", first >= 0 && at(size, 0x14, 1, 0x200405, 0, 0x23, host6) > first);
  check("a family without routes has none", list(AF_UNIX, 1, 0) == 0);

  const struct part self = V4(10, 9, 8, 1), link = {20, {20, 18, 4, 0, 6}};
  const struct part subnet[] = {V4(10, 9, 8, 0), link, {7, {7, 255, 255, 255, 255, 255, 255}}, self, END};
  struct part mine[] = {self, {20, {20, 18, 4, 0, 6, 0, 6}}, self, END};
  memcpy(mine[1].bytes + 8, en0.bytes + 11, 6);
  check("en0 takes 10.9.8.1/24 again", change("en0", 0x8040691au, AF_INET));
  size = list(0, 7, 0);
  first = at(size, 0x14, 4, 0x101, 0, 0x27, subnet);
  check("its network", first >= 0);
  check("then itself, with its network's flags beside its own",
        first >= 0 && at(size, 0x14, 1, 0x1220405, 0x101, 0x23, mine) == first + *(uint16_t*)&table[first]);
  size = list(0, 2, 0x400);  // RTF_LLINFO
  check("those of a flag: itself, not its network", at(size, 4, 1, 0x1220405, 0, 0x23, mine) >= 0 && at(size, 4, 4, 0x101, 0, 0x27, subnet) == -1);
  int only = size > 0;
  for (int i = 0; i < size; i += *(uint16_t*)&table[i]) only &= !!(*(uint32_t*)&table[i + 8] & 0x400);
  check("and no other", only);
  uint8_t r[32] = "en0";
  const int s = socket(AF_INET, SOCK_DGRAM, 0);
  size = list(0, 1, 0);
  uint32_t count = 0;
  for (int i = 0; i < size; i += *(uint16_t*)&table[i]) count += table[i + 4] == 4;
  check("en0 counts its routes", !ioctl(s, 0xc0206989ul, r) && *(uint32_t*)&r[16] == count);  // SIOCGIFGETRTREFCNT
  close(s);
  check("10.9.8.1 is gone again", change("en0", 0x80206919u, AF_INET));
  check("and its routes", at(list(0, 7, 0), 0x14, 4, 0x101, 0, 0x27, subnet) == -1);
}

static void refusals(void) {
  const struct part self[] = {V4(127, 0, 0, 1), END}, none[] = {END}, strange[] = {{16, {16, 1}}, END},
                    high[] = {{16, {16, 41}}, END}, tiny[] = {{7, {7, 2, 0, 0, 127, 0, 0}}, END},
                    small6[] = {{16, {16, 30}}, END}, brief[] = {{8, {8, 2, 0, 0, 127, 0, 0, 1}}, END};
  ask(4, 0, 0, DST, none);
  check("no address EINVAL", refused(EINVAL));
  ask(4, 0, 0, MASK, self);
  check("no destination EINVAL", refused(EINVAL));
  ask(4, 0, 0, DST, high);
  check("no such family EINVAL", refused(EINVAL));
  ask(4, 0, 0, DST, strange);
  check("one without routes EAFNOSUPPORT", refused(EAFNOSUPPORT));
  ask(4, 0, 0, DST, tiny);
  check("a cut IPv4 address EINVAL", refused(EINVAL));
  ask(4, 0, 0, DST, small6);
  check("a cut IPv6 address EINVAL", refused(EINVAL));
  ask(4, 0x8000000, 0, DST, self);
  check("RTF_PROXY EINVAL", refused(EINVAL));
  ask(4, 0, 0, DST, brief);
  check("an IPv4 address of eight bytes will do", !error && got[95] == 0 && got[96] == 127);
  uint8_t m[92] = {92, 0, 4, 4};
  check("another version EPROTONOSUPPORT", write(fd, m, sizeof m) == -1 && errno == EPROTONOSUPPORT);
  const struct part away[] = {V4(203, 0, 113, 1), END};
  ask(0x11, SCOPED, 1, DST, away);  // RTM_GET_SILENT
  check("a silent request's answer alone says ESRCH", !error && got[3] == 4 && *(int*)&got[24] == ESRCH);
}

// The default route is the phone's: what every one has
static void away(void) {
  const struct part to[] = {V4(203, 0, 113, 1), LO0, END}, all[] = {V4(0, 0, 0, 0), {0, {0}}, END};
  ask(4, 0, 0, DST | IFP, to);
  if (error == ESRCH) {
    printf("no network: the default route is not checked\n");
    return;
  }
  const uint32_t flags = *(uint32_t*)&got[8];
  const int gateway = flags & 2;
  printf("  the default route: flags %x, gateway %d.%d.%d.%d, from %d.%d.%d.%d\n", flags, got[112], got[113], got[114], got[115],
         got[length - 12], got[length - 11], got[length - 10], got[length - 9]);
  check("an address far away: the default route by en0",
        !error && got[4] == 4 && got[12] == 0x37 && got[92] == 16 && !*(int*)&got[96] && flags == (gateway ? 0x40010843u : 0x40000941u));
  check("its gateway, empty mask, interface and address",
        got[108] == (gateway ? 16 : 20) && length == (gateway ? 164 : 168) && !*(int*)&got[length - 40] &&
            !memcmp(&got[length - 36], en0.bytes, 20) && got[length - 16] == 16 && *(int*)&got[length - 12]);
  uint8_t first[256];
  const int size = length;
  memcpy(first, got, sizeof first);
  ask(4, 0, 0, DST | MASK | IFP, (const struct part[]){all[0], all[1], LO0, END});
  check("the same by its own name", !error && length == size && !memcmp(got, first, (size_t)size));
  ask(4, SCOPED, 4, DST | IFP, to);
  check("the same asked of en0", !error && length == size && !memcmp(got, first, (size_t)size));
  ask(4, SCOPED, 1, DST | IFP, to);
  check("none by lo0", refused(ESRCH));
  if (gateway) {
    struct part router[] = {V4(0, 0, 0, 0), END};
    memcpy(router[0].bytes + 4, first + 112, 4);
    ask(4, 0, 0, DST, router);
    check("the gateway itself is on the link", !error && !(got[8] & 2) && got[109] == 18 && got[4] == 4);
  }
  ask(4, 0, 0, DST | IFP, (const struct part[]){V6(0x20, 1, 0, 1), LO0, END});
  if (error) check("no IPv6 route: ESRCH", refused(ESRCH));
  else check("IPv6's default route", got[4] == 4 && (*(uint32_t*)&got[8] & 0x40000041) == 0x40000041 && got[93] == 30 && got[92] == 28);
  printf("  IPv6: error %d flags %x gateway family %d, %02x%02x:%02x%02x\n", error, *(unsigned*)&got[8], got[121], got[128], got[129], got[130], got[131]);
}

int main(void) {
  fd = socket(PF_ROUTE, SOCK_RAW, 0);
  const int s = socket(AF_INET, SOCK_DGRAM, 0);
  uint8_t mac[32] = "en0", lo[32] = "lo0", en[32] = "en0";
  ioctl(s, 0xc020699eul, mac);  // SIOCGIFLLADDR
  memcpy(en0.bytes + 11, mac + 18, 6);
  ioctl(s, 0xc0206933ul, lo);  // SIOCGIFMTU
  ioctl(s, 0xc0206933ul, en);
  mtu_lo = *(int*)&lo[16];
  mtu_en = *(int*)&en[16];
  close(s);
  check("a routing socket", fd >= 0);
  loopback();
  subnet();
  ipv6();
  dump();
  refusals();
  away();
  printf("%s\n", bad ? "failed" : "done");
  return bad != 0;
}
