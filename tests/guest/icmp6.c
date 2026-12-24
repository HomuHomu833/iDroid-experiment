// SPDX-License-Identifier: GPL-3.0-or-later

// ICMPv6 sockets as ping6 uses them: ICMP6_FILTER (XNU bsd/netinet6/icmp6.c icmp6_ctloutput) and
// echoes from the guest's own addresses. The numbers are of bsd/netinet/icmp6.h, bsd/netinet6/in6.h
// and bsd/netinet6/in6_var.h.
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

struct in6 { uint8_t len, family; uint16_t port; uint32_t flow; uint8_t ip[16]; uint32_t scope; };
static struct in6 v6(int first, int second, int last) {
  struct in6 s = {28, 30, 0, 0, {(uint8_t)first, (uint8_t)second}, 0};
  s.ip[15] = (uint8_t)last;
  return s;
}
static int ioctl6(unsigned request, struct in6 addr) {  // an in6_aliasreq, or an in6_ifreq as its start
  struct { char name[16]; struct in6 addr, dst, mask; int32_t flags; int64_t times[2]; uint32_t valid, preferred; } r;
  memset(&r, 0, sizeof r);
  strcpy(r.name, "lo0");
  r.addr = addr;
  r.mask = v6(0xff, 0xff, 0xff);
  memset(r.mask.ip, 0xff, 16);
  r.valid = r.preferred = 1000;
  const int s = socket(30, SOCK_DGRAM, 0);
  const int e = ioctl(s, (unsigned long)request, &r) ? errno : 0;
  close(s);
  return e;
}

static int option(int s, int level, int name, const void* value, socklen_t len) {
  return setsockopt(s, level, name, value, len) ? errno : 0;
}

// Sends an echo to `at` (or the peer) with the control ping6 sends, and says whether its answer
// arrives from `from`, whole and with a hop limit.
static int echoed(int s, const struct in6* at, const struct in6* from, uint8_t seq) {
  uint8_t out[16] = {128, 0, 0, 0, 0x12, 0x34, 0, seq, 'i', 'D', 'r', 'o', 'i', 'd', 1, 2}, in[64];
  uint32_t control[64] = {16, 41, 42, 1};  // IPV6_USE_MIN_MTU: 1
  struct iovec v = {out, sizeof out};
  struct msghdr m;
  memset(&m, 0, sizeof m);
  m.msg_name = (void*)at;
  m.msg_namelen = at ? sizeof *at : 0;
  m.msg_iov = &v;
  m.msg_iovlen = 1;
  m.msg_control = control;
  m.msg_controllen = 16;
  if (sendmsg(s, &m, 0) != sizeof out) {
    printf("send: %d\n", errno);
    return 0;
  }
  struct pollfd p = {s, POLLIN, 0};
  if (poll(&p, 1, from ? 3000 : 300) != 1) return 0;
  struct in6 sender;
  memset(&sender, 0, sizeof sender);
  memset(control, 0, sizeof control);
  v.iov_base = in;
  v.iov_len = sizeof in;
  m.msg_name = &sender;
  m.msg_namelen = sizeof sender;
  m.msg_controllen = sizeof control;
  const ssize_t n = recvmsg(s, &m, 0);
  if (!from) return 1;
  const int hops = m.msg_controllen >= 16 && control[1] == 41 && control[2] == 47 && control[3] == 64;
  if (n != sizeof out || in[0] != 129 || memcmp(in + 4, out + 4, sizeof out - 4) || !hops ||
      memcmp(sender.ip, from->ip, 16) || sender.scope != from->scope) {
    printf("%zd bytes, type %d, id %02x%02x seq %d, hops %d, from %02x%02x::%02x%%%u\n", n, in[0], in[4], in[5], in[7],
           hops, sender.ip[0], sender.ip[1], sender.ip[15], sender.scope);
    return 0;
  }
  return 1;
}

int main(void) {
  const struct in6 loop = v6(0, 0, 1), added = v6(0xfd, 0x98, 9);
  struct in6 local = v6(0xfe, 0x80, 1);
  local.scope = 1;
  enum { kIcmp6 = 58, kFilter = 18, kIpv6 = 41, kRecvHops = 37, kRecvPathMtu = 43 };
  const int s = socket(30, SOCK_DGRAM, kIcmp6);
  uint32_t filter[8], all[8], reply[8] = {0};
  memset(all, 0xff, sizeof all);
  reply[129 >> 5] = 1u << (129 & 31);
  socklen_t len = sizeof filter;
  check("a new filter lets all through", !getsockopt(s, kIcmp6, kFilter, filter, &len) && len == 32 && !memcmp(filter, all, 32));
  check("one is kept", !option(s, kIcmp6, kFilter, reply, 32) && !getsockopt(s, kIcmp6, kFilter, filter, &len) && len == 32 &&
                           !memcmp(filter, reply, 32));
  len = 8;
  check("  and read in part", !getsockopt(s, kIcmp6, kFilter, filter, &len) && len == 8);
  check("  not set in part", option(s, kIcmp6, kFilter, reply, 8) == EMSGSIZE);
  check("  nor from nowhere", option(s, kIcmp6, kFilter, (void*)8, 32) == EFAULT);
  const int udp = socket(30, SOCK_DGRAM, 0);
  check("no other socket has one", option(udp, kIcmp6, kFilter, reply, 32) == EINVAL);
  close(udp);

  const int on = 1;
  check("IPV6_RECVPATHMTU", !option(s, kIpv6, kRecvPathMtu, &on, sizeof on));
  check("IPV6_RECVHOPLIMIT", !option(s, kIpv6, kRecvHops, &on, sizeof on));
  check("::1 answers", echoed(s, &loop, &loop, 1));
  uint32_t none[8] = {0};
  check("no answer passes a filter without its type", !option(s, kIcmp6, kFilter, none, 32) && !echoed(s, &loop, 0, 2));
  check("a filter of no length lets all through again", !option(s, kIcmp6, kFilter, 0, 0) && echoed(s, &loop, &loop, 3));

  check("fe80::1%lo0 answers", echoed(s, &local, &local, 4));
  check("fd98::9 answers once added", !ioctl6(0x8080691au, added) && echoed(s, &added, &added, 5));
  const int c = socket(30, SOCK_DGRAM, kIcmp6);
  check("  and a connected socket", !option(c, kIpv6, kRecvHops, &on, sizeof on) &&
                                        !connect(c, (struct sockaddr*)&added, sizeof added) && echoed(c, 0, &added, 6));
  check("  and ::1 is still itself", echoed(s, &loop, &loop, 7));
  uint8_t wrong[16] = {128};
  uint32_t control[4] = {16, 41, 42, 2};
  struct iovec v = {wrong, sizeof wrong};
  struct msghdr m;
  memset(&m, 0, sizeof m);
  m.msg_name = (void*)&loop;
  m.msg_namelen = sizeof loop;
  m.msg_iov = &v;
  m.msg_iovlen = 1;
  m.msg_control = control;
  m.msg_controllen = sizeof control;
  check("IPV6_USE_MIN_MTU is -1, 0 or 1", sendmsg(s, &m, 0) == -1 && errno == EINVAL);
  ioctl6(0x81206919u, added);
  if (!bad) printf("done\n");
  return bad != 0;
}
