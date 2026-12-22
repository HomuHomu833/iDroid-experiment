// SPDX-License-Identifier: GPL-3.0-or-later

// The control messages sent with a datagram. Network.framework gives each packet of a
// connection with a traffic class its class this way (SO_TRAFFIC_CLASS, 700 for video), so
// the send may not be refused for one. Recorded: the send's answer, and whether the datagram
// arrived. The addresses are loopback's. SO_TRAFFIC_CLASS and SO_NET_SERVICE_TYPE are
// bsd/sys/socket.h's and socket_private.h's numbers, the IP ones bsd/netinet/in.h's and
// bsd/netinet6/in6.h's.
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "abi.h"

enum { so_traffic_class = 0x1086, so_net_service_type = 0x1116, so_unknown = 0x7abc };
enum { ip_tos = 3, ipv6_hoplimit = 47, ipv6_tclass = 36 };

static int out, in;

static void send_one(const char* where, const char* what, const void* control, size_t len) {
  char byte = 'x', got[8];
  struct iovec iov = {&byte, 1};
  struct msghdr m = {0};
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  m.msg_control = (void*)control;
  m.msg_controllen = (socklen_t)len;
  errno = 0;
  ssize_t sent = sendmsg(out, &m, 0);
  int error = sent < 0 ? errno : 0;
  struct pollfd p = {in, POLLIN, 0};
  ssize_t n = poll(&p, 1, sent < 0 ? 0 : 2000) == 1 ? recv(in, got, sizeof got, MSG_DONTWAIT) : -1;
  char key[80];
  snprintf(key, sizeof key, "%s, %s", where, what);
  REC(key, "sent=%zd errno=%d arrived=%zd", sent, error, n);
}

static void one(const char* where, const char* what, int level, int type, const void* value, size_t size) {
  union {
    struct cmsghdr header;
    uint8_t bytes[64];
  } c;
  memset(&c, 0, sizeof c);
  c.header.cmsg_len = (socklen_t)CMSG_LEN(size);
  c.header.cmsg_level = level;
  c.header.cmsg_type = type;
  memcpy(CMSG_DATA(&c.header), value, size);
  send_one(where, what, &c, CMSG_SPACE(size));
}

static void all(const char* where) {
  const int video = 700, background = 200, no_class = 12345, negative = -5, service = 4, zero = 0, hops = 9;
  const uint8_t byte = 1;
  const int64_t wide = 700;
  send_one(where, "no control", NULL, 0);
  one(where, "traffic class 700", SOL_SOCKET, so_traffic_class, &video, sizeof video);
  one(where, "traffic class 200", SOL_SOCKET, so_traffic_class, &background, sizeof background);
  one(where, "a class there is not", SOL_SOCKET, so_traffic_class, &no_class, sizeof no_class);
  one(where, "a negative class", SOL_SOCKET, so_traffic_class, &negative, sizeof negative);
  one(where, "a class of one byte", SOL_SOCKET, so_traffic_class, &byte, sizeof byte);
  one(where, "a class of eight bytes", SOL_SOCKET, so_traffic_class, &wide, sizeof wide);
  one(where, "service type 4", SOL_SOCKET, so_net_service_type, &service, sizeof service);
  one(where, "a service type there is not", SOL_SOCKET, so_net_service_type, &no_class, sizeof no_class);
  one(where, "an unknown socket type", SOL_SOCKET, so_unknown, &zero, sizeof zero);
  one(where, "an unknown IP type", IPPROTO_IP, 200, &zero, sizeof zero);
  one(where, "an unknown IPv6 type", IPPROTO_IPV6, 200, &zero, sizeof zero);
  one(where, "an unknown level", 77, 1, &zero, sizeof zero);
  one(where, "IP_TOS", IPPROTO_IP, ip_tos, &zero, sizeof zero);
  one(where, "IPV6_TCLASS", IPPROTO_IPV6, ipv6_tclass, &zero, sizeof zero);
  one(where, "IPV6_HOPLIMIT", IPPROTO_IPV6, ipv6_hoplimit, &hops, sizeof hops);

  // Two in one: a class and then an IP option.
  struct {
    struct cmsghdr a;
    int class;
    struct cmsghdr b;
    int tos;
  } two = {{CMSG_LEN(4), SOL_SOCKET, so_traffic_class}, 700, {CMSG_LEN(4), IPPROTO_IP, ip_tos}, 0};
  send_one(where, "a class and IP_TOS", &two, sizeof two);
  two.b.cmsg_len = 400;
  send_one(where, "a class and a length past the end", &two, sizeof two);
  two.a.cmsg_len = 4;
  send_one(where, "a length within the header", &two, sizeof two);
  send_one(where, "part of a header", &two, 8);
}

int main(void) {
  struct sockaddr_in v4 = {sizeof v4, AF_INET, 0, {htonl(INADDR_LOOPBACK)}, {0}};
  socklen_t len = sizeof v4;
  in = socket(AF_INET, SOCK_DGRAM, 0);
  out = socket(AF_INET, SOCK_DGRAM, 0);
  REC("IPv4 ready", "%d", !bind(in, (struct sockaddr*)&v4, len) && !getsockname(in, (struct sockaddr*)&v4, &len) &&
                            !connect(out, (struct sockaddr*)&v4, len));
  all("IPv4");
  close(in);
  close(out);

  struct sockaddr_in6 v6 = {0};
  v6.sin6_len = sizeof v6;
  v6.sin6_family = AF_INET6;
  v6.sin6_addr = in6addr_loopback;
  len = sizeof v6;
  in = socket(AF_INET6, SOCK_DGRAM, 0);
  out = socket(AF_INET6, SOCK_DGRAM, 0);
  REC("IPv6 ready", "%d", !bind(in, (struct sockaddr*)&v6, len) && !getsockname(in, (struct sockaddr*)&v6, &len) &&
                            !connect(out, (struct sockaddr*)&v6, len));
  all("IPv6");
  close(in);
  close(out);

  int pair[2];
  REC("local datagram ready", "%d", !socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
  out = pair[0];
  in = pair[1];
  all("local datagram");
  ABI_END();
  return 0;
}
