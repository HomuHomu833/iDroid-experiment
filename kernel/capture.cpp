// SPDX-License-Identifier: GPL-3.0-or-later

// shortcut: of a connection only what the guest's calls tell is shown. There is no packet of
// acknowledgement alone, no refused connection (its port is gone with it), no FIN of a socket that is
// closed and not shut down, no fragments, no packet of aio's, and none that a read(2) takes from a
// socket without a peer. All of it needs a capture of the host's own, which takes CAP_NET_RAW.
#include "capture.h"

#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <vector>

#include "device_id.h"
#include "if_settings.h"
#include "route_socket.h"
#include "trap.h"

namespace idroid::trap {
bool guest_end(const sockaddr* host, socklen_t len, int* family, uint8_t* ip, uint16_t* port);
bool guest_peer(int fd, uint16_t* port);
}  // namespace idroid::trap

namespace idroid::capture::detail {
namespace {
struct End {
  int family;  // Darwin's: 2 or 30
  uint8_t ip[16];
  uint16_t port;  // in network order
};
struct Flow {
  int protocol;
  End here, there;
  bool lo;
};
enum : uint8_t { kFin = 1, kSyn = 2, kReset = 4, kPush = 8, kAck = 16 };

// What was shown of a TCP socket so far, by its descriptor
enum : uint8_t { kConnecting = 1, kEnded = 2 };
constexpr int kKept = 4096;
std::atomic<uint8_t> g_shown[kKept];
bool take(int fd, uint8_t what) { return fd < kKept && (g_shown[fd].fetch_and(~what) & what); }
bool mark(int fd, uint8_t what) { return fd >= kKept || (g_shown[fd].fetch_or(what) & what); }

template <typename T>
bool option(int fd, int level, int name, T& value) {
  socklen_t len = sizeof value;
  return !getsockopt(fd, level, name, &value, &len);
}

// The route to an address, kept a moment: a transfer asks for each of its calls
bool reached(const End& there, bool* lo, uint8_t* source) {
  thread_local struct { End to; bool lo, known; uint8_t source[16]; int64_t at; } last;
  timespec now;
  clock_gettime(CLOCK_MONOTONIC_COARSE, &now);
  if (last.at != now.tv_sec || last.to.family != there.family || memcmp(last.to.ip, there.ip, 16)) {
    last.to = there;
    last.at = now.tv_sec;
    last.known = route::to(there.family, there.ip, &last.lo, last.source);
  }
  *lo = last.lo;
  memcpy(source, last.source, 16);
  return last.known;
}

bool flow_of(int fd, const sockaddr* peer, socklen_t peer_len, Flow& f) {
  f = {};
  int domain = 0;
  if (!option(fd, SOL_SOCKET, SO_DOMAIN, domain) || !option(fd, SOL_SOCKET, SO_PROTOCOL, f.protocol)) return false;
  sockaddr_storage at{};
  socklen_t len = sizeof at;
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&at), &len) ||
      !trap::guest_end(reinterpret_cast<sockaddr*>(&at), len, &f.here.family, f.here.ip, &f.here.port)) return false;
  if (domain == AF_UNIX) f.protocol = IPPROTO_UDP;  // a private loopback port
  if (peer && peer_len) {
    if (!trap::guest_end(peer, peer_len, &f.there.family, f.there.ip, &f.there.port)) return false;
  } else {
    len = sizeof at;
    if (!getpeername(fd, reinterpret_cast<sockaddr*>(&at), &len) &&
        trap::guest_end(reinterpret_cast<sockaddr*>(&at), len, &f.there.family, f.there.ip, &f.there.port)) {
    } else if (domain == AF_UNIX && trap::guest_peer(fd, &f.there.port)) {
      f.there.family = f.here.family;
      memcpy(f.there.ip, f.here.ip, 16);
    } else {
      return false;
    }
  }
  constexpr uint8_t none[16] = {};
  uint8_t source[16];
  if (!reached(f.there, &f.lo, source)) return false;
  if (f.here.family != f.there.family || !memcmp(f.here.ip, none, 16)) memcpy(f.here.ip, source, 16);
  f.here.family = f.there.family;
  return true;
}

uint32_t sum(const uint8_t* p, size_t size, uint32_t so_far = 0) {
  for (size_t i = 0; i + 1 < size; i += 2) so_far += p[i] << 8 | p[i + 1];
  if (size & 1) so_far += p[size - 1] << 8;
  while (so_far >> 16) so_far = (so_far & 0xffff) + (so_far >> 16);
  return so_far;
}
void put16(uint8_t* p, uint32_t v) { p[0] = static_cast<uint8_t>(v >> 8), p[1] = static_cast<uint8_t>(v); }
void put32(uint8_t* p, uint32_t v) { put16(p, v >> 16), put16(p + 2, v & 0xffff); }

struct Segment {
  uint32_t seq = 0, ack = 0;
  uint8_t flags = 0;
};

// One packet of `f` with what `payload` has after its first `room` bytes, where the headers go
void show(const Flow& f, bool ours, std::vector<uint8_t>& bytes, size_t payload, const Segment& tcp) {
  static std::atomic<uint16_t> id{1};
  constexpr size_t room = 14 + 40 + 20;
  const End &from = ours ? f.here : f.there, &to = ours ? f.there : f.here;
  const bool out = ours || f.lo;
  const bool v4 = from.family == 2;
  const size_t width = v4 ? 4 : 16;
  const size_t own = f.protocol == IPPROTO_TCP ? 20 : f.protocol == IPPROTO_UDP ? 8 : 0;
  const size_t size = own + payload;
  uint8_t* t = bytes.data() + room - own;
  if (own) {
    memset(t, 0, own);
    memcpy(t, &from.port, 2);
    memcpy(t + 2, &to.port, 2);
  }
  size_t check = 0;  // where the checksum goes
  if (f.protocol == IPPROTO_TCP) {
    put32(t + 4, tcp.seq);
    if (tcp.flags & kAck) put32(t + 8, tcp.ack);
    t[12] = 5 << 4;
    t[13] = tcp.flags;
    put16(t + 14, 65535);
    check = 16;
  } else if (f.protocol == IPPROTO_UDP) {
    put16(t + 4, static_cast<uint32_t>(size));
    check = 6;
  } else {
    if (size < 4) return;
    put16(t + 2, 0);
    check = 2;
  }
  uint32_t covered = 0;
  if (f.protocol != IPPROTO_ICMP)
    covered = sum(from.ip, width, sum(to.ip, width, static_cast<uint32_t>(f.protocol) + (size & 0xffff)));
  uint32_t value = ~sum(t, size, covered) & 0xffff;
  if (f.protocol == IPPROTO_UDP && !value) value = 0xffff;
  put16(t + check, value);

  uint8_t* n = t - (v4 ? 20 : 40);
  memset(n, 0, v4 ? 20 : 40);
  if (v4) {
    n[0] = 0x45;
    put16(n + 2, static_cast<uint32_t>(20 + size));
    put16(n + 4, id++);
    if (f.protocol == IPPROTO_TCP) n[6] = 0x40;  // IP_DF
    n[8] = 64;
    n[9] = static_cast<uint8_t>(f.protocol);
    memcpy(n + 12, from.ip, 4);
    memcpy(n + 16, to.ip, 4);
    put16(n + 10, ~sum(n, 20));
  } else {
    n[0] = 0x60;
    put16(n + 4, static_cast<uint32_t>(size));
    n[6] = static_cast<uint8_t>(f.protocol);
    n[7] = 64;
    memcpy(n + 8, from.ip, 16);
    memcpy(n + 24, to.ip, 16);
  }
  uint8_t* l = n - bpf::link_size(f.lo);
  if (f.lo) {
    const uint32_t family = static_cast<uint32_t>(from.family);
    memcpy(l, &family, 4);
  } else {
    memset(l, 0, 12);  // the router's address, which an app is not told, is all zeros
    memcpy(l + (out ? 6 : 0), device_id::mac_wifi(), 6);
    if (out && v4 && (to.ip[0] & 0xf0) == 0xe0) {
      const uint8_t group[6] = {1, 0, 0x5e, static_cast<uint8_t>(to.ip[1] & 0x7f), to.ip[2], to.ip[3]};
      memcpy(l, group, 6);
    } else if (out && !v4 && to.ip[0] == 0xff) {
      l[0] = l[1] = 0x33;
      memcpy(l + 2, to.ip + 12, 4);
    } else if (out && v4 && to.ip[0] == 255) {
      memset(l, 0xff, 6);
    }
    put16(l + 12, v4 ? 0x0800 : 0x86dd);
  }
  bpf::tap({f.lo, out, l, static_cast<uint32_t>(t + size - l), ours && own});
}

// The number a direction of a connection starts with: the same to each process that has the socket
uint32_t first_number(const End& from, const End& to) {
  uint32_t h = 2166136261u;  // FNV-1a
  for (const End* e : {&from, &to}) {
    for (uint8_t b : e->ip) h = (h ^ b) * 16777619u;
    h = (h ^ e->port) * 16777619u;
  }
  return h;
}
struct Numbers {
  uint32_t here, there;  // the next of each
};
// shortcut: Linux before 4.19 does not tell what was sent, so there each packet has the first number
Numbers numbers(int fd, const Flow& f) {
  tcp_info t{};
  int unread = 0;
  option(fd, IPPROTO_TCP, TCP_INFO, t);
  ioctl(fd, FIONREAD, &unread);
  // Linux counts a FIN as a byte received
  const bool fin = t.tcpi_state >= 6 && t.tcpi_state != 10;  // TIME_WAIT and on, but not LISTEN
  return {static_cast<uint32_t>(first_number(f.here, f.there) + 1 + t.tcpi_bytes_sent - t.tcpi_bytes_retrans +
                                t.tcpi_notsent_bytes),
          static_cast<uint32_t>(first_number(f.there, f.here) + 1 + t.tcpi_bytes_received - unread - fin)};
}

void bare(const Flow& f, bool ours, const Segment& s) {
  std::vector<uint8_t> bytes(14 + 40 + 20);
  show(f, ours, bytes, 0, s);
}

struct KeepErrno {
  int value = errno;
  ~KeepErrno() { errno = value; }
};

void answered(const Flow& f) {
  const uint32_t here = first_number(f.here, f.there), there = first_number(f.there, f.here);
  bare(f, false, {there, here + 1, kSyn | kAck});
  bare(f, true, {here + 1, there + 1, kAck});
}
}  // namespace

void connecting(int fd, bool done, const sockaddr* peer, socklen_t len) {
  KeepErrno keep;
  take(fd, kConnecting | kEnded);
  Flow f;
  if (!flow_of(fd, peer, len, f) || f.protocol != IPPROTO_TCP) return;
  bare(f, true, {first_number(f.here, f.there), 0, kSyn});
  if (done) answered(f);
  else mark(fd, kConnecting);
}

void connected(int fd) {
  KeepErrno keep;
  Flow f;
  if (take(fd, kConnecting) && flow_of(fd, nullptr, 0, f)) answered(f);
}

void shut(int fd) {
  KeepErrno keep;
  connected(fd);
  Flow f;
  if (!flow_of(fd, nullptr, 0, f) || f.protocol != IPPROTO_TCP) return;
  const Numbers n = numbers(fd, f);
  bare(f, true, {n.here, n.there, kFin | kAck});
}

void data(int fd, bool out, const iovec* parts, int count, long size, const sockaddr* peer, socklen_t len) {
  KeepErrno keep;
  Flow f;
  if (!flow_of(fd, peer, len, f)) return;
  const bool tcp = f.protocol == IPPROTO_TCP;
  if (tcp) connected(fd);
  const bool ping = f.protocol == IPPROTO_ICMP || f.protocol == IPPROTO_ICMPV6;
  if (!tcp && !ping && f.protocol != IPPROTO_UDP) return;
  if (f.lo && !out && !ping) return;  // lo_output alone tells of a packet, once; a ping's answer has no other sender
  constexpr size_t room = 14 + 40 + 20;
  std::vector<uint8_t> bytes;
  Segment s;
  size_t most = 65535 - 48;
  if (tcp) {
    const Numbers n = numbers(fd, f);
    s = {out ? n.here : n.there, out ? n.there : n.here, kAck};
    if (!size) {
      size_t asked = 0;
      for (int i = 0; i < count; ++i) asked += parts[i].iov_len;
      s.flags |= kFin;
      if (!out && asked && !mark(fd, kEnded)) bare(f, false, s);
      return;
    }
    s.seq -= static_cast<uint32_t>(size);
    most = static_cast<size_t>(netif::mtu(f.lo)) - (f.here.family == 2 ? 40 : 60);
  }
  size_t left = static_cast<size_t>(size), skip = 0;
  do {
    const size_t part = std::min(left, most);
    bytes.assign(room + part, 0);
    for (size_t got = 0; got < part && count;) {
      const size_t n = std::min(part - got, parts->iov_len - skip);
      const uint8_t* from = static_cast<const uint8_t*>(parts->iov_base) + skip;
      // A packet's own buffer (ICMP's) is the kernel's, any other the guest's
      if (n && !trap::copy_in(bytes.data() + room + got, reinterpret_cast<uint64_t>(from), n)) {
        if (f.protocol != IPPROTO_ICMP) return;
        memcpy(bytes.data() + room + got, from, n);
      }
      got += n;
      skip += n;
      if (skip == parts->iov_len) ++parts, --count, skip = 0;
    }
    left -= part;
    if (tcp && !left) s.flags |= kPush;
    show(f, out, bytes, part, s);
    s.seq += static_cast<uint32_t>(part);
  } while (left);
}

}  // namespace idroid::capture::detail
