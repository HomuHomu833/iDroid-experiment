// SPDX-License-Identifier: GPL-3.0-or-later

// A routing socket is a datagram socket with a name of its own that any process of the guest can
// send to, so it hears messages wherever dup, fork and exec take it, and is gone with its last
// descriptor. The numbers and layouts are of XNU bsd/net/route.h and bsd/net/if.h.
// shortcut: routes are Android's, so a request changes none and only its answer is real, and
// multicast memberships are not told (RTM_NEWMADDR); both need a routing table of the guest's own.
#include "route_socket.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <vector>

#include "darwin.h"
#include "device_id.h"
#include "if_settings.h"
#include "proc.h"
#include "shm.h"

namespace idroid::route {
namespace {
namespace d = idroid::darwin;
using trap::Sys;

constexpr uint32_t kRoom = 128;  // shortcut: routing sockets the guest can have; XNU has no limit
constexpr char kPrefix[] = "idroid.route.";

struct Shared {
  shm::Lock lock;
  uint32_t kernel, last;  // names are of this kernel alone: another one may run beside it
  std::atomic<uint32_t> count{0};
  struct { uint32_t id; int family; } of[kRoom];  // id 0: free
};
Shared* g_shared;

socklen_t name_of(uint32_t id, sockaddr_un& name) {
  name = {};
  name.sun_family = AF_UNIX;
  const int n = snprintf(name.sun_path + 1, sizeof name.sun_path - 1, "%s%x.%x", kPrefix, g_shared->kernel, id);
  return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + n);
}

int datagram_socket() { return socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0); }

// Forgets the sockets that are gone.
void sweep() {
  const int probe = datagram_socket();
  if (probe < 0) return;
  for (auto& s : g_shared->of) {
    sockaddr_un name;
    if (!s.id) continue;
    const socklen_t len = name_of(s.id, name);
    if (connect(probe, reinterpret_cast<sockaddr*>(&name), len) && errno == ECONNREFUSED) {
      s.id = 0;
      --g_shared->count;
    }
  }
  close(probe);
}

// Sends to every socket but `except`.
void deliver(int family, const void* message, size_t size, uint32_t except) {
  if (!g_shared || !g_shared->count.load(std::memory_order_relaxed)) return;
  const int from = datagram_socket();
  if (from < 0) return;
  {
    shm::Hold hold(g_shared->lock);
    for (auto& s : g_shared->of) {
      if (!s.id || s.id == except || (s.family && s.family != family)) continue;
      sockaddr_un name;
      const socklen_t len = name_of(s.id, name);
      // One with no room left misses it, as on XNU.
      if (sendto(from, message, size, MSG_DONTWAIT | MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&name), len) < 0 &&
          errno == ECONNREFUSED) {
        s.id = 0;
        --g_shared->count;
      }
    }
  }
  close(from);
}

struct Part { int32_t bit; uint8_t size; uint8_t bytes[28]; };
enum { kDst = 1, kGateway = 2, kNetmask = 4, kIfp = 0x10, kIfa = 0x20, kBrd = 0x80 };  // RTA_*
enum { kAdd = 1, kDelete = 2, kNewAddr = 12, kDelAddr = 13 };                          // RTM_*
enum : uint32_t {  // RTF_*
  kUp = 1, kHost = 4, kDone = 0x40, kCloning = 0x100, kLlinfo = 0x400, kPrCloning = 0x10000,
  kLocal = 0x200000, kIfScope = 0x1000000, kCondemned = 0x2000000,
};

uint16_t index_of(bool lo) { return lo ? 1 : 4; }
bool link_local(const uint8_t* ip) { return ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80; }

Part sin(int32_t bit, uint32_t ip) {
  Part p{bit, 16, {16, 2}};
  memcpy(p.bytes + 4, &ip, 4);
  return p;
}
// The kernel's own form: a link-local address has its interface inside, not in the scope.
Part sin6(int32_t bit, const uint8_t* ip, bool lo) {
  Part p{bit, 28, {28, 30}};
  memcpy(p.bytes + 8, ip, 16);
  if (link_local(ip)) p.bytes[11] = static_cast<uint8_t>(index_of(lo));
  return p;
}
// A mask ends with its last byte that is not zero (rtm_scrub). A route's has all ones before it (rn_addmask).
Part mask4(uint32_t mask, bool of_route) {
  Part p = sin(kNetmask, mask);
  while (p.size > 4 && !p.bytes[p.size - 1]) --p.size;
  if (p.size == 4) p.size = 0;
  if (of_route) memset(p.bytes + 1, 0xff, 3);
  p.bytes[0] = p.size;
  return p;
}
Part mask6(const uint8_t* mask, bool of_route) {
  Part p{kNetmask, 28, {28, 30}};
  memcpy(p.bytes + 8, mask, 16);
  if (of_route) memset(p.bytes + 1, 0xff, 7);
  return p;
}
Part link(int32_t bit, bool lo, bool name, bool mac) {  // sockaddr_dl
  Part p{bit, 20, {20, 18, static_cast<uint8_t>(index_of(lo)), 0, static_cast<uint8_t>(lo ? 0x18 : 6)}};
  uint8_t* at = p.bytes + 8;
  if (name) {
    memcpy(at, lo ? "lo0" : "en0", 3);
    at += p.bytes[5] = 3;
  }
  if (mac && !lo) memcpy(at, device_id::mac_wifi(), p.bytes[6] = 6);
  return p;
}

// rt_msg1: the header, then its addresses, each but the last filled up to four bytes
void send(int family, uint8_t type, uint16_t index, uint32_t flags, std::initializer_list<Part> parts) {
  const bool of_address = type == kNewAddr || type == kDelAddr;  // ifa_msghdr, or rt_msghdr
  std::vector<uint8_t> m(of_address ? 20 : 92);
  int32_t bits = 0;
  size_t at = m.size();
  for (const Part& p : parts) {
    bits |= p.bit;
    m.resize(at + p.size);
    memcpy(m.data() + at, p.bytes, p.size);
    at += p.size ? (p.size + 3) & ~3 : 4;
  }
  const auto size = static_cast<uint16_t>(m.size());
  memcpy(m.data(), &size, 2);
  m[2] = 5;  // RTM_VERSION
  m[3] = type;
  memcpy(m.data() + (of_address ? 12 : 4), &index, 2);
  memcpy(m.data() + 8, &flags, 4);
  memcpy(m.data() + (of_address ? 4 : 12), &bits, 4);
  if (of_address) {
    const int32_t metric = netif::metric(index == 1);
    memcpy(m.data() + 16, &metric, 4);
  }
  deliver(family, m.data(), m.size(), 0);
}
}  // namespace

void init() {
  g_shared = new (shm::alloc(sizeof(Shared))) Shared();
  g_shared->kernel = static_cast<uint32_t>(getpid());
}

int open(int family) {
  const int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (fd < 0) return -errno;
  shm::Hold hold(g_shared->lock);
  if (g_shared->count == kRoom) sweep();
  for (auto& s : g_shared->of) {
    if (s.id) continue;
    sockaddr_un name;
    socklen_t len;
    do {
      len = name_of(++g_shared->last, name);
    } while (bind(fd, reinterpret_cast<sockaddr*>(&name), len) && errno == EADDRINUSE);
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&name), &(len = sizeof name)) || len <= offsetof(sockaddr_un, sun_path)) break;
    s = {g_shared->last, family};
    ++g_shared->count;
    return fd;
  }
  close(fd);
  return -ENOBUFS;
}

static bool own_name(int fd, sockaddr_un& name, socklen_t& len) {
  len = sizeof name;
  return !getsockname(fd, reinterpret_cast<sockaddr*>(&name), &len) && name.sun_family == AF_UNIX &&
         len > offsetof(sockaddr_un, sun_path) + sizeof kPrefix && !name.sun_path[0] &&
         !memcmp(name.sun_path + 1, kPrefix, sizeof kPrefix - 1);
}

bool is(int fd) {
  sockaddr_un name;
  socklen_t len;
  return g_shared && g_shared->count.load(std::memory_order_relaxed) && own_name(fd, name, len);
}

// configd listens for its own route acknowledgements. As the actual route belongs
// to Android, requests don't change it. Return an error if no reply could be queued.
Sys write(int fd, const void* message, size_t size) {
  if (size < 92 || size > UINT16_MAX) return Sys::fail(d::EINVAL_);
  std::vector<uint8_t> packet(static_cast<const uint8_t*>(message), static_cast<const uint8_t*>(message) + size);
  uint16_t said;
  memcpy(&said, packet.data(), 2);
  if (said != size || packet[2] != 5) return Sys::fail(d::EINVAL_);
  packet[8] |= kDone;
  const int32_t pid = proc::self_pid();
  memcpy(packet.data() + 16, &pid, 4);
  memset(packet.data() + 24, 0, 4);
  sockaddr_un name;
  socklen_t len;
  if (!own_name(fd, name, len)) return Sys::fail(d::EINVAL_);
  const ssize_t n = sendto(fd, packet.data(), size, MSG_DONTWAIT | MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&name), len);
  if (n < 0) return Sys::fail(d::err(errno));
  // The others hear of it too, unless it asks for silence (RTM_GET_SILENT).
  uint32_t kernel = 0, id = 0;
  char text[sizeof name.sun_path] = {};
  memcpy(text, name.sun_path + 1, len - offsetof(sockaddr_un, sun_path) - 1);
  if (packet[3] != 0x11 && sscanf(text + sizeof kPrefix - 1, "%x.%x", &kernel, &id) == 2)
    deliver(size > 93 ? packet[93] : 0, packet.data(), size, id);
  return Sys::ok(static_cast<uint64_t>(n));
}

void post(int family, const void* message, size_t size) { deliver(family, message, size, 0); }

void address_changed(bool added, bool lo, const netif::In4& a) {
  const uint16_t index = index_of(lo);
  const uint32_t up = added ? kUp : kCondemned;
  auto address = [&](uint32_t flags) {
    send(2, added ? kNewAddr : kDelAddr, index, flags | (added ? 0 : kUp),  // IFA_ROUTE, once it has one
         {mask4(a.mask, false), link(kIfp, lo, true, true), sin(kIfa, a.addr), sin(kBrd, a.broadcast)});
  };
  auto route = [&] {
    if (lo) send(2, added ? kAdd : kDelete, index, up | kHost | kLocal, {sin(kDst, a.addr), sin(kGateway, a.addr)});
    else send(2, added ? kAdd : kDelete, index, up | kCloning,
              {sin(kDst, a.addr & a.mask), link(kGateway, lo, false, false), mask4(a.mask, true)});
  };
  if (!added) route();
  address(lo ? 0 : kCloning);
  if (added) route();
}

void address_changed(bool added, bool lo, const netif::In6& a) {
  const uint16_t index = index_of(lo);
  auto address = [&] {
    const Part mask = mask6(a.mask, false), name = link(kIfp, lo, true, true), ip = sin6(kIfa, a.addr, lo);
    const uint8_t type = added ? kNewAddr : kDelAddr;
    const uint32_t flags = a.mask[15] == 0xff ? 0 : kCloning;
    if (lo) send(30, type, index, flags, {mask, name, ip, Part{kBrd, 0, {}}});  // a destination, of no family
    else send(30, type, index, flags, {mask, name, ip});
  };
  auto route = [&] {
    send(30, added ? kAdd : kDelete, index,
         (added ? kUp | kLlinfo : kCondemned) | kHost | kLocal | (link_local(a.addr) ? kIfScope : 0),
         {sin6(kDst, a.addr, lo), link(kGateway, lo, false, true)});
  };
  if (!added) route();
  address();
  if (added) route();
}

void prefix_changed(bool added, bool lo, const netif::In6& a, const netif::In6& via) {
  uint8_t prefix[16];
  for (int i = 0; i < 16; ++i) prefix[i] = a.addr[i] & a.mask[i];
  const Part ip = sin6(kIfa, via.addr, lo);
  Part gateway = link(kGateway, lo, false, false);
  if (lo) (gateway = ip).bit = kGateway;
  // nd6_rtmsg names no interface in the header
  send(30, added ? kAdd : kDelete, 0,
       kDone | (added ? kUp : kCondemned) | (lo ? kPrCloning : kCloning) | (link_local(a.addr) ? kIfScope : 0),
       {sin6(kDst, prefix, lo), gateway, mask6(a.mask, true), link(kIfp, lo, true, true), ip});
}

}  // namespace idroid::route
