// SPDX-License-Identifier: GPL-3.0-or-later

// A routing socket is a datagram socket with a name of its own that any process of the guest can
// send to, so it hears messages wherever dup, fork and exec take it, and is gone with its last
// descriptor. The numbers and layouts are of XNU bsd/net/route.h and bsd/net/if.h.
// shortcut: routes are Android's, so a request to change them is acknowledged and changes none, and
// multicast memberships are not told (RTM_NEWMADDR); both need a routing table of the guest's own.
#include "route_socket.h"

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <map>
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

// A route's mask as RTM_GET has it: without the zeros at its end, for IPv6 too, and empty for the default route's
Part mask_of(int family, const Route& r) {
  Part p{kNetmask, 0, {}};
  const int start = family == 2 ? 4 : 8;
  for (int i = 0; i < (family == 2 ? 4 : 16); ++i)
    if ((p.bytes[start + i] = r.mask[i])) p.size = static_cast<uint8_t>(start + i + 1);
  if (p.size) memset(p.bytes, 0xff, start);
  p.bytes[0] = p.size;
  return p;
}

// The addresses after a header, each but the last filled up to four bytes: their RTA_* bits
int32_t append(std::vector<uint8_t>& m, const std::vector<Part>& parts) {
  int32_t bits = 0;
  size_t at = m.size();
  for (const Part& p : parts) {
    bits |= p.bit;
    m.resize(at + p.size);
    memcpy(m.data() + at, p.bytes, p.size);
    at += p.size ? (p.size + 3) & ~3 : 4;
  }
  return bits;
}

// rt_msg1
void send(int family, uint8_t type, uint16_t index, uint32_t flags, std::initializer_list<Part> parts) {
  const bool of_address = type == kNewAddr || type == kDelAddr;  // ifa_msghdr, or rt_msghdr
  std::vector<uint8_t> m(of_address ? 20 : 92);
  const int32_t bits = append(m, parts);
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

// node_lookup: the longest match, of the routes scoped to an interface or, with 0, of the others.
// With a mask, only where its destination has a route of that very mask.
const Route* match(const std::vector<Route>& routes, int width, const uint8_t* dst, const uint8_t* mask,
                   uint32_t scope) {
  const Route* best = nullptr;
  auto usable = [&](const Route& r) { return ((r.flags & kIfScope) ? index_of(r.ifa_lo) : 0u) == scope; };
  for (const Route& r : routes) {
    if (!usable(r)) continue;
    bool in = true;
    for (int i = 0; i < width && in; ++i) in = (dst[i] & r.mask[i]) == r.dst[i];
    if (!in) continue;
    const int longer = best ? memcmp(r.mask, best->mask, width) : 1;
    if (longer > 0 || (!longer && (r.flags & kHost) && !(best->flags & kHost))) best = &r;
  }
  if (!best || !mask) return best;
  for (const Route& r : routes)
    if (usable(r) && !(r.flags & kHost) && !memcmp(r.dst, best->dst, width) && !memcmp(r.mask, mask, width)) return &r;
  return nullptr;
}

// rt_lookup_common (XNU bsd/net/route.c), which prefers a route scoped to the interface asked for,
// the default route's, or that of the route found.
const Route* lookup(const std::vector<Route>& routes, int width, const uint8_t* dst, const uint8_t* mask,
                    uint32_t scope) {
  constexpr uint8_t none[16] = {};
  auto is_default = [&](const Route* r) { return !memcmp(r->dst, none, width) && !memcmp(r->mask, none, width); };
  const Route* first = nullptr;  // the default route
  for (const Route& r : routes)
    if (!first && !(r.flags & kIfScope) && is_default(&r)) first = &r;
  const bool any = !scope;
  const Route *plain = match(routes, width, dst, mask, 0), *found = plain;
  if (any && first) scope = index_of(first->lo);
  if (plain && (!plain->lo || (plain->flags & kGatewayed))) {
    found = nullptr;
    if (index_of(plain->lo) != scope) {
      if (any) scope = index_of(plain->lo);
      else if (scope != index_of(true) || memcmp(dst, plain->ifa, width)) plain = nullptr;
    }
  }
  if (!found) found = match(routes, width, dst, mask, scope);
  if (!found || (plain && ((is_default(found) && !is_default(plain)) || (!(found->flags & kHost) && (plain->flags & kHost)))))
    found = plain;
  if (!found && first && index_of(first->lo) == scope) found = first;
  return found;
}

// A route in full: rt_msghdr, or as much of rt_msghdr2 as is the same, and its addresses (rt_msg2)
void describe(std::vector<uint8_t>& m, int family, const Route& r, bool ifp, bool ifa) {
  auto address = [&](int32_t bit, const uint8_t* bytes) {
    uint32_t ip4;
    memcpy(&ip4, bytes, 4);
    return family == 2 ? sin(bit, ip4) : sin6(bit, bytes, r.ifa_lo);
  };
  std::vector<Part> parts = {address(kDst, r.dst), r.link ? link(kGateway, r.ifa_lo, false, r.flags & kLocal)
                                                          : address(kGateway, r.gateway)};
  if (!(r.flags & kHost)) parts.push_back(mask_of(family, r));
  if (ifp) parts.push_back(link(kIfp, r.lo, true, true));
  if (ifa) parts.push_back(address(kIfa, r.ifa));
  m.resize(92);
  const int32_t has = append(m, parts);
  m.resize(parts.back().size ? (m.size() + 3) & ~size_t{3} : m.size() + 4);  // the last is filled up too
  const uint16_t index = index_of(r.lo), size = static_cast<uint16_t>(m.size());
  const uint32_t mtu = netif::mtu(r.lo);
  memcpy(&m[0], &size, 2);
  memcpy(&m[4], &index, 2);
  memcpy(&m[8], &r.flags, 4);
  memcpy(&m[12], &has, 4);
  memset(&m[36], 0, 56);  // rt_metrics
  memcpy(&m[40], &mtu, 4);
}

// RTM_GET (rtsock.c route_output): makes of the request `m` its answer, or says why there is none.
int answer(std::vector<uint8_t>& m, int& family) {
  int32_t bits;
  uint32_t flags;
  memcpy(&flags, &m[8], 4);
  memcpy(&bits, &m[12], 4);
  uint8_t dst[28] = {}, gateway[28] = {}, netmask[28] = {};  // as much of each as is read (rt_xaddrs)
  for (size_t bit = 0, at = 92; bit < 8 && at < m.size(); ++bit) {  // RTAX_MAX
    if (!(bits & 1 << bit)) continue;
    const size_t size = m[at];
    if (at + size > m.size() || size > 128 || size == 1) return d::EINVAL_;
    if (bit < 3) memcpy(bit == 0 ? dst : bit == 1 ? gateway : netmask, &m[at], size < 28 ? size : 28);
    if (!size) break;  // the last one, whatever else is said to follow
    at += (size + 3) & ~size_t{3};
  }
  const int asked = dst[1];
  auto too_short = [](const uint8_t* sa) { return (sa[1] == 2 && sa[0] < 8) || (sa[1] == 30 && sa[0] < 28); };
  constexpr int kMax = 41;  // AF_MAX
  if (!(bits & kDst) || m.size() == 92 || asked >= kMax || gateway[1] >= kMax || too_short(dst) ||
      too_short(gateway))
    return d::EINVAL_;
  const bool v4 = asked == 2, internet = v4 || asked == 30;
  if (((flags & kIfScope) && !internet) || (flags & kProxy)) return d::EINVAL_;
  if (!internet) return d::EAFNOSUPPORT_;
  const int width = v4 ? 4 : 16, start = v4 ? 4 : 8;
  uint8_t* ip = dst + start;
  uint32_t scope = 0;
  if (flags & kIfScope) scope = m[4] | m[5] << 8;
  if (!v4 && (link_local(ip) || (ip[0] == 0xff && (ip[1] & 0xf0) != 0x30 && ((ip[1] & 15) == 1 || (ip[1] & 15) == 2)))) {
    uint32_t said;  // IN6_IS_SCOPE_EMBED: its interface is inside it, or beside
    memcpy(&said, dst + 24, 4);
    if (!said) said = ip[2] << 8 | ip[3];
    ip[2] = ip[3] = 0;
    if (!scope) scope = said;
  }

  const std::vector<Route> routes = all(asked);
  const Route* r = lookup(routes, width, ip, (bits & kNetmask) ? netmask + start : nullptr, scope);
  if (!r) return d::ESRCH_;
  describe(m, asked, *r, bits & (kIfp | kIfa), bits & (kIfp | kIfa));
  family = asked;
  return 0;
}
}  // namespace

// sysctl_dumpentry for each route, in the order rn_walktree comes by: by address, then interface it is
// scoped to, and of one network the longest mask first.
std::vector<uint8_t> dump(uint8_t family, int op, uint32_t flags) {
  const bool by_flags = op == 2 || op == 10, second = op == 7;  // NET_RT_FLAGS[_PRIV], NET_RT_DUMP2
  std::vector<uint8_t> out;
  for (const int af : {2, 30}) {
    if (family && family != af) continue;
    std::map<std::array<uint8_t, 34>, Route> table;
    const std::vector<Route> routes = all(af);
    for (const Route& r : routes) {
      std::array<uint8_t, 34> key;
      memcpy(&key[0], r.dst, 16);
      if (af == 30 && link_local(r.dst)) key[3] = static_cast<uint8_t>(index_of(r.ifa_lo));
      key[16] = static_cast<uint8_t>((r.flags & kIfScope) ? index_of(r.ifa_lo) : 0);
      key[17] = !(r.flags & kHost);
      for (int i = 0; i < 16; ++i) key[18 + i] = static_cast<uint8_t>(~r.mask[i]);
      table.emplace(key, r);
    }
    for (const auto& [key, r] : table) {
      if (by_flags && !(r.flags & flags)) continue;
      std::vector<uint8_t> m(92);
      m[2] = 5;                  // RTM_VERSION
      m[3] = second ? 0x14 : 4;  // RTM_GET2 or RTM_GET
      describe(m, af, r, false, true);
      if (second && (r.flags & kWasCloned)) {  // rtm_parentflags: of the network it was cloned from
        const Route* parent = nullptr;
        for (const Route& p : routes) {
          bool in = p.flags & (kCloning | kPrCloning);
          for (int i = 0; i < 16 && in; ++i) in = (r.dst[i] & p.mask[i]) == p.dst[i];
          if (in && (!parent || memcmp(p.mask, parent->mask, 16) > 0)) parent = &p;
        }
        if (parent) memcpy(&m[20], &parent->flags, 4);
      }
      out.insert(out.end(), m.begin(), m.end());
    }
  }
  return out;
}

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

// Whether that socket hears of a family. One that is not listed, its creator being gone, does.
static bool hears(uint32_t id, int family) {
  shm::Hold hold(g_shared->lock);
  for (const auto& s : g_shared->of)
    if (s.id == id) return !s.family || s.family == family;
  return true;
}

// configd listens for its own route acknowledgements. As the actual route belongs
// to Android, requests don't change it. Return an error if no reply could be queued.
Sys write(int fd, const void* message, size_t size) {
  if (size < 92 || size > UINT16_MAX) return Sys::fail(d::EINVAL_);
  std::vector<uint8_t> packet(static_cast<const uint8_t*>(message), static_cast<const uint8_t*>(message) + size);
  uint16_t said;
  memcpy(&said, packet.data(), 2);
  if (said != size) return Sys::fail(d::EINVAL_);
  if (packet[2] != 5) return Sys::fail(d::EPROTONOSUPPORT_);
  const int32_t pid = proc::self_pid();
  memcpy(packet.data() + 16, &pid, 4);
  sockaddr_un name;
  socklen_t len;
  if (!own_name(fd, name, len)) return Sys::fail(d::EINVAL_);
  uint32_t kernel = 0, id = 0;
  char text[sizeof name.sun_path] = {};
  memcpy(text, name.sun_path + 1, len - offsetof(sockaddr_un, sun_path) - 1);
  sscanf(text + sizeof kPrefix - 1, "%x.%x", &kernel, &id);

  const bool silent = packet[3] == 0x11, get = silent || packet[3] == 4;  // RTM_GET_SILENT, RTM_GET
  int family = !get && size > 93 ? packet[93] : 0, error = 0;
  if (get) {
    packet[3] = 4;
    error = answer(packet, family);
  }
  if (!error) packet[8] |= kDone;
  if (error || !get) memcpy(packet.data() + 24, &error, 4);
  if ((silent || !get || hears(id, family)) &&
      sendto(fd, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&name), len) < 0)
    return Sys::fail(d::err(errno));
  if (silent) return Sys::ok(size);  // its answer alone says how it went, and nobody else hears of it
  deliver(family, packet.data(), packet.size(), id);
  return error ? Sys::fail(error) : Sys::ok(size);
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
