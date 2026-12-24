// SPDX-License-Identifier: GPL-3.0-or-later

// Adding and removing addresses as XNU does (bsd/netinet/in.c in_control, bsd/netinet6/in6.c
// in6_control). Layouts are of bsd/netinet/in_var.h, bsd/netinet6/in6_var.h; the requests'
// numbers of bsd/sys/sockio.h.
//
// An app can give Android's interfaces no address. One of 127/8 is the host's already; for any
// other a 127.254.1.n stands, or for an IPv6 one ::ffff:127.254.2.n, so the guest's own programs
// reach each other at it.
// shortcut: nothing outside the guest reaches an added address, and at an IPv6 one a client finds
// a server on 0.0.0.0 but none on :: with IPV6_V6ONLY; a userspace network stack would lift these.
#include "if_address.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <ctime>

#include "darwin.h"
#include "proc.h"
#include "route_socket.h"
#include "shm.h"
#include "wifi.h"

namespace idroid::netif {
namespace {
namespace d = idroid::darwin;
using trap::Sys;

constexpr uint32_t kRoom = 64;  // shortcut: addresses an interface can have; XNU has no limit
constexpr uint32_t kHostRange = 0x7ffe0100, kHostRange6 = 0x7ffe0200;  // 127.254.1.0/24, 127.254.2.0/24
constexpr uint32_t kForever = UINT32_MAX;    // ND6_INFINITE_LIFETIME

struct Table {
  uint32_t n4, n6;
  In4 v4[kRoom];
  In6 v6[kRoom];
};
struct Shared {
  shm::Lock lock;
  std::atomic<uint32_t> added4{0}, added6{0};  // addresses besides 127.0.0.1, and ::1 and fe80::1
  Table of[2];
};
Shared* g_shared;

Table& table(bool lo) { return g_shared->of[lo ? 0 : 1]; }
uint16_t index_of(bool lo) { return lo ? 1 : 4; }
bool root() { return proc::cred().euid == 0; }
int64_t seconds(clockid_t clock) {
  timespec now{};
  clock_gettime(clock, &now);
  return now.tv_sec;
}

bool link_local(const uint8_t* ip) { return ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80; }

// After a change: lets the sockets of a guest that added nothing go without the lock.
void recount() {
  uint32_t n4 = 0, n6 = 0;
  for (const Table& t : g_shared->of) {
    for (uint32_t i = 0; i < t.n4; ++i) n4 += t.v4[i].addr != htonl(0x7f000001);
    for (uint32_t i = 0; i < t.n6; ++i) n6 += t.v6[i].host && !(&t == &table(true) && link_local(t.v6[i].addr));
  }
  g_shared->added4 = n4;
  g_shared->added6 = n6;
}

template <class T>
void remove(T* list, uint32_t& n, T* gone) {
  std::copy(gone + 1, list + n, gone);
  --n;
  recount();
}

// A host address of the range that stands for none yet. There are more than the tables have room for.
uint32_t stand_in(uint32_t range) {
  for (uint32_t n = 1;; ++n) {
    const uint32_t want = htonl(range + n);
    const bool taken = std::any_of(g_shared->of, g_shared->of + 2, [&](const Table& t) {
      return std::any_of(t.v4, t.v4 + t.n4, [&](const In4& a) { return a.host == want; }) ||
             std::any_of(t.v6, t.v6 + t.n6, [&](const In6& a) { return a.host == want; });
    });
    if (!taken) return want;
  }
}
static_assert(2 * kRoom < 255);

void post(bool lo, uint32_t code, const In6& a);
enum { kNew = 1, kChanged = 2, kDeleted = 3, kBroadcastSet = 5, kMaskSet = 6 };  // KEV_INET_*

// The addresses, without those whose time is over (nd6_timer).
Table& current(bool lo) {
  Table& t = table(lo);
  const int64_t now = seconds(CLOCK_BOOTTIME);
  for (uint32_t i = t.n6; i--;)
    if (t.v6[i].valid != kForever && now >= t.v6[i].since + t.v6[i].valid) {
      post(lo, kDeleted, t.v6[i]);
      route::address_changed(false, lo, t.v6[i]);
      remove(t.v6, t.n6, &t.v6[i]);
    }
  return t;
}

uint32_t flags_now(const In6& a) {  // IN6_IFF_DEPRECATED
  const bool old = a.preferred != kForever && seconds(CLOCK_BOOTTIME) >= a.since + a.preferred;
  return a.flags | (old ? 0x10 : 0);
}

struct Sin { uint8_t len, family; uint16_t port; uint32_t ip; uint8_t zero[8]; };
struct Sin6 { uint8_t len, family; uint16_t port; uint32_t flow; uint8_t ip[16]; uint32_t scope; };
Sin6 sin6(const uint8_t* ip) {
  Sin6 s{};
  s.len = sizeof s;
  s.family = 30;
  memcpy(s.ip, ip, 16);
  return s;
}
struct Link { uint32_t family, unit; char name[16]; };  // net_event_data
Link link(bool lo) { return {lo ? 1u : 2u, 0, {lo ? 'l' : 'e', lo ? 'o' : 'n'}}; }

uint32_t class_mask(uint32_t ip) { return ip >> 31 == 0 ? 0xff000000 : ip >> 30 == 2 ? 0xffff0000 : 0xffffff00; }

void post(bool lo, uint32_t code, const In4& a) {
  struct {  // kev_in_data
    Link link;
    uint32_t addr, net, netmask, subnet, subnetmask, netbroadcast, dst;
  } e{};
  e.link = link(lo);
  e.addr = a.addr;
  const uint32_t ip = ntohl(a.addr);
  e.subnetmask = ntohl(a.mask);
  e.netmask = class_mask(ip) & e.subnetmask;
  e.net = ip & e.netmask;
  e.subnet = ip & e.subnetmask;
  e.netbroadcast = lo ? 0 : htonl(e.net | ~e.netmask);
  e.dst = a.broadcast;
  wifi::post_network_event(1, code, &e, sizeof e);
}

int prefix_length(const uint8_t* mask, int bytes) {  // -1: bits after a gap
  int n = 0;
  while (n < bytes * 8 && (mask[n / 8] & (0x80 >> n % 8))) ++n;
  for (int i = n; i < bytes * 8; ++i)
    if (mask[i / 8] & (0x80 >> i % 8)) return -1;
  return n;
}

struct Lifetime { int64_t expire, preferred_end; uint32_t valid, preferred; };  // in6_addrlifetime_64
Lifetime lifetime(const In6& a) {
  const int64_t start = seconds(CLOCK_REALTIME) - seconds(CLOCK_BOOTTIME) + a.since;
  return {a.valid == kForever ? 0 : start + a.valid, a.preferred == kForever ? 0 : start + a.preferred,
          a.valid, a.preferred};
}

Sin6 sin6(const uint8_t* ip, bool lo) {
  Sin6 s = sin6(ip);
  s.scope = link_local(ip) ? index_of(lo) : 0;
  return s;
}

void post(bool lo, uint32_t code, const In6& a) {  // KEV_INET6_NEW_USER_ADDR 1, _ADDR_DELETED 3
  struct {  // kev_in6_data
    Link link;
    Sin6 addr, net, dst, mask;
    uint32_t length, flags, expire, preferred_end, valid, preferred;
    uint8_t mac[6], pad[2];
  } e{};
  static_assert(sizeof e == 168);
  e.link = link(lo);
  e.addr = sin6(a.addr, lo);
  e.mask = sin6(a.mask);
  e.length = static_cast<uint32_t>(prefix_length(a.mask, 16));
  e.flags = flags_now(a);
  const Lifetime t = lifetime(a);
  e.expire = static_cast<uint32_t>(t.expire);
  e.preferred_end = static_cast<uint32_t>(t.preferred_end);
  e.valid = t.valid;
  e.preferred = t.preferred;
  wifi::post_network_event(6, code, &e, sizeof e);
}

// Gives `a` its address, and the host one that stands for it.
void assign(In4& a, uint32_t ip) {
  a.addr = ip;
  a.host = ntohl(ip) >> 24 == 127 ? ip : stand_in(kHostRange);
  recount();
}

Sys fail(int error) { return Sys::fail(error); }
template <class T>
Sys answer(uint64_t arg, const T& v) {
  return trap::copy_out(arg + 16, &v, sizeof v) ? Sys::ok() : fail(d::EFAULT_);
}
}  // namespace

void init_addresses() {
  g_shared = new (shm::alloc(sizeof(Shared))) Shared();
  Table& t = table(true);
  const uint32_t ip = htonl(0x7f000001);
  t.v4[t.n4++] = {ip, htonl(0xff000000), ip, ip, true};
  In6 self{}, local{};  // ::1/128, fe80::1/64
  memset(self.mask, 0xff, 16);
  memset(local.mask, 0xff, 8);
  self.addr[15] = local.addr[15] = 1;
  local.addr[0] = 0xfe;
  local.addr[1] = 0x80;
  t.v6[t.n6++] = self;
  local.host = stand_in(kHostRange6);
  t.v6[t.n6++] = local;
}

std::vector<In4> ipv4(bool lo) {
  shm::Hold hold(g_shared->lock);
  const Table& t = table(lo);
  return {t.v4, t.v4 + t.n4};
}
std::vector<In6> ipv6(bool lo) {
  shm::Hold hold(g_shared->lock);
  const Table& t = current(lo);
  return {t.v6, t.v6 + t.n6};
}

static bool to_host4(void* ip, bool binding, bool* own) {
  uint32_t want;
  memcpy(&want, ip, 4);
  const bool lo = ntohl(want) >> 24 == 127, first = want == htonl(0x7f000001);
  if (!(lo && binding) && (first || !g_shared->added4.load(std::memory_order_relaxed))) return true;
  shm::Hold hold(g_shared->lock);
  for (const Table& t : g_shared->of)
    for (uint32_t i = 0; i < t.n4; ++i)
      if (t.v4[i].addr == want) {
        memcpy(ip, &t.v4[i].host, 4);
        *own = !first;
        return true;
      }
  return !(lo && binding);
}

bool to_host6(void* ip, uint32_t scope) {
  if (scope != index_of(true) && !g_shared->added6.load(std::memory_order_relaxed)) return false;
  auto* bytes = static_cast<uint8_t*>(ip);
  shm::Hold hold(g_shared->lock);
  for (const bool lo : {true, false}) {
    if (link_local(bytes) && scope != index_of(lo)) continue;
    const Table& t = current(lo);
    for (uint32_t i = 0; i < t.n6; ++i)
      if (t.v6[i].host && !memcmp(t.v6[i].addr, ip, 16)) {
        memset(bytes, 0, 10);
        bytes[10] = bytes[11] = 0xff;
        memcpy(bytes + 12, &t.v6[i].host, 4);
        return true;
      }
  }
  return false;
}

bool to_host(sockaddr_storage& sa, bool binding, bool* own) {
  if (sa.ss_family == AF_INET) return to_host4(&reinterpret_cast<sockaddr_in&>(sa).sin_addr, binding, own);
  auto& six = reinterpret_cast<sockaddr_in6&>(sa);
  if (IN6_IS_ADDR_V4MAPPED(&six.sin6_addr)) return to_host4(&six.sin6_addr.s6_addr[12], binding, own);
  if ((*own = to_host6(&six.sin6_addr, six.sin6_scope_id))) six.sin6_scope_id = 0;
  return true;
}

bool to_guest(void* ip) {
  uint32_t have;
  memcpy(&have, ip, 4);
  if ((ntohl(have) & 0xffffff00) != kHostRange) return false;
  shm::Hold hold(g_shared->lock);
  for (const Table& t : g_shared->of)
    for (uint32_t i = 0; i < t.n4; ++i)
      if (t.v4[i].host == have) {
        memcpy(ip, &t.v4[i].addr, 4);
        return true;
      }
  return false;
}

bool to_guest6(void* ip, uint32_t* scope) {
  auto* bytes = static_cast<uint8_t*>(ip);
  if (!IN6_IS_ADDR_V4MAPPED(static_cast<in6_addr*>(ip))) return false;
  if (to_guest(bytes + 12)) return true;
  uint32_t have;
  memcpy(&have, bytes + 12, 4);
  if ((ntohl(have) & 0xffffff00) != kHostRange6) return false;
  shm::Hold hold(g_shared->lock);
  for (const bool lo : {true, false})
    for (uint32_t i = 0; i < table(lo).n6; ++i)
      if (const In6& a = table(lo).v6[i]; a.host == have) {
        memcpy(ip, a.addr, 16);
        *scope = link_local(a.addr) ? index_of(lo) : 0;
        return true;
      }
  return false;
}

bool to_guest(sockaddr_storage& sa) {
  if (sa.ss_family == AF_INET) return to_guest(&reinterpret_cast<sockaddr_in&>(sa).sin_addr);
  auto& six = reinterpret_cast<sockaddr_in6&>(sa);
  return sa.ss_family == AF_INET6 && to_guest6(&six.sin6_addr, &six.sin6_scope_id);
}

// shortcut: an address Android gave en0 cannot be changed or removed (EOPNOTSUPP): iOS would lose
// a network that still works.
Sys ipv4_request(uint32_t cmd, uint64_t arg, bool lo, const std::vector<In4>& host) {
  struct { char name[16]; Sin addr, broadcast, mask; } r{};  // in_aliasreq; an ifreq is its start
  static_assert(sizeof r == 64);
  if (!trap::copy_in(&r, arg, (cmd >> 16) & 0x1fff)) return fail(d::EFAULT_);
  if (!(cmd & 0x40000000) && !root()) return fail(d::EPERM_);

  shm::Hold hold(g_shared->lock);
  Table& t = table(lo);
  auto find = [&](auto match) -> const In4* {
    auto h = std::find_if(host.begin(), host.end(), match);
    if (h != host.end()) return &*h;
    auto own = std::find_if(t.v4, t.v4 + t.n4, match);
    return own == t.v4 + t.n4 ? nullptr : own;
  };
  // The address named, or the interface's first
  const In4* ia = find([&](const In4& a) { return a.addr == r.addr.ip; });
  const bool exact = ia;
  if (!ia) ia = find([](const In4&) { return true; });
  In4* own = ia && std::none_of(host.begin(), host.end(), [&](const In4& h) { return &h == ia; })
                 ? const_cast<In4*>(ia) : nullptr;
  auto sin = [&](uint32_t ip) { return answer(arg, Sin{16, 2, 0, ip, {}}); };
  // in_ifinit and in_ifscrub: only an address that gets the route to its subnet is told of, and
  // lo0's have one each.
  auto routed = [&](const In4& a) {
    auto taken = [&](const In4& b) { return b.mask == a.mask && !((a.addr ^ b.addr) & a.mask); };
    return lo || (std::none_of(host.begin(), host.end(), taken) &&
                  std::none_of(t.v4, t.v4 + t.n4, [&](const In4& b) { return &b != &a && b.routed && taken(b); }));
  };
  auto up = [&](In4& a) {
    if ((a.routed = routed(a))) route::address_changed(true, lo, a);
  };
  auto down = [&](const In4& a) {
    if (a.routed) route::address_changed(false, lo, a);
  };
  auto spread = [&](const In4& a) { return lo ? a.addr : a.addr | ~a.mask; };

  switch (cmd) {
    case 0xc0206922u:  // SIOCGIFDSTADDR
    case 0x8020690eu:  // SIOCSIFDSTADDR
      return fail(d::EINVAL_);  // neither is point-to-point
    case 0x8020690cu:  // SIOCSIFADDR
    case 0x8040691au:  // SIOCAIFADDR
      if (const uint32_t ip = ntohl(r.addr.ip); r.addr.family != 2 || ip >> 28 == 14 || !ip || ip == UINT32_MAX)
        return fail(d::EINVAL_);
      break;
    case 0x80206919u:  // SIOCDIFADDR: of another family, the first goes
      if (r.addr.family == 2 && !exact) return fail(d::EADDRNOTAVAIL_);
      [[fallthrough]];
    default:
      if (!ia) return fail(d::EADDRNOTAVAIL_);
      if ((cmd & 0xff) == 35 || (cmd & 0xff) == 19) {  // SIOCGIFBRDADDR, SIOCSIFBRDADDR
        if (lo) return fail(d::EINVAL_);
      }
  }
  switch (cmd) {
    case 0xc0206921u: return sin(ia->addr);       // SIOCGIFADDR
    case 0xc0206923u: return sin(ia->broadcast);  // SIOCGIFBRDADDR
    case 0xc0206925u: return sin(ia->mask);       // SIOCGIFNETMASK
    default: break;
  }

  const bool adding = cmd == 0x8040691au;
  if (adding && exact && !own) {
    post(lo, kChanged, *ia);
    return Sys::ok();
  }
  if (cmd == 0x8020690cu && exact) return Sys::ok();
  if (!ia || (adding && !exact)) {
    if (t.n4 == kRoom) return fail(d::ENOBUFS_);
    own = &(t.v4[t.n4++] = {});
  } else if (!own) {
    return fail(d::EOPNOTSUPP_);
  }
  switch (cmd) {
    case 0x8020690cu:
      down(*own);
      assign(*own, r.addr.ip);
      if (!own->mask) own->mask = htonl(class_mask(ntohl(r.addr.ip)));
      own->broadcast = spread(*own);
      up(*own);
      return Sys::ok();
    case 0x80206913u:  // SIOCSIFBRDADDR
      own->broadcast = r.addr.ip;
      post(lo, kBroadcastSet, *own);
      return Sys::ok();
    case 0x80206916u:  // SIOCSIFNETMASK
      own->mask = r.addr.ip;
      post(lo, kMaskSet, *own);
      return Sys::ok();
    case 0x80206919u:
      down(*own);
      post(lo, kDeleted, *own);
      remove(t.v4, t.n4, own);
      return Sys::ok();
    default:
      if (!exact) assign(*own, r.addr.ip);
      if (!exact || r.mask.len) {
        down(*own);
        own->mask = r.mask.len && r.mask.ip ? r.mask.ip : htonl(class_mask(ntohl(own->addr)));
        own->broadcast = spread(*own);
        up(*own);
      }
      if (!lo && r.broadcast.family == 2) own->broadcast = r.broadcast.ip;
      post(lo, exact ? kChanged : kNew, *own);
      return Sys::ok();
  }
}

Sys ipv6_request(uint32_t cmd, uint64_t arg, bool lo, const std::vector<In6>& host) {
  union {
    struct { char name[16]; Sin6 addr, dst, mask; int32_t flags; Lifetime life; } add;  // in6_aliasreq_64
    struct { char name[16]; Lifetime life; } set;  // in6_ifreq
    uint8_t bytes[288];
  } r{};
  static_assert(sizeof r.add == 128);
  if (!trap::copy_in(&r, arg, (cmd >> 16) & 0x1fff)) return fail(d::EFAULT_);
  const uint32_t number = cmd & 0xff;
  if (number == 12 || number == 14 || number == 22) return fail(d::EOPNOTSUPP_);  // SIOCSIFADDR_IN6 and such
  const bool adding = number == 26, removing = number == 25, setting = number == 82;
  if ((adding || removing || setting) && !root()) return fail(d::EPERM_);

  Sin6 want = r.add.addr;
  if (want.family == 30 && link_local(want.ip)) {
    const uint32_t scope = want.scope ? want.scope : static_cast<uint32_t>(want.ip[2] << 8 | want.ip[3]);
    if (scope && scope != index_of(lo)) return fail(d::EINVAL_);
    want.ip[2] = want.ip[3] = 0;
  }
  shm::Hold hold(g_shared->lock);
  Table& t = current(lo);
  auto same = [&](const In6& a) { return want.family == 30 && !memcmp(a.addr, want.ip, 16); };
  const auto h = std::find_if(host.begin(), host.end(), same);
  In6* own = std::find_if(t.v6, t.v6 + t.n6, same);
  if (own == t.v6 + t.n6) own = nullptr;
  const In6* ia = h != host.end() ? &*h : own;
  if (!adding && !ia) return fail(d::EADDRNOTAVAIL_);

  switch (cmd) {
    case 0xc1206921u: return answer(arg, sin6(ia->addr, lo));  // SIOCGIFADDR_IN6
    case 0xc1206922u: return fail(d::EINVAL_);                 // SIOCGIFDSTADDR_IN6
    case 0xc1206925u: return answer(arg, sin6(ia->mask));      // SIOCGIFNETMASK_IN6
    case 0xc1206949u: return answer(arg, flags_now(*ia));  // SIOCGIFAFLAG_IN6
    case 0xc1206951u: return answer(arg, lifetime(*ia));   // SIOCGIFALIFETIME_IN6
    default: break;
  }
  if (setting) {  // SIOCSIFALIFETIME_IN6 reads its address where the times are, as XNU's does
    if (!own) return fail(d::EOPNOTSUPP_);
    own->valid = r.set.life.valid;
    own->preferred = r.set.life.preferred;
    own->since = seconds(CLOCK_BOOTTIME);
    return Sys::ok();
  }
  if (want.family != 30 || want.len != 28) return fail(d::EAFNOSUPPORT_);
  // The route to an address's prefix comes with the first address of it and goes with the last
  // (nd6_prefix_onlink), and is of the interface's link-local address if it has one.
  auto prefix = [&](bool added, const In6& a) {
    auto shares = [&](const In6& b) {
      bool all = &b != &a && !memcmp(a.mask, b.mask, 16);
      for (int i = 0; i < 16; ++i) all = all && !((a.addr[i] ^ b.addr[i]) & a.mask[i]);
      return all;
    };
    if (a.mask[15] == 0xff || std::any_of(host.begin(), host.end(), shares) || std::any_of(t.v6, t.v6 + t.n6, shares))
      return;
    auto local = [](const In6& b) { return link_local(b.addr); };
    const auto h = std::find_if(host.begin(), host.end(), local);
    const In6* mine = std::find_if(t.v6, t.v6 + t.n6, local);
    route::prefix_changed(added, lo, a, h != host.end() ? *h : mine != t.v6 + t.n6 ? *mine : a);
  };
  if (removing) {
    if (!own) return fail(d::EOPNOTSUPP_);
    route::address_changed(false, lo, *own);
    prefix(false, *own);
    post(lo, kDeleted, *own);
    remove(t.v6, t.n6, own);
    return Sys::ok();
  }

  // Not ::, a group, an IPv4 address in either form
  static constexpr uint8_t kZero[12] = {};
  uint32_t low;
  memcpy(&low, want.ip + 12, 4);
  const bool v4 = !memcmp(want.ip, kZero, 10) && ((want.ip[10] == 0xff && want.ip[11] == 0xff) ||
                                                  (!want.ip[10] && !want.ip[11] && low != htonl(1)));
  if (v4 || want.ip[0] == 0xff) return fail(d::EINVAL_);
  const auto& add = r.add;
  const int length = add.mask.len && add.mask.len <= 28
                         ? prefix_length(add.mask.ip, std::clamp(add.mask.len - 8, 0, 16)) : 0;
  if (length <= 0 || add.life.preferred > add.life.valid) return fail(d::EINVAL_);
  if (add.dst.family && (!lo || (add.dst.family == 30 && length != 128))) return fail(d::EINVAL_);
  if (add.dst.family && add.dst.family != 30) return fail(d::EAFNOSUPPORT_);
  if (ia && !own) return Sys::ok();
  if (!own) {
    if (t.n6 == kRoom) return fail(d::ENOBUFS_);
    own = &(t.v6[t.n6++] = {});
    memcpy(own->addr, want.ip, 16);
    for (int i = 0; i < length; ++i) own->mask[i / 8] |= static_cast<uint8_t>(0x80 >> i % 8);
    const In6& now = *own;
    if (!IN6_IS_ADDR_LOOPBACK(reinterpret_cast<const in6_addr*>(now.addr))) own->host = stand_in(kHostRange6);
    recount();
  }
  // Nothing here looks for a duplicate: no address is tentative, optimistic or a duplicate.
  own->flags = static_cast<uint32_t>(add.flags) & ~0x21eu;
  own->valid = add.life.valid;
  own->preferred = add.life.preferred;
  own->since = seconds(CLOCK_BOOTTIME);
  if (!ia) {
    route::address_changed(true, lo, *own);
    prefix(true, *own);
  }
  if (!ia && !lo) post(lo, kNew, *own);  // sent once no duplicate is found, which lo0 does not ask
  return Sys::ok();
}

}  // namespace idroid::netif
