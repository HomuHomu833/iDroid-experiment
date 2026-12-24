// SPDX-License-Identifier: GPL-3.0-or-later

// Interface and routing queries for configd and getifaddrs. Layouts and numbers are
// Darwin arm64's, from XNU bsd/net/{if,if_var,if_mib,if_media,if_dl,route}.h and
// bsd/sys/sockio.h. The single Ethernet interface has the index NECP reports.
#include <arpa/inet.h>
#include <cerrno>
#include <ifaddrs.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

#include "darwin.h"
#include "device_id.h"
#include "if_address.h"
#include "if_settings.h"
#include "log.h"
#include "path.h"
#include "network_route.h"
#include "proc.h"
#include "route_socket.h"
#include "trap.h"
#include "wifi.h"

namespace idroid::trap {
namespace {
namespace d = idroid::darwin;

struct NetIfInfo {
  uint32_t addr = 0, mask = 0, gateway = 0;  // network byte order
  bool has_default = false;
};

int en0_link_flags(const NetIfInfo& info) {
  bool up = info.addr != 0;
  if (!up && wifi::enabled()) up = wifi::powered();
  return up ? 0x8863 : 0x8822;
}
int en0_flags(const NetIfInfo& info) { return netif::flags(false, en0_link_flags(info)); }
int lo0_flags() { return netif::flags(true, 0x8049); }

// Without a panel (shell and local targets), ask Linux for this route. A direct
// route, e.g. a cellular link, need not have a gateway. Never guess one from the IP.
template <class Ip>  // uint32_t, or in6_addr
Ip gateway_to(const Ip& dest, const Ip& src, bool& routed) {
  int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) return {};
  struct Request {
    nlmsghdr hdr;
    rtmsg rt;
    struct { rtattr attr; Ip addr; } dst, from;
  } req{};
  req.hdr.nlmsg_len = sizeof req;
  req.hdr.nlmsg_type = RTM_GETROUTE;
  req.hdr.nlmsg_flags = NLM_F_REQUEST;
  req.rt.rtm_family = sizeof(Ip) == 4 ? AF_INET : AF_INET6;
  req.rt.rtm_src_len = req.rt.rtm_dst_len = 8 * sizeof(Ip);
  req.dst = {{sizeof req.dst, RTA_DST}, dest};
  req.from = {{sizeof req.from, RTA_SRC}, src};
  sockaddr_nl kernel{};
  kernel.nl_family = AF_NETLINK;
  timeval timeout{0, 50000};
  alignas(nlmsghdr) uint8_t buf[4096];
  ssize_t n = -1;
  if (!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) &&
      sendto(fd, &req, sizeof req, 0, reinterpret_cast<sockaddr*>(&kernel), sizeof kernel) == sizeof req)
    n = recv(fd, buf, sizeof buf, 0);
  close(fd);
  auto* h = reinterpret_cast<nlmsghdr*>(buf);
  if (n < static_cast<ssize_t>(NLMSG_LENGTH(sizeof(rtmsg))) || h->nlmsg_type != RTM_NEWROUTE ||
      h->nlmsg_len > n || h->nlmsg_len < NLMSG_LENGTH(sizeof(rtmsg))) return {};
  if (reinterpret_cast<rtmsg*>(NLMSG_DATA(h))->rtm_type != RTN_UNICAST) return {};
  routed = true;
  int len = static_cast<int>(RTM_PAYLOAD(h));
  for (auto* a = RTM_RTA(NLMSG_DATA(h)); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
    if (a->rta_type == RTA_GATEWAY && RTA_PAYLOAD(a) == sizeof(Ip)) {
      Ip gw;
      memcpy(&gw, RTA_DATA(a), sizeof gw);
      return gw;
    }
  }
  return {};
}

// The same effective route as Network.framework's NECP path, including CLAT
// and VPNs. The UDP connect sends no packet.
uint32_t ipv4_source(uint32_t destination) {
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  sockaddr_in dest{}, src{};
  dest.sin_family = AF_INET;
  dest.sin_port = htons(80);
  dest.sin_addr.s_addr = destination;
  socklen_t len = sizeof src;
  bool ok = !connect(fd, reinterpret_cast<sockaddr*>(&dest), sizeof dest) &&
            !getsockname(fd, reinterpret_cast<sockaddr*>(&src), &len);
  close(fd);
  return ok ? src.sin_addr.s_addr : 0;
}

NetIfInfo net_if_info() {
  const auto route = network_route();
  if (!route.addr || route.published) return {route.addr, route.mask, route.gateway, (route.flags & 1) != 0};
  NetIfInfo info{route.addr};
  const uint32_t dest = htonl(0xc0000201);

  // A stacked CLAT link can supply IPv4 while LinkProperties lists only
  // the parent IPv6 link. Match the actual source on Linux in that case
  // and during handover. Never borrow a different interface's prefix.
  bool found = false;
  ifaddrs* list = nullptr;
  if (!getifaddrs(&list)) {
    for (auto* i = list; i; i = i->ifa_next) {
      if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !i->ifa_netmask ||
          reinterpret_cast<sockaddr_in*>(i->ifa_addr)->sin_addr.s_addr != info.addr) continue;
      found = true;
      info.mask = reinterpret_cast<sockaddr_in*>(i->ifa_netmask)->sin_addr.s_addr;
      break;
    }
    freeifaddrs(list);
  }
  if (!found) return {};
  info.gateway = gateway_to(dest, info.addr, info.has_default);
  return info;
}

Sys read_blob(const void* data, uint64_t len, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  uint64_t cap = 0;
  if (oldp && !copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
  if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  if (oldp && cap < len) return Sys::fail(d::ENOMEM_);
  if (oldp && len && !copy_out(oldp, data, len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

void put_sin(uint8_t* dst, uint32_t ip) {
  memset(dst, 0, 16);
  dst[0] = 16;
  dst[1] = 2;  // Darwin AF_INET
  memcpy(dst + 4, &ip, 4);
}

constexpr uint16_t kEn0Index = 4;

// The IPv6 addresses of the host interface behind en0.
std::vector<netif::In6> en0_ipv6() {
  std::vector<netif::In6> found;
  const uint32_t host = net_guest_ifindex_to_host(kEn0Index);
  char name[IF_NAMESIZE];
  if (host <= 1 || !if_indextoname(host, name)) return found;
  ifaddrs* list = nullptr;
  if (getifaddrs(&list)) return found;
  for (auto* i = list; i; i = i->ifa_next) {
    if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET6 || !i->ifa_netmask || strcmp(i->ifa_name, name))
      continue;
    netif::In6 a;
    memcpy(a.addr, &reinterpret_cast<sockaddr_in6*>(i->ifa_addr)->sin6_addr, 16);
    memcpy(a.mask, &reinterpret_cast<sockaddr_in6*>(i->ifa_netmask)->sin6_addr, 16);
    found.push_back(a);
  }
  freeifaddrs(list);
  return found;
}

// en0's IPv4 addresses that are Android's. When a scoped Wireless CarPlay Wi-Fi link is active
// beside cellular, its address comes first so CoreUtils SocketGetInterfaceInfo matches sockets
// bound to wlan0, while preserving the default route's address for cellular sockets.
std::vector<netif::In4> en0_ipv4(const NetIfInfo& info) {
  std::vector<netif::In4> found;
  auto add = [&](uint32_t addr, uint32_t mask) {
    found.push_back({addr, mask, mask == UINT32_MAX ? addr : addr | ~mask, addr});
  };
  const auto link = wifi::carplay_link();
  if (link) add(link.local, link.mask);
  if (info.addr && info.addr != link.local) add(info.addr, info.mask);
  return found;
}

// Those of an interface, with what the guest added.
std::vector<netif::In4> all_ipv4(bool lo, const NetIfInfo& info) {
  std::vector<netif::In4> all = lo ? std::vector<netif::In4>{} : en0_ipv4(info);
  for (const netif::In4& a : netif::ipv4(lo)) all.push_back(a);
  return all;
}
std::vector<netif::In6> all_ipv6(bool lo) {
  std::vector<netif::In6> all = lo ? std::vector<netif::In6>{} : en0_ipv6();
  for (const netif::In6& a : netif::ipv6(lo)) all.push_back(a);
  return all;
}

// The IPv6 default route's source address and gateway, if Android has one. The connect sends no packet.
bool ipv6_default(in6_addr& source, in6_addr& gateway) {
  sockaddr_in6 dest{}, src{};
  dest.sin6_family = AF_INET6;
  dest.sin6_port = htons(80);
  inet_pton(AF_INET6, "2001:db8::1", &dest.sin6_addr);  // the documentation's (RFC 3849)
  const int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return false;
  socklen_t len = sizeof src;
  const bool ok = !connect(fd, reinterpret_cast<sockaddr*>(&dest), sizeof dest) &&
                  !getsockname(fd, reinterpret_cast<sockaddr*>(&src), &len);
  close(fd);
  if (!ok) return false;
  bool routed;
  source = src.sin6_addr;
  gateway = gateway_to(dest.sin6_addr, source, routed);
  return true;
}

// Darwin sockaddr_in6 (28 bytes).
void put_sin6(uint8_t* dst, const uint8_t* addr, uint32_t scope) {
  memset(dst, 0, 28);
  dst[0] = 28;
  dst[1] = 30;  // Darwin AF_INET6
  memcpy(dst + 8, addr, 16);
  memcpy(dst + 24, &scope, 4);
}

// NET_RT_IFLIST (op == 3) and NET_RT_IFLIST2 (op == 6): Darwin arm64 interface
// enumeration for getifaddrs(), if_nameindex(), mDNSResponder, and configd.
void interface_stats(uint8_t* data, bool wide, bool loopback) {
  auto& io = proc::transfers();
  uint64_t ipkts = (loopback ? io.lo_packets_in : io.packets_in).load(std::memory_order_relaxed);
  uint64_t opkts = (loopback ? io.lo_packets_out : io.packets_out).load(std::memory_order_relaxed);
  uint64_t ibytes = (loopback ? io.lo_received : io.received).load(std::memory_order_relaxed);
  uint64_t obytes = (loopback ? io.lo_sent : io.sent).load(std::memory_order_relaxed);
  if (wide) {
    memcpy(data + 24, &ipkts, 8);
    memcpy(data + 40, &opkts, 8);
    memcpy(data + 64, &ibytes, 8);
    memcpy(data + 72, &obytes, 8);
  } else {
    uint32_t ip32 = static_cast<uint32_t>(ipkts);
    uint32_t op32 = static_cast<uint32_t>(opkts);
    uint32_t ib32 = static_cast<uint32_t>(ibytes);
    uint32_t ob32 = static_cast<uint32_t>(obytes);
    memcpy(data + 20, &ip32, 4);
    memcpy(data + 28, &op32, 4);
    memcpy(data + 40, &ib32, 4);
    memcpy(data + 44, &ob32, 4);
  }
}

// RTM_IFINFO's if_msghdr, or RTM_IFINFO2's if_msghdr2, without addresses.
void put_interface(uint8_t* m, size_t size, bool v2, uint16_t index, uint8_t iftype, int32_t flags, uint32_t mtu,
                   uint8_t mac_len) {
  const auto msglen16 = static_cast<uint16_t>(size);
  memcpy(m, &msglen16, 2);
  m[2] = 5;                 // RTM_VERSION
  m[3] = v2 ? 0x12 : 0x0e;  // RTM_IFINFO2 / RTM_IFINFO
  memcpy(m + 8, &flags, 4);
  memcpy(m + 12, &index, 2);
  // if_data sits at offset 16 (RTM_IFINFO) or offset 32 (RTM_IFINFO2).
  uint8_t* id = m + (v2 ? 32 : 16);
  id[0] = iftype;            // ifi_type
  id[3] = mac_len;           // ifi_addrlen
  id[4] = mac_len ? 14 : 0;  // ifi_hdrlen
  memcpy(id + 8, &mtu, 4);   // ifi_mtu
  interface_stats(id, v2, index == 1);
}

// XNU bsd/net/rtsock.c rt_ifmsg: an interface went up or down, or has another MTU.
void announce_interface(bool lo) {
  uint8_t m[112] = {};
  const int32_t flags = static_cast<uint16_t>(lo ? lo0_flags() : en0_flags(net_if_info()));
  put_interface(m, sizeof m, false, lo ? 1 : kEn0Index, lo ? 0x18 : 6, flags, netif::mtu(lo), lo ? 0 : 6);
  route::post(0, m, sizeof m);
}

Sys net_rt_iflist(int af, int op, int idx_filter, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  const NetIfInfo info = net_if_info();
  const uint8_t* en0_mac = device_id::mac_wifi();

  std::vector<uint8_t> out;
  out.reserve(512);
  auto append_ipv4_addr = [&](uint16_t index, uint32_t ip_be, uint32_t mask_be, uint32_t brd_be) {
    // RTM_NEWADDR: ifa_msghdr then its sockaddrs in RTA bit order.
    // configd reads the destination on loopback as well as the broadcast
    // address on Ethernet. Both occupy the RTA_BRD slot in RTM_NEWADDR.
    constexpr size_t amsg_len = 20 + 3 * 16;
    size_t abase = out.size();
    out.resize(abase + amsg_len, 0);
    uint8_t* a = out.data() + abase;
    uint16_t alen16 = static_cast<uint16_t>(amsg_len);
    memcpy(a + 0, &alen16, 2);
    a[2] = 5;     // RTM_VERSION
    a[3] = 0x0c;  // RTM_NEWADDR
    int32_t aaddrs = 0x04 | 0x20 | 0x80;  // RTA_NETMASK | RTA_IFA | RTA_BRD
    memcpy(a + 4, &aaddrs, 4);
    int32_t aflags = 0;
    memcpy(a + 8, &aflags, 4);
    memcpy(a + 12, &index, 2);
    put_sin(a + 20, mask_be);
    put_sin(a + 36, ip_be);
    put_sin(a + 52, brd_be);
  };
  auto append_if = [&](uint16_t index, const char* ifname, uint8_t iftype, int32_t flags,
                       uint32_t mtu, const uint8_t* mac, uint8_t mac_len) {
    if (idx_filter && idx_filter != index) return;
    // Darwin arm64 ABI: if_msghdr (112B) or if_msghdr2 (160B) followed by 24B sockaddr_dl.
    const bool v2 = (op == 6);
    const size_t hdr_len = v2 ? 160 : 112;
    const size_t sdl_len = 24;
    const size_t msg_len = hdr_len + sdl_len;
    size_t base = out.size();
    out.resize(base + msg_len, 0);
    uint8_t* m = out.data() + base;
    put_interface(m, msg_len, v2, index, iftype, flags, mtu, mac_len);
    int32_t addrs = 0x10;           // RTA_IFP
    memcpy(m + 4, &addrs, 4);
    // sockaddr_dl (AF_LINK = 18), padded to 24 bytes (divisible by both 4 and 8).
    uint8_t* sdl = m + hdr_len;
    size_t nlen = strlen(ifname);
    sdl[0] = static_cast<uint8_t>(sdl_len);
    sdl[1] = 18;  // AF_LINK
    memcpy(sdl + 2, &index, 2);
    sdl[4] = iftype;
    sdl[5] = static_cast<uint8_t>(nlen);
    sdl[6] = mac_len;
    sdl[7] = 0;
    memcpy(sdl + 8, ifname, nlen);
    if (mac && mac_len) memcpy(sdl + 8 + nlen, mac, mac_len);

    if (af == 0 || af == 2) {  // AF_UNSPEC or AF_INET
      for (const auto& v4 : all_ipv4(index != kEn0Index, info)) append_ipv4_addr(index, v4.addr, v4.mask, v4.broadcast);
    }
    // en0's IPv6 addresses are the host interface's: guest sockets use them as their
    // source, and callers look a socket's local address up here (CoreUtils'
    // SocketGetInterfaceInfo, for AirPlay). Link-local ones carry the interface's scope, as
    // getsockname reports them.
    if (af == 0 || af == 30) {
      for (const auto& v6 : all_ipv6(index != kEn0Index)) {
        constexpr size_t amsg_len = 20 + 2 * 28;
        size_t abase = out.size();
        out.resize(abase + amsg_len, 0);
        uint8_t* a = out.data() + abase;
        uint16_t alen16 = static_cast<uint16_t>(amsg_len);
        memcpy(a + 0, &alen16, 2);
        a[2] = 5;     // RTM_VERSION
        a[3] = 0x0c;  // RTM_NEWADDR
        int32_t aaddrs = 0x04 | 0x20;  // RTA_NETMASK | RTA_IFA
        memcpy(a + 4, &aaddrs, 4);
        memcpy(a + 12, &index, 2);
        put_sin6(a + 20, v6.mask, 0);
        put_sin6(a + 48, v6.addr, v6.addr[0] == 0xfe && (v6.addr[1] & 0xc0) == 0x80 ? index : 0);
      }
    }
  };

  append_if(1, "lo0", 0x18 /* IFT_LOOP */, lo0_flags(), netif::mtu(true), nullptr, 0);
  append_if(4, "en0", 0x06 /* IFT_ETHER */, en0_flags(info), netif::mtu(false), en0_mac, 6);

  return read_blob(out.data(), out.size(), oldp, oldlenp);
}

// NET_RT_DUMP (op == 1), NET_RT_DUMP2 (op == 7), and NET_RT_FLAGS[_PRIV] (op == 2, 10):
// Darwin arm64 routing table dump (XNU bsd/net/route.h rt_msghdr / rt_msghdr2, 92 bytes).
// Emits a default IPv4 route via en0 (index 4) when online so SCNetworkReachability and
// configd see a default path.
Sys net_rt_dump(int af, int op, int flags_arg, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  const NetIfInfo info = net_if_info();
  std::vector<uint8_t> out;
  const int32_t flags = 0x1 | 0x40 | 0x800 | (info.gateway ? 0x2 : 0);  // UP, DONE, STATIC, [GATEWAY]
  const bool want_flags = (op != 2 && op != 10) || (flags & flags_arg) != 0;
  if (want_flags && info.addr && info.has_default && (af == 0 || af == 2)) {
    const bool v2 = (op == 7);
    constexpr size_t kHdrLen = 92;
    const size_t gwlen = info.gateway ? 16 : 20;  // sockaddr_in or sockaddr_dl
    out.resize(kHdrLen + 16 + gwlen + 16, 0);
    uint8_t* m = out.data();
    uint16_t msglen16 = static_cast<uint16_t>(out.size());
    memcpy(m + 0, &msglen16, 2);
    m[2] = 5;                             // RTM_VERSION
    m[3] = v2 ? 0x14 : 0x04;              // RTM_GET2 / RTM_GET
    uint16_t idx = 4;                     // en0
    memcpy(m + 4, &idx, 2);
    memcpy(m + 8, &flags, 4);
    int32_t addrs = 0x1 | 0x2 | 0x4;      // RTA_DST | RTA_GATEWAY | RTA_NETMASK
    memcpy(m + 12, &addrs, 4);
    if (v2) {
      int32_t refcnt = 1;
      memcpy(m + 16, &refcnt, 4);
    }
    put_sin(m + kHdrLen + 0, 0);          // DST: 0.0.0.0
    uint8_t* gw = m + kHdrLen + 16;
    if (info.gateway) {
      put_sin(gw, info.gateway);
    } else {
      // A direct route names the link in RTA_GATEWAY without RTF_GATEWAY.
      gw[0] = static_cast<uint8_t>(gwlen);
      gw[1] = 18;  // AF_LINK
      memcpy(gw + 2, &idx, 2);
      gw[4] = 6;   // IFT_ETHER
    }
    put_sin(gw + gwlen, 0);              // NETMASK: 0.0.0.0
  }
  return read_blob(out.data(), out.size(), oldp, oldlenp);
}

// CTL_NET (4) / PF_LINK (18) / NETLINK_GENERIC (0): Darwin arm64 IFMIB
// (XNU bsd/net/if_mib.h struct ifmibdata with #pragma pack(4) struct if_data64, 180 bytes).
Sys net_if_mib(const int* name, unsigned n, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  if (n < 5 || name[2] != 0) return Sys::fail(d::ENOENT_);
  // net.link.generic.system.ifcount (IFMIB_SYSTEM=1, IFMIB_IFCOUNT=1): highest if_index.
  if (n == 5 && name[3] == 1 && name[4] == 1) {
    int32_t ifcount = 4;
    return read_blob(&ifcount, sizeof ifcount, oldp, oldlenp);
  }
  // IFDATA_SUPPLEMENTAL, _LINKHEURISTICS and _LPWSTATS (if_mib.c make_ifmibdata): as much as fits
  // of ifmibdata_supplemental, if_linkheuristics and if_lpw_stats, which nothing here counts.
  if (n == 6 && (name[3] == 2 || name[3] == 3) && name[5] >= 5 && name[5] <= 7) {
    if (name[3] == 2 && name[4] != 1 && name[4] != 4) return Sys::fail(d::ENOENT_);
    const uint64_t size = name[5] == 5 ? 712 : name[5] == 6 ? 144 : 32;
    uint64_t cap = 0;
    if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
    const std::vector<uint8_t> none(name[3] == 3 ? 2 * size : size);  // lo0 and en0
    return read_blob(none.data(), oldp ? std::min<uint64_t>(cap, none.size()) : none.size(), oldp, oldlenp);
  }
  const NetIfInfo info = net_if_info();
  auto append_mib = [&](std::vector<uint8_t>& dst, int idx) {
    // ifmibdata: 52B header + 128B pack(4) if_data64 = 180B.
    constexpr size_t kSize = 180;
    size_t base = dst.size();
    dst.resize(base + kSize, 0);
    uint8_t* p = dst.data() + base;
    const char* ifn = (idx == 1) ? "lo0" : "en0";
    memcpy(p, ifn, strlen(ifn));
    uint32_t flags = static_cast<uint32_t>(idx == 1 ? lo0_flags() : en0_flags(info));
    memcpy(p + 20, &flags, 4);
    uint8_t* d = p + 52;
    d[0] = (idx == 1) ? 0x18 : 0x06;  // ifi_type (IFT_LOOP / IFT_ETHER)
    d[3] = (idx == 1) ? 0 : 6;        // ifi_addrlen
    d[4] = (idx == 1) ? 0 : 14;       // ifi_hdrlen
    int32_t mtu = netif::mtu(idx == 1);
    memcpy(d + 8, &mtu, 4);
    if (idx == 1 || idx == 4) interface_stats(d, true, idx == 1);
  };
  if (n == 6 && name[3] == 2 && name[5] == 1) {  // IFMIB_IFDATA, idx, IFDATA_GENERAL
    if (name[4] != 1 && name[4] != 4) return Sys::fail(d::ENOENT_);
    std::vector<uint8_t> out;
    append_mib(out, name[4]);
    return read_blob(out.data(), out.size(), oldp, oldlenp);
  }
  if (n == 6 && name[3] == 3 && name[4] == 0 && name[5] == 1) {  // IFMIB_IFALLDATA, 0, IFDATA_GENERAL
    std::vector<uint8_t> out;
    append_mib(out, 1);
    append_mib(out, 4);
    return read_blob(out.data(), out.size(), oldp, oldlenp);
  }
  return Sys::fail(d::ENOENT_);
}

}  // namespace

uint32_t net_ipv4_source() { return ipv4_source(htonl(0xc0000201)); }

Sys net_mib(const int* name, unsigned n, uint64_t oldp, uint64_t oldlenp) {
  if (n == 6 && name[1] == 17 && name[2] == 0) {  // PF_ROUTE
    int af = name[3], op = name[4], arg = name[5];
    if (op == 3 || op == 6) return net_rt_iflist(af, op, arg, oldp, oldlenp);
    if (op == 1 || op == 2 || op == 7 || op == 10) return net_rt_dump(af, op, arg, oldp, oldlenp);
  }
  if (n >= 5 && name[1] == 18) return net_if_mib(name, n, oldp, oldlenp);
  return Sys::fail(d::ENOENT_);
}

// SIOCGIFCONF on Darwin arm64 uses 4-byte packing, including the user pointer.
Sys interface_list(uint64_t arg) {
  struct __attribute__((packed)) IfConf { int32_t size; uint64_t buf; } conf;
  static_assert(sizeof conf == 12);
  if (!copy_in(&conf, arg, sizeof conf)) return Sys::fail(d::EFAULT_);
  if (conf.size < 0) return Sys::fail(d::EINVAL_);
  NetIfInfo en = net_if_info();
  std::vector<uint8_t> entries;
  for (const bool lo : {true, false})
    for (const auto& v4 : all_ipv4(lo, en)) {
      entries.resize(entries.size() + 32);
      memcpy(&entries.back() - 31, lo ? "lo0" : "en0", 3);
      put_sin(&entries.back() - 15, v4.addr);
    }
  int32_t len = static_cast<int32_t>(entries.size());
  if (conf.buf) {
    len = std::min(len, conf.size / 32 * 32);
    if (len && !copy_out(conf.buf, entries.data(), len)) return Sys::fail(d::EFAULT_);
  }
  return copy_out(arg, &len, sizeof len) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

bool net_loopback(const sockaddr_storage& addr);
bool net_multipath(int fd);
int net_unknown_ioctl(int fd);
bool net_has_peer(int fd);

// An AF_MULTIPATH socket's dual-stack host socket names an IPv4 peer in IPv6: as IPv4 again.
static void unmap_ipv4(sockaddr_storage& sa, socklen_t& len) {
  if (sa.ss_family != AF_INET6) return;
  sockaddr_in6 in6 = reinterpret_cast<const sockaddr_in6&>(sa);
  if (!IN6_IS_ADDR_V4MAPPED(&in6.sin6_addr)) return;
  sockaddr_in in{};
  in.sin_family = AF_INET;
  in.sin_port = in6.sin6_port;
  memcpy(&in.sin_addr, &in6.sin6_addr.s6_addr[12], 4);
  sa = {};
  memcpy(&sa, &in, sizeof in);
  len = sizeof in;
}

// SIOCGCONNINFO64 (XNU bsd/sys/socket_private.h, so_cinforeq64). Only
// describe established Internet peers. Linux exposes a pending error through
// SO_ERROR just once. Leave it to the guest, even on a failed async connect.
Sys connection_info(int fd, uint64_t arg) {
  struct Request {
    uint32_t cid, flags, index;
    int32_t error;
    uint64_t src;
    uint32_t src_len, pad;
    uint64_t dst;
    uint32_t dst_len, aux_type;
    uint64_t aux;
    uint32_t aux_len, pad2;
  } req;
  static_assert(sizeof req == 64);
  if (!copy_in(&req, arg, sizeof req)) return Sys::fail(d::EFAULT_);
  sockaddr_storage src{}, dst{};
  socklen_t slen = sizeof src, dlen = sizeof dst;
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&src), &slen)) return Sys::fail(d::err(errno));
  if (src.ss_family != AF_INET && src.ss_family != AF_INET6) return Sys::fail(d::ENOTSUP_);
  if (getpeername(fd, reinterpret_cast<sockaddr*>(&dst), &dlen)) return Sys::fail(d::err(errno));
  pollfd pending{fd, 0, 0};
  if (poll(&pending, 1, 0) < 0) return Sys::fail(d::err(errno));
  if (pending.revents & POLLERR) return Sys::fail(d::ENOTSUP_);
  if (net_multipath(fd)) {
    unmap_ipv4(src, slen);
    unmap_ipv4(dst, dlen);
  }
  req.flags = 0x2 | 0x80;  // CIF_CONNECTED | CIF_PREFERRED
  req.index = net_loopback(dst) ? 1 : 4;
  req.error = 0;
  req.aux_type = req.aux_len = 0;
  auto address = [](sockaddr_storage& sa, socklen_t size, uint64_t ptr, uint32_t& len) {
    netif::to_guest(sa);
    auto* bytes = reinterpret_cast<uint8_t*>(&sa);
    uint8_t family = sa.ss_family == AF_INET ? 2 : 30;
    bytes[0] = static_cast<uint8_t>(size);
    bytes[1] = family;
    if (ptr && len && !copy_out(ptr, bytes, std::min(size, len))) return false;
    len = size;
    return true;
  };
  if (!address(src, slen, req.src, req.src_len) || !address(dst, dlen, req.dst, req.dst_len) ||
      !copy_out(arg, &req, sizeof req)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

bool net_en0_ipv4(uint32_t* addr, uint32_t* mask) {
  NetIfInfo info = net_if_info();
  if (addr) *addr = info.addr;
  if (mask) *mask = info.mask;
  return info.addr != 0;
}

// SIOCGASSOCIDS64 and SIOCGCONNIDS64 (XNU bsd/netinet/in.c in_getassocids, in_getconnids): an
// internet socket has no association, and one connection, 1, while it is connected. A
// multipath one (mptcp_usrreq.c) then has association 1 too.
static Sys connection_ids(int fd, bool associations, uint64_t arg) {
  const bool multipath = net_multipath(fd);
  const int unknown = net_unknown_ioctl(fd);
  if (!multipath && unknown != d::ENXIO_) return Sys::fail(unknown);
  struct { uint32_t aid, count; uint64_t ids; } req;  // struct so_cidreq64
  if (!copy_in(&req, arg, sizeof req)) return Sys::fail(d::EFAULT_);
  const uint32_t one = net_has_peer(fd);
  if (associations) {  // struct so_aidreq64: the count comes first
    const uint32_t id = multipath ? one : 0;
    req.aid = id;
    if (req.ids && !copy_out(req.ids, &id, sizeof id)) return Sys::fail(d::EFAULT_);
  } else {
    if (req.aid && req.aid != 0xffffffffu && !(multipath && req.aid == one)) return Sys::fail(d::EINVAL_);
    req.count = one;
    if (req.ids && (one || !multipath) && !copy_out(req.ids, &one, sizeof one)) return Sys::fail(d::EFAULT_);
  }
  return copy_out(arg, &req, sizeof req) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

static int link_quality(bool lo) {
  if (int8_t set; netif::link_quality(lo, &set)) return set;
  return lo || net_if_info().addr || wifi::carplay_link() ? 100 : -2;
}

static bool ipv6_socket(int fd) {
  int domain = 0;
  socklen_t size = sizeof domain;
  return !getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) && domain == AF_INET6;
}

bool net_ioctl(int fd, uint32_t cmd, uint64_t arg, Sys* out) {
  if (cmd == 0xc0407398u) {
    *out = connection_info(fd, arg);
    return true;
  }
  if (cmd == 0xc0107396u || cmd == 0xc0107397u) {
    if (struct stat st; fstat(fd, &st) != 0 || !S_ISSOCK(st.st_mode)) return false;
    *out = connection_ids(fd, cmd == 0xc0107396u, arg);
    return true;
  }
  if ((cmd & 0xff00u) != ('i' << 8)) return false;
  int type;
  socklen_t size = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size)) {
    *out = Sys::fail(d::err(errno));
    return true;
  }
  if (cmd == 0xc00c6924u) {
    *out = interface_list(arg);
    return true;
  }
  if (netif::global_request(cmd, arg, out)) return true;
  // A single ifreq (or the same name prefix in the larger requests).
  char name[17] = {};
  if (!copy_in(name, arg, 16)) { *out = Sys::fail(d::EFAULT_); return true; }
  bool lo = !strcmp(name, "lo0");
  if (!lo && strcmp(name, "en0")) { *out = Sys::fail(d::ENXIO_); return true; }
  auto answer = [&](const auto& v) {
    *out = copy_out(arg + 16, &v, sizeof v) ? Sys::ok() : Sys::fail(d::EFAULT_);
    return true;
  };
  if (netif::request(cmd, arg, lo, out)) {
    if (cmd == 0x80206934u && !out->err) announce_interface(lo);  // SIOCSIFMTU
    return true;
  }
  const int32_t mtu = netif::mtu(lo);
  switch (cmd) {
    case 0xc0206911u:  // SIOCGIFFLAGS
      return answer(static_cast<int16_t>(lo ? lo0_flags() : en0_flags(net_if_info())));
    case 0x80206910u: {  // SIOCSIFFLAGS
      uint16_t want;
      const auto up = [&] { return (lo ? lo0_flags() : en0_flags(net_if_info())) & 1; };
      const int was = up();
      *out = copy_in(&want, arg + 16, sizeof want) ? netif::set_flags(lo, lo ? 0x8049 : en0_link_flags(net_if_info()), want)
                                                   : Sys::fail(d::EFAULT_);
      if (!out->err && up() != was) announce_interface(lo);
      return true;
    }
    case 0xc0206937u: {  // SIOCSIFMEDIA: the medium en0 has, or any
      int32_t want;
      if (proc::cred().euid) *out = Sys::fail(d::EPERM_);
      else if (!copy_in(&want, arg + 16, sizeof want)) *out = Sys::fail(d::EFAULT_);
      else if (want == 31) *out = Sys::ok();  // IFM_OTHER
      else *out = !lo && (want == 0x20 || want == network_route().media(wifi::enabled())) ? Sys::ok() : Sys::fail(d::EOPNOTSUPP_);
      return true;
    }
    case 0xc020699eu: {  // SIOCGIFLLADDR
      if (lo) { *out = Sys::fail(d::EADDRNOTAVAIL_); return true; }
      uint8_t sa[16] = {6, 18};  // AF_LINK
      memcpy(sa + 2, device_id::mac_wifi(), 6);
      return answer(sa);
    }
    case 0xc0206989u:  // SIOCGIFGETRTREFCNT: the routes NET_RT_DUMP lists
      return answer(uint32_t{!lo && net_if_info().has_default});
    case 0xc030694cu: {  // SIOCGIFINFO_IN6, in6_ondireq (bsd/netinet6/nd6.h)
      struct NdInfo {
        uint32_t link_mtu, max_mtu, base_reachable, reachable, retrans, flags;
        int32_t recalc;
        uint8_t hop_limit, received_ra, collisions, pad;
      };
      static_assert(sizeof(NdInfo) == 32);
      uint32_t link = static_cast<uint32_t>(mtu);
      return answer(NdInfo{link, link, 30000, 30000, 1000, 1, 0, 64, 0, 0, 0});
    }
    // The addresses: IPv6's by an IPv6 socket, IPv4's by any other (in_control, in6_control).
    case 0xc0206921u:  // SIOCGIFADDR
    case 0xc0206922u:  // SIOCGIFDSTADDR
    case 0xc0206923u:  // SIOCGIFBRDADDR
    case 0xc0206925u:  // SIOCGIFNETMASK
    case 0x8020690cu:  // SIOCSIFADDR
    case 0x8020690eu:  // SIOCSIFDSTADDR
    case 0x80206913u:  // SIOCSIFBRDADDR
    case 0x80206916u:  // SIOCSIFNETMASK
    case 0x80206919u:  // SIOCDIFADDR
    case 0x8040691au:  // SIOCAIFADDR
      *out = ipv6_socket(fd) ? Sys::fail(d::EINVAL_)
                             : netif::ipv4_request(cmd, arg, lo, lo ? std::vector<netif::In4>{} : en0_ipv4(net_if_info()));
      return true;
    case 0x8120690cu:  // SIOCSIFADDR_IN6
    case 0x8120690eu:  // SIOCSIFDSTADDR_IN6
    case 0x81206916u:  // SIOCSIFNETMASK_IN6
    case 0x81206919u:  // SIOCDIFADDR_IN6
    case 0x8080691au:  // SIOCAIFADDR_IN6_64
    case 0xc1206921u:  // SIOCGIFADDR_IN6
    case 0xc1206922u:  // SIOCGIFDSTADDR_IN6
    case 0xc1206925u:  // SIOCGIFNETMASK_IN6
    case 0xc1206949u:  // SIOCGIFAFLAG_IN6
    case 0xc1206951u:  // SIOCGIFALIFETIME_IN6
    case 0xc1206952u:  // SIOCSIFALIFETIME_IN6
      *out = ipv6_socket(fd) ? netif::ipv6_request(cmd, arg, lo, lo ? std::vector<netif::In6>{} : en0_ipv6())
                             : Sys::fail(d::EOPNOTSUPP_);
      return true;
    // The host already owns protocol attachment and autoconfiguration.
    // Acknowledge configd's setup requests only for these two interfaces.
    case 0xc0206950u:  // SIOCPROTOATTACH
    case 0xc0206926u:  // SIOCAUTOADDR
    case 0xc0206928u:  // SIOCARPIPLL
    case 0xc080696eu:  // SIOCPROTOATTACH_IN6_64
    case 0xc0806982u: {  // SIOCLL_START_64
      uint8_t request[128];
      *out = copy_in(request, arg, (cmd >> 16) & 0x1fff) ? Sys::ok() : Sys::fail(d::EFAULT_);
      return true;
    }
    case 0xc0206933u: return answer(mtu);  // SIOCGIFMTU
    case 0xc0206944u: {  // SIOCGIFDEVMTU
      if (lo) { *out = Sys::fail(d::EOPNOTSUPP_); return true; }
      const int32_t devmtu[] = {mtu, 68, 1500};
      return answer(devmtu);
    }
    case 0xc020695bu:  // SIOCGIFCAP
      return answer(uint64_t{0});
    case 0xc020698au: return answer(int32_t{link_quality(lo)});  // SIOCGIFLINKQUALITYMETRIC
    case 0xc02069d9u: return answer(uint64_t{1});  // SIOCGIFGENERATIONID
    case 0xc02069a0u:   // SIOCGIFEXPENSIVE
      return answer(uint32_t{(netif::eflags(lo) & netif::kExpensive) != 0 ||
                             (!lo && !wifi::carplay_link() && network_route().expensive())});
    case 0xc020699fu: {  // SIOCGIFTYPE: IFT, family, subfamily (WIFI=3 when Wi-Fi bridge enabled)
      uint32_t sub = (!lo && wifi::enabled()) ? 3u : 0u;
      uint32_t kind[] = {lo ? 24u : 6u, lo ? 1u : 2u, sub};
      return answer(kind);
    }
    // The functional classification is the one Network.framework already gets
    // from NECP COPY_INTERFACE. It is independent of the Ethernet medium.
    case 0xc02069adu: {  // SIOCGIFFUNCTIONALTYPE
      if (lo) return answer(1u);
      if (wifi::carplay_link()) return answer(3u);  // IFRTYPE_FUNCTIONAL_WIFI_INFRA
      return answer(network_route().functional_type());
    }
    case 0xc02c6938u:  // SIOCGIFMEDIA
    case 0xc02c6948u: {  // SIOCGIFXMEDIA
      if (lo) { *out = Sys::fail(d::ENXIO_); return true; }
      int32_t count;
      uint64_t list;
      if (!copy_in(&count, arg + 32, 4) || !copy_in(&list, arg + 36, 8)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      const auto route = network_route();
      const auto link = wifi::carplay_link();
      const int32_t media = link ? 0x80 : route.media(wifi::enabled());
      if (count > 0 && list && !copy_out(list, &media, sizeof media)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      bool up = link || route.addr != 0 || (wifi::enabled() && wifi::associated());
      int32_t result[] = {media, 0, up ? 3 : 1, up ? media : 0, 1};
      return answer(result);
    }
    // What nothing here sets, as a new interface has it (XNU bsd/net/if.c ifioctl_ifreq,
    // if_private.h struct ifreq; numbers in bsd/sys/sockio.h and sockio_private.h).
    case 0xc0206935u:  // SIOCGIFPHYS
    case 0xc020695du:  // SIOCGLINKHEURISTICS
    case 0xc0206988u:  // SIOCGIFWAKEFLAGS
    case 0xc020699du:  // SIOCGIFDELEGATE
    case 0xc02069c7u:  // SIOCGIFLOWPOWER
    case 0xc02069e1u:  // SIOCGIFDISABLEINPUT
    case 0xc1206989u:  // SIOCGETROUTERMODE_IN6 (in6_ifreq)
      return answer(int32_t{0});
    case 0xc02069a4u: return answer(uint64_t{0});  // SIOCGSTARTDELAY: queue length, timeout
    case 0xc02069aau: {  // SIOCGIFINTERFACESTATE: what is valid, RRC, link quality, availability
      const uint8_t state[4] = {static_cast<uint8_t>(lo ? 0 : 2), 0, static_cast<uint8_t>(link_quality(lo)), 0};
      return answer(state);
    }
    case 0xc02069a7u: return answer(uint32_t{0});  // SIOCGIFAGENTIDS64: no network agents
    case 0xc02069c4u: {  // SIOCGIFPROTOLIST64: count, 0, the list
      struct { uint32_t count, reserved; uint64_t list; } want;
      if (!copy_in(&want, arg + 16, sizeof want)) { *out = Sys::fail(d::EFAULT_); return true; }
      if (want.reserved) { *out = Sys::fail(d::EINVAL_); return true; }
      const uint32_t families[] = {2, 30};  // PF_INET, PF_INET6
      uint32_t count = want.list ? std::min(want.count, 2u) : 2u;
      if (want.list && count && !copy_out(want.list, families, count * 4)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      return answer(count);
    }
    case 0xc02469c9u:  // SIOCGIFCLAT46ADDR
      *out = Sys::fail(d::ENOENT_);
      return true;
    // Neither loopback nor Ethernet has these (lo_ioctl, ether_ioctl).
    case 0xc020693au:  // SIOCGIFGENERIC
    case 0xc331693du:  // SIOCGIFSTATUS
    case 0xc020693fu:  // SIOCGIFPSRCADDR
    case 0xc0206940u:  // SIOCGIFPDSTADDR
    case 0xc0206947u:  // SIOCGIFBOND
    case 0xc020697fu:  // SIOCGIFVLAN
      *out = Sys::fail(d::EOPNOTSUPP_);
      return true;
    default: {
      // The other settings, root's to change: the _IOW requests with an ifreq, and these _IOWR ones.
      static constexpr uint8_t kSet[] = {94, 188};  // SIOCSATTACHPROTONULL, SIOCSIFSUBFAMILY
      const uint32_t request = cmd & ~0xffu;
      const bool set = request == 0x80206900u ||
                       (request == 0xc0206900u && memchr(kSet, static_cast<int>(cmd & 0xff), sizeof kSet));
      if (set && proc::cred().euid) {
        *out = Sys::fail(d::EPERM_);
        return true;
      }
      // One that neither the interface nor a protocol knows (ifioctl's end).
      ILOG(kMissing, "ioctl %#x of %s", cmd, name);
      *out = Sys::fail(d::EOPNOTSUPP_);
      return true;
    }
  }
}
}  // namespace idroid::trap

namespace idroid {
// Where a route goes, from the rest of it: XNU's (in_ifinit, in6_ifloop_request, nd6_prefix_onlink), and those
// configd's IPMonitor adds for a network. Clones are made on use there, so of them only an address's own is here.
// shortcut: a host met on the link has no route of its own (its MAC, RTF_LLINFO), it matches its subnet's.
std::vector<route::Route> route::all(int family) {
  using netif::In4;
  using netif::In6;
  std::vector<Route> routes;
  const bool v4 = family == 2;
  // `via` null: the interface itself
  auto add = [&](const void* dst, const void* mask, const void* via, const void* ifa, uint32_t flags, bool lo, bool ifa_lo) {
    const int width = v4 ? 4 : 16;
    Route r{};
    memcpy(r.mask, mask, width);
    for (int i = 0; i < width; ++i) r.dst[i] = static_cast<const uint8_t*>(dst)[i] & r.mask[i];
    if (via) memcpy(r.gateway, via, width);
    memcpy(r.ifa, ifa, width);
    r.flags = kUp | flags;
    r.link = !via;
    r.lo = lo;
    r.ifa_lo = ifa_lo;
    routes.push_back(r);
  };
  const trap::NetIfInfo info = trap::net_if_info();
  const bool up = trap::en0_flags(info) & 1;
  if (v4) {
    const uint32_t ones = UINT32_MAX, zero = 0, local = htonl(INADDR_LOOPBACK), class_a = htonl(0xff000000);
    add(&local, &class_a, &local, &local, kCloning | kStatic, true, true);
    for (const In4& a : netif::ipv4(true)) add(&a.addr, &ones, &a.addr, &a.addr, kHost | kLocal, true, true);
    if (!up) return routes;
    const size_t androids = trap::en0_ipv4(info).size();
    size_t i = 0;
    for (const In4& a : trap::all_ipv4(false, info)) {
      const bool given = i++ < androids;
      if (given || a.routed) add(&a.addr, &a.mask, nullptr, &a.addr, kCloning | (given ? kStatic : 0), false, false);
      add(&a.addr, &ones, nullptr, &a.addr, kHost | kLlinfo | kWasCloned | kLocal | kIfScope, true, false);
    }
    if (!info.addr) return routes;
    const uint32_t group = htonl(0xe0000000), class_d = htonl(0xf0000000);
    add(&ones, &ones, nullptr, &info.addr, kCloning | kStatic, false, false);
    add(&group, &class_d, nullptr, &info.addr, kCloning | kStatic | kMulticast, false, false);
    if (info.gateway) add(&info.gateway, &ones, nullptr, &info.addr, kCloning | kStatic, false, false);
    if (info.has_default)
      add(&zero, &zero, info.gateway ? &info.gateway : nullptr, &info.addr,
          kStatic | kGlobal | (info.gateway ? kGatewayed | kPrCloning : kCloning), false, false);
    return routes;
  }
  if (family != 30) return routes;
  uint8_t ones[16], group[16] = {0xff};
  const uint8_t zero[16] = {};
  memset(ones, 0xff, 16);
  auto link_local = [](const In6& a) { return a.addr[0] == 0xfe && (a.addr[1] & 0xc0) == 0x80; };
  for (const bool lo : {true, false}) {
    if (!lo && !up) continue;
    const auto addresses = trap::all_ipv6(lo);
    if (addresses.empty()) continue;
    const auto first = std::find_if(addresses.begin(), addresses.end(), link_local);
    const In6& via = first == addresses.end() ? addresses[0] : *first;
    for (const In6& a : addresses) {
      const uint32_t scoped = link_local(a) ? kIfScope : 0;
      add(a.addr, ones, lo && IN6_IS_ADDR_LOOPBACK(reinterpret_cast<const in6_addr*>(a.addr)) ? a.addr : nullptr, a.addr,
          kHost | kLlinfo | kLocal | scoped, true, lo);
      if (a.mask[15] != 0xff)
        add(a.addr, a.mask, lo ? via.addr : nullptr, via.addr, scoped | (lo ? kPrCloning : kCloning), lo, lo);
    }
    add(group, group, nullptr, via.addr, kCloning | kMulticast | kIfScope, lo, lo);
  }
  if (in6_addr source, gateway; up && trap::ipv6_default(source, gateway)) {
    const bool direct = IN6_IS_ADDR_UNSPECIFIED(&gateway);
    add(zero, zero, direct ? nullptr : &gateway, &source,
        kGlobal | (direct ? kCloning : kGatewayed | kPrCloning), false, false);
  }
  return routes;
}
}  // namespace idroid
