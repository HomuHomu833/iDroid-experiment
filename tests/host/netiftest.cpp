// SPDX-License-Identifier: GPL-3.0-or-later

// Synthetic route records: the default route made of them, and the interface list.
#include <arpa/inet.h>
#include <initializer_list>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include "../../kernel/network_route.h"
#include "../../kernel/wifi.h"
#include "../../kernel/proc.h"
#include "../../kernel/trap.h"
#include "../../kernel/if_address.h"
#include "../../kernel/if_settings.h"
#include "../../kernel/route_socket.h"
namespace idroid::wifi {
CarPlayLink active;
CarPlayLink carplay_link() { return active; }
bool enabled() { return false; }
bool powered() { return false; }
bool associated() { return false; }
bool control_plane() { return false; }
}
namespace idroid::proc { int32_t self_pid() { return 1; } Transfers& transfers() { static Transfers value{}; return value; } }
namespace idroid::route {
void post(int, const void*, size_t) {}
std::vector<uint8_t> dump(uint8_t, int, uint32_t) { return {}; }
}
namespace idroid::netif {  // nothing set
int flags(bool, int host) { return host; }
trap::Sys set_flags(bool, int, uint16_t) { return trap::Sys::ok(); }
int32_t mtu(bool lo) { return lo ? 16384 : 1500; }
uint32_t eflags(bool) { return 0; }
bool link_quality(bool, int8_t*) { return false; }
bool global_request(uint32_t, uint64_t, trap::Sys*) { return false; }
bool request(uint32_t, uint64_t, bool, trap::Sys*) { return false; }
std::vector<In4> ipv4(bool lo) {
  const uint32_t ip = htonl(0x7f000001);
  return lo ? std::vector<In4>{{ip, htonl(0xff000000), ip, ip}} : std::vector<In4>{};
}
std::vector<In6> ipv6(bool) { return {}; }
trap::Sys ipv4_request(uint32_t, uint64_t, bool, const std::vector<In4>&) { return trap::Sys::ok(); }
trap::Sys ipv6_request(uint32_t, uint64_t, bool, const std::vector<In6>&) { return trap::Sys::ok(); }
bool to_guest(sockaddr_storage&) { return false; }
}
namespace idroid::path { const char* root() { return "/"; } size_t root_len() { return 1; } }
namespace idroid::trap {
static NetworkRoute fixture;
NetworkRoute network_route() { return fixture; }
uint32_t net_guest_ifindex_to_host(uint32_t) { return 0; }
uint32_t net_host_ifindex_to_guest(uint32_t) { return 0; }
bool net_loopback(const sockaddr_storage&) { return false; }
bool copy_in(void* dst, uint64_t src, size_t n) { memcpy(dst, reinterpret_cast<void*>(src), n); return true; }
bool copy_out(uint64_t dst, const void* src, size_t n) { memcpy(reinterpret_cast<void*>(dst), src, n); return true; }
Sys net_mib(const int*, unsigned, uint64_t, uint64_t);
}
int main() {
  using namespace idroid::trap;
  fixture.addr = 1; fixture.mask = 0xffffff; fixture.published = true; fixture.flags = 0x0864;
  unsigned char bytes[512] = {};
  auto defaults = [] {  // of no gateway
    int count = 0;
    for (const auto& r : idroid::route::all(2)) count += !r.mask[0] && r.link && !(r.flags & idroid::route::kGatewayed);
    return count;
  };
  if (!fixture.routed() || defaults() != 0) {
    fprintf(stderr, "published nondefault omitted: FAILED\n"); return 1;
  }
  fixture.flags |= 1;
  if (!fixture.routed() || defaults() != 1) return 2;
  fixture.addr = 0;
  if (fixture.routed() || defaults() != 0) return 3;
  // CarPlay is an extra local address for the sender. Both copies of
  // getifaddrs see it, but the default route and the default address stay intact.
  using idroid::wifi::active;
  active = {htonl(0xc0a80132), htonl(0xffffff00), htonl(0xc0a80116), 1};
  if (defaults() != 0) return 4;
  fixture.addr = htonl(0x0a000002);
  if (defaults() != 1) return 5;
  uint32_t addr, mask;
  if (!net_en0_ipv4(&addr, &mask) || addr != fixture.addr || mask != fixture.mask) return 6;
  for (int op : {3, 6}) {
    int list[] = {4, 17, 0, 2, op, 4};
    size_t first = (op == 3 ? 112 : 160) + 24;
    auto addresses = [&] {
      uint64_t size = sizeof bytes;
      auto r = net_mib(list, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&size));
      return r.err ? UINT64_MAX : size;
    };
    if (addresses() != first + 2 * 68 || memcmp(bytes + first + 40, &active.local, 4) ||
        memcmp(bytes + first + 24, &active.mask, 4) || memcmp(bytes + first + 108, &fixture.addr, 4)) return 7;
    uint32_t old = fixture.addr;
    fixture.addr = active.local;
    if (addresses() != first + 68) return 8;
    fixture.addr = old;
    active.mdns_responder = true;
    if (addresses() != first + 68 || memcmp(bytes + first + 40, &active.local, 4)) return 9;
    active.mdns_responder = false;
  }
  active = {};
  puts("route interface replay: default and scoped addresses ok");
}
