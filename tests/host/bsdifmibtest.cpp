// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of kernel/bsd_if.cpp interface MIB paths:
// - net_mib(): net.link.generic.system.ifcount (IFMIB_IFCOUNT)
// - net_mib(): IFMIB_IFDATA for lo0 (1), en0 (4), and missing interface index
// - net_mib(): IFMIB_IFALLDATA returning both lo0 and en0 180-byte ifmibdata records
// - Size probing (oldp == 0), ENOMEM on undersized buffer, EFAULT on null oldlenp
// - Unknown MIB paths returning ENOENT
//   scripts/test-host.sh
#include <sys/socket.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "../../kernel/darwin.h"
#include "../../kernel/if_address.h"
#include "../../kernel/if_settings.h"
#include "../../kernel/network_route.h"
#include "../../kernel/proc.h"
#include "../../kernel/route_socket.h"
#include "../../kernel/trap.h"
#include "../../kernel/wifi.h"

namespace idroid {
namespace wifi {
CarPlayLink carplay_link() { return {}; }
bool enabled() { return false; }
bool powered() { return false; }
bool associated() { return false; }
bool control_plane() { return false; }
}  // namespace wifi
namespace identity {
const uint8_t* mac() {
  static const uint8_t kMac[6] = {0x02, 0x00, 0x00, 0x11, 0x22, 0x33};
  return kMac;
}
}  // namespace identity
namespace device_id {
const uint8_t* uuid_bytes(const uint8_t*) {
  static const uint8_t kUuid[16] = {};
  return kUuid;
}
}  // namespace device_id
// Nothing set by ifconfig or configd: the interfaces as they start.
namespace netif {
int flags(bool, int host) { return host; }
int32_t mtu(bool lo) { return lo ? 16384 : 1500; }
std::vector<In4> ipv4(bool) { return {}; }
std::vector<In6> ipv6(bool) { return {}; }
}  // namespace netif
namespace route { std::vector<uint8_t> dump(uint8_t, int, uint32_t) { return {}; } }
namespace path {
const char* root() { return "/"; }
size_t root_len() { return 1; }
const char* home_dir() { return "/tmp"; }
}  // namespace path
namespace proc {
int32_t self_pid() { return 4242; }
bool is_mdns_responder() { return false; }
Transfers& transfers() { static Transfers value{}; return value; }
}  // namespace proc
namespace trap {
NetworkRoute network_route() { return {}; }
uint32_t net_guest_ifindex_to_host(uint32_t) { return 0; }
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!src) return false;
  memcpy(dst, reinterpret_cast<const void*>(static_cast<uintptr_t>(src)), n);
  return true;
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (!dst) return false;
  memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(dst)), src, n);
  return true;
}
Sys net_mib(const int* name, unsigned n, uint64_t oldp, uint64_t oldlenp);
}  // namespace trap
}  // namespace idroid

using namespace idroid;
namespace d = idroid::darwin;

static int checks = 0;
static int failures = 0;

static void check(bool ok, const char* what) {
  ++checks;
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static uint64_t addr_of(const void* p) {
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p));
}

static void test_if_mib() {
  // IFMIB_IFCOUNT: {CTL_NET(4), PF_LINK(18), NETLINK_GENERIC(0), IFMIB_SYSTEM(1), IFMIB_IFCOUNT(1)}
  const int ifcount_mib[] = {4, 18, 0, 1, 1};
  int32_t count = -1;
  uint64_t len = sizeof count;
  auto r = trap::net_mib(ifcount_mib, 5, addr_of(&count), addr_of(&len));
  check(r.err == 0 && len == sizeof count && count == 4, "IFMIB_IFCOUNT returns 4");

  // Size probing (oldp == 0).
  len = 0;
  r = trap::net_mib(ifcount_mib, 5, 0, addr_of(&len));
  check(r.err == 0 && len == sizeof(int32_t), "IFMIB_IFCOUNT size probe returns 4 bytes");

  // Undersized buffer returns ENOMEM and writes required length.
  len = 1;
  r = trap::net_mib(ifcount_mib, 5, addr_of(&count), addr_of(&len));
  check(r.err == d::ENOMEM_ && len == sizeof(int32_t), "IFMIB_IFCOUNT short buffer returns ENOMEM");

  // NULL oldlenp with non-null oldp returns EFAULT; both NULL returns ok.
  check(trap::net_mib(ifcount_mib, 5, addr_of(&count), 0).err == d::EFAULT_,
        "oldp without oldlenp returns EFAULT");
  check(trap::net_mib(ifcount_mib, 5, 0, 0).err == 0,
        "null oldp and oldlenp returns ok");

  // IFMIB_IFDATA for lo0 (index 1).
  const int lo0_mib[] = {4, 18, 0, 2, 1, 1};
  uint8_t lo0[180]{};
  len = sizeof lo0;
  r = trap::net_mib(lo0_mib, 6, addr_of(lo0), addr_of(&len));
  uint32_t lo0_mtu = 0;
  memcpy(&lo0_mtu, lo0 + 52 + 8, 4);
  check(r.err == 0 && len == 180 && strcmp(reinterpret_cast<char*>(lo0), "lo0") == 0 &&
            lo0[52] == 0x18 && lo0_mtu == 16384u,
        "IFMIB_IFDATA(1) returns lo0 with IFT_LOOP and MTU 16384");

  // IFMIB_IFDATA for en0 (index 4).
  const int en0_mib[] = {4, 18, 0, 2, 4, 1};
  uint8_t en0[180]{};
  len = sizeof en0;
  r = trap::net_mib(en0_mib, 6, addr_of(en0), addr_of(&len));
  uint32_t en0_mtu = 0;
  memcpy(&en0_mtu, en0 + 52 + 8, 4);
  check(r.err == 0 && len == 180 && strcmp(reinterpret_cast<char*>(en0), "en0") == 0 &&
            en0[52] == 0x06 && en0[52 + 3] == 6 && en0_mtu == 1500u,
        "IFMIB_IFDATA(4) returns en0 with IFT_ETHER, addrlen 6, MTU 1500");

  // Unknown interface index returns ENOENT.
  const int bad_idx[] = {4, 18, 0, 2, 99, 1};
  len = sizeof en0;
  check(trap::net_mib(bad_idx, 6, addr_of(en0), addr_of(&len)).err == d::ENOENT_,
        "IFMIB_IFDATA(99) returns ENOENT");

  // IFMIB_IFALLDATA returns both lo0 and en0 (360 bytes).
  const int all_mib[] = {4, 18, 0, 3, 0, 1};
  uint8_t all[360]{};
  len = sizeof all;
  r = trap::net_mib(all_mib, 6, addr_of(all), addr_of(&len));
  check(r.err == 0 && len == 360 &&
            strcmp(reinterpret_cast<char*>(all), "lo0") == 0 &&
            strcmp(reinterpret_cast<char*>(all + 180), "en0") == 0,
        "IFMIB_IFALLDATA returns lo0 and en0 records");

  // Unknown MIB family returns ENOENT.
  const int bad_mib[] = {4, 99, 0, 1, 1};
  len = 4;
  check(trap::net_mib(bad_mib, 5, addr_of(&count), addr_of(&len)).err == d::ENOENT_,
        "unknown net MIB family returns ENOENT");
}

int main() {
  test_if_mib();
  if (failures) {
    fprintf(stderr, "%d failure(s) out of %d checks\n", failures, checks);
    return 1;
  }
  printf("bsdifmibtest: %d/%d checks passed\n", checks, checks);
  return 0;
}
