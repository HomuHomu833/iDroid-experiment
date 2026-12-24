// SPDX-License-Identifier: GPL-3.0-or-later

// The addresses the guest gave lo0 and en0. Those Android gave en0 are read from the host.
#pragma once
#include <sys/socket.h>

#include <cstdint>
#include <vector>

#include "trap.h"

namespace idroid::netif {

struct In4 {  // in network order; lo0 has its own address for a broadcast one
  uint32_t addr, mask, broadcast;
  uint32_t host;  // the 127/8 address that stands for it there
  bool routed = false;  // the route to its subnet is this address's (IFA_ROUTE)
};
struct In6 {
  uint8_t addr[16], mask[16];
  uint32_t flags = 0;  // IN6_IFF_*
  uint32_t valid = UINT32_MAX, preferred = UINT32_MAX;  // seconds from `since`, or no end
  int64_t since = 0;
  uint32_t host = 0;  // as In4's, for an IPv4-mapped address; none for ::1
};

void init_addresses();  // before the first fork
std::vector<In4> ipv4(bool lo);
std::vector<In6> ipv6(bool lo);

// SIOC*IF*ADDR and the like. `host`: the addresses Android gave the interface, which come first.
trap::Sys ipv4_request(uint32_t cmd, uint64_t arg, bool lo, const std::vector<In4>& host);
trap::Sys ipv6_request(uint32_t cmd, uint64_t arg, bool lo, const std::vector<In6>& host);

// The address a socket names, as the host has it: false when the guest has no such address to
// bind. *own: the guest added it. An IPv6 one's scope is the guest's interface.
bool to_host(sockaddr_storage& sa, bool binding, bool* own);
bool to_host6(void* ip, uint32_t scope);
// And back, with that scope: whether it was one of these.
bool to_guest(sockaddr_storage& sa);
bool to_guest(void* ip);
bool to_guest6(void* ip, uint32_t* scope);

}  // namespace idroid::netif
