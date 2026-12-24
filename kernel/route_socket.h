// SPDX-License-Identifier: GPL-3.0-or-later

// PF_ROUTE sockets, and what XNU tells every one of them (bsd/net/rtsock.c).
#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

#include "if_address.h"
#include "trap.h"

namespace idroid::route {

void init();  // before the first fork
// A socket that hears messages of one address family (Darwin's), or with 0 of all: a host fd, or -errno.
int open(int family);
bool is(int fd);  // any process's
trap::Sys write(int fd, const void* message, size_t size);

// A route of the guest's. An IPv4 address is the first four bytes; interfaces are lo0 or en0.
struct Route {
  uint8_t dst[16], mask[16], gateway[16], ifa[16];
  uint32_t flags;  // RTF_*. With RTF_IFSCOPE only a request for ifa's interface finds it
  bool link;       // the gateway is ifa's interface, not an address
  bool lo, ifa_lo;  // the route's interface, and ifa's
};
enum : uint32_t {  // RTF_* (XNU bsd/net/route.h)
  kUp = 1, kGatewayed = 2, kHost = 4, kDone = 0x40, kCloning = 0x100, kLlinfo = 0x400, kStatic = 0x800,
  kPrCloning = 0x10000, kWasCloned = 0x20000, kLocal = 0x200000, kMulticast = 0x800000,
  kIfScope = 0x1000000, kCondemned = 0x2000000, kProxy = 0x8000000, kGlobal = 0x40000000,
};
// Those of a family (Darwin's), the first of two alike being the one there is (bsd_if.cpp).
std::vector<Route> all(int family);
// The interface an address is reached by, and the address one is reached from; false without a route
bool to(int family, const uint8_t* dst, bool* lo, uint8_t* source);
// What sysctl's NET_RT_DUMP, NET_RT_DUMP2, NET_RT_FLAGS and NET_RT_FLAGS_PRIV give, of a family or with 0 of all
std::vector<uint8_t> dump(uint8_t family, int op, uint32_t flags);

void post(int family, const void* message, size_t size);
// RTM_NEWADDR and RTM_ADD of the address's own route, or RTM_DELETE and RTM_DELADDR
void address_changed(bool added, bool lo, const netif::In4& a);
void address_changed(bool added, bool lo, const netif::In6& a);
// RTM_ADD or RTM_DELETE of the route to its prefix, which the interface's address `via` has
void prefix_changed(bool added, bool lo, const netif::In6& a, const netif::In6& via);

}  // namespace idroid::route
