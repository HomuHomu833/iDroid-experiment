// SPDX-License-Identifier: GPL-3.0-or-later

// What ifconfig and configd set on lo0 and en0. The setting is the guest's own: the link, its
// addresses and its traffic stay Android's.
#pragma once
#include <cstdint>

#include "trap.h"

namespace idroid::netif {

enum : uint32_t {  // XNU bsd/net/if_private.h IFEF_*, IFXF_*
  kExpensive = 0x4000, kIpv4Router = 0x8000, kNoAckPriority = 0x200000,
  kMpkLog = 0x100, kConstrained = 0x200, kUltraConstrained = 0x8000, kLowPowerWake = 0x8000000,
};

void init();  // before the first fork
int flags(bool lo, int host);  // IFF_*, from the ones the host's link has
trap::Sys set_flags(bool lo, int host, uint16_t want);
int32_t mtu(bool lo);
int32_t metric(bool lo);
uint32_t eflags(bool lo);
uint32_t xflags(bool lo);
bool link_quality(bool lo, int8_t* metric);  // false when none was set

// The requests that name no interface, and those of an interface kept here: false for any other.
bool global_request(uint32_t cmd, uint64_t arg, trap::Sys* out);
bool request(uint32_t cmd, uint64_t arg, bool lo, trap::Sys* out);

}  // namespace idroid::netif
