// SPDX-License-Identifier: GPL-3.0-or-later

// PF_ROUTE sockets, and what XNU tells every one of them (bsd/net/rtsock.c).
#pragma once
#include <cstddef>
#include <cstdint>

#include "if_address.h"
#include "trap.h"

namespace idroid::route {

void init();  // before the first fork
// A socket that hears messages of one address family (Darwin's), or with 0 of all: a host fd, or -errno.
int open(int family);
bool is(int fd);  // any process's
trap::Sys write(int fd, const void* message, size_t size);

void post(int family, const void* message, size_t size);
// RTM_NEWADDR and RTM_ADD of the address's own route, or RTM_DELETE and RTM_DELADDR
void address_changed(bool added, bool lo, const netif::In4& a);
void address_changed(bool added, bool lo, const netif::In6& a);
// RTM_ADD or RTM_DELETE of the route to its prefix, which the interface's address `via` has
void prefix_changed(bool added, bool lo, const netif::In6& a, const netif::In6& via);

}  // namespace idroid::route
