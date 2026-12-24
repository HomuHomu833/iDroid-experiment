// SPDX-License-Identifier: GPL-3.0-or-later

// The packet capture devices, /dev/bpf0 and up (XNU bsd/net/bpf.c, bsd/net/bpf_filter.c).
#pragma once
#include <sys/uio.h>

#include <cstddef>
#include <cstdint>

#include "trap.h"

namespace idroid::bpf {

void init();  // before the first fork
trap::Sys open(unsigned minor, int flags);  // the host's O_NONBLOCK and O_CLOEXEC
int minor_of(int fd);  // of a descriptor of a device, any process's; else -1
// False for the requests every descriptor has (FIONBIO, FIOCLEX, FIONCLEX)
bool ioctl(int fd, int minor, uint32_t request, uint64_t arg, trap::Sys* out);
trap::Sys read(int fd, int minor, const iovec* parts, int count, ThreadHost* th);
trap::Sys write(int minor, const iovec* parts, int count);
int readable(int minor);  // the bytes a read gives, or -1: it has no interface

bool listening();  // whether any device has an interface
struct Packet {
  bool lo, out;
  const uint8_t* bytes;  // the link's header, 4 or 14 bytes (link_size), and what it carries
  uint32_t size;
  bool owned;  // sent by a TCP or UDP socket, of this process
};
constexpr uint32_t link_size(bool lo) { return lo ? 4 : 14; }
void tap(const Packet& packet);

}  // namespace idroid::bpf
