// SPDX-License-Identifier: GPL-3.0-or-later

// The guest's traffic as packets for the capture devices (bpf.h). An app may not see the host's, so
// they are made again from what the guest's sockets are given and give.
#pragma once
#include <sys/socket.h>
#include <sys/uio.h>

#include "bpf.h"

namespace idroid::capture {

namespace detail {
void data(int fd, bool out, const iovec* parts, int count, long size, const sockaddr* peer, socklen_t len);
void connecting(int fd, bool done, const sockaddr* peer, socklen_t len);
void connected(int fd);
void shut(int fd);
}  // namespace detail

// After each host call, whose errno stays. `size`: what it returned. `peer`: null where the call names none.
inline void data(int fd, bool out, const iovec* parts, int count, long size, const sockaddr* peer = nullptr,
                 socklen_t len = 0) {
  if (__builtin_expect(size >= 0 && bpf::listening(), 0)) detail::data(fd, out, parts, count, size, peer, len);
}
inline void data(int fd, bool out, uint64_t from, long size) {
  const iovec part{reinterpret_cast<void*>(from), static_cast<size_t>(size)};
  data(fd, out, &part, 1, size);
}
inline void connecting(int fd, bool done, const sockaddr* peer, socklen_t len) {
  if (__builtin_expect(bpf::listening(), 0)) detail::connecting(fd, done, peer, len);
}
inline void connected(int fd) { if (__builtin_expect(bpf::listening(), 0)) detail::connected(fd); }
inline void shut(int fd) { if (__builtin_expect(bpf::listening(), 0)) detail::shut(fd); }

}  // namespace idroid::capture
