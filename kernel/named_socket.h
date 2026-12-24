// SPDX-License-Identifier: GPL-3.0-or-later

// A datagram socket with an abstract name of its own, which any process of the guest can send to
// wherever dup, fork and exec take it, and which is gone with its last descriptor.
#pragma once
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>

namespace idroid::named_socket {

// Names are of one kernel alone: another one may run beside it.
inline socklen_t name_of(const char* prefix, uint32_t kernel, uint32_t id, sockaddr_un& name) {
  name = {};
  name.sun_family = AF_UNIX;
  const int n = snprintf(name.sun_path + 1, sizeof name.sun_path - 1, "%s%x.%x", prefix, kernel, id);
  return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + n);
}

inline int sender() { return socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0); }

inline bool send(int from, const sockaddr_un& name, socklen_t len, const void* message, size_t size) {
  return sendto(from, message, size, MSG_DONTWAIT | MSG_NOSIGNAL, reinterpret_cast<const sockaddr*>(&name), len) >= 0;
}

// The name of `fd` where it is one with this prefix, any process's.
inline bool own_name(int fd, const char* prefix, sockaddr_un& name, socklen_t& len) {
  len = sizeof name;
  return !getsockname(fd, reinterpret_cast<sockaddr*>(&name), &len) && name.sun_family == AF_UNIX &&
         len > offsetof(sockaddr_un, sun_path) + 1 + strlen(prefix) && !name.sun_path[0] &&
         !memcmp(name.sun_path + 1, prefix, strlen(prefix));
}

// Its kernel and id
inline void parse(const char* prefix, const sockaddr_un& name, socklen_t len, uint32_t& kernel, uint32_t& id) {
  char text[sizeof name.sun_path] = {};
  memcpy(text, name.sun_path + 1, len - offsetof(sockaddr_un, sun_path) - 1);
  sscanf(text + strlen(prefix), "%x.%x", &kernel, &id);
}

inline bool gone(int probe, const sockaddr_un& name, socklen_t len) {
  return connect(probe, reinterpret_cast<const sockaddr*>(&name), len) && errno == ECONNREFUSED;
}

}  // namespace idroid::named_socket
