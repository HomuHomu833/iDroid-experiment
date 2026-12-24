// SPDX-License-Identifier: GPL-3.0-or-later
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <util.h>

#include "abi.h"

static void probe(const char* label, int fd) {
  int type = -1;
  int rc = ioctl(fd, FIODTYPE, &type);
  if (rc < 0) REC(label, "errno %d", errno);
  else REC(label, "type %d", type);
}

int main(void) {
  const char* const paths[] = {"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/usr/lib/dyld"};
  for (size_t i = 0; i < sizeof paths / sizeof *paths; ++i) {
    int fd = open(paths[i], O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    probe(paths[i], fd);
    close(fd);
  }
  int descriptors[2];
  if (pipe(descriptors) != 0) return 1;
  probe("pipe", descriptors[0]);
  close(descriptors[0]);
  close(descriptors[1]);
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, descriptors) != 0) return 1;
  probe("socket", descriptors[0]);
  close(descriptors[0]);
  close(descriptors[1]);
  if (openpty(&descriptors[0], &descriptors[1], NULL, NULL, NULL) != 0) return 1;
  probe("pty master", descriptors[0]);
  probe("pty slave", descriptors[1]);
  close(descriptors[0]);
  close(descriptors[1]);
  probe("closed descriptor", -1);
  ABI_END();
  return 0;
}
