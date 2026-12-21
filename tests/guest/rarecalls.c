// SPDX-License-Identifier: GPL-3.0-or-later

// Rarely used calls as XNU answers them: disconnectx (uipc_syscalls.c and the TCP and UDP
// pru_disconnectx), vm_pressure_monitor without waiting, mremap_encrypted's checks with no
// FairPlay crypter, netagent_trigger with no agent registered, and the Skywalk get-option
// calls on descriptors that are no nexus or channel; shared_region_map_and_slide_2_np's
// checks on a region already mapped, and map_with_linking_np with no dyld pager.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++failures;
}
static long err(long r) { return r == -1 ? errno : 0; }

enum { SYS_vm_pressure_monitor = 296, SYS_disconnectx = 448, SYS_mremap_encrypted = 489,
       SYS_netagent_trigger = 490, SYS_nexus_get_opt = 508, SYS_channel_get_opt = 513,
       SYS_shared_region_map_and_slide_2_np = 536, SYS_map_with_linking_np = 550,
       EOPNOTSUPP_ = 102, ENOTCONN_ = 57, ERANGE_ = 34, ENODEV_ = 19 };

struct sin { unsigned char len, family; unsigned short port; unsigned addr; char zero[8]; };

int main(void) {
  int sv[2];
  socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
  check("disconnectx: a local socket EOPNOTSUPP", err(syscall(SYS_disconnectx, sv[0], 0, 0)) == EOPNOTSUPP_);
  int file = open("/", O_RDONLY);
  check("disconnectx: a file ENOTSOCK", err(syscall(SYS_disconnectx, file, 0, 0)) == ENOTSOCK);
  check("disconnectx: no descriptor EBADF", err(syscall(SYS_disconnectx, 999, 0, 0)) == EBADF);
  int u = socket(AF_INET, SOCK_DGRAM, 0);
  check("disconnectx: UDP with no peer ENOTCONN", err(syscall(SYS_disconnectx, u, 0, 0)) == ENOTCONN_);
  // Port 40000: past the private loopback ports (below 1024), which ikernel refuses at once
  // when nobody has bound them (bsd_net.cpp lo_connected).
  struct sin to = {sizeof to, AF_INET, 0x409c /* port 40000 */, 0x0100007f, {0}};
  check("UDP connect to 127.0.0.1", connect(u, (void*)&to, sizeof to) == 0);
  check("disconnectx: an association id not ANY/ALL EINVAL", err(syscall(SYS_disconnectx, u, 5, 0)) == EINVAL);
  check("disconnectx: UDP drops its peer", syscall(SYS_disconnectx, u, 0xffffffffu, 0) == 0);
  check("disconnectx: then no peer, ENOTCONN", err(syscall(SYS_disconnectx, u, 0, 0)) == ENOTCONN_);
  int t = socket(AF_INET, SOCK_STREAM, 0);
  check("disconnectx: TCP not connected", syscall(SYS_disconnectx, t, 0, 0) == 0);

  unsigned reclaimed = 7;
  check("vm_pressure_monitor: no wait, none wanted or reclaimed",
        syscall(SYS_vm_pressure_monitor, 0, 1, &reclaimed) == 0 && reclaimed == 0);

  check("mremap_encrypted: a start not page-aligned EINVAL", err(syscall(SYS_mremap_encrypted, 0x100001, 0x4000, 1, 0, 0)) == EINVAL);
  check("mremap_encrypted: no encryption", syscall(SYS_mremap_encrypted, 0x100000000ul, 0x4000, 0, 0, 0) == 0);
  check("mremap_encrypted: app encryption, no crypter ENOTSUP", err(syscall(SYS_mremap_encrypted, 0x100000000ul, 0x4000, 1, 0, 0)) == ENOTSUP);
  check("mremap_encrypted: an unknown cryptid EINVAL", err(syscall(SYS_mremap_encrypted, 0x100000000ul, 0x4000, 7, 0, 0)) == EINVAL);

  unsigned char uuid[16] = {1, 2, 3};
  check("netagent_trigger: a short uuid ERANGE", err(syscall(SYS_netagent_trigger, uuid, 15)) == ERANGE_);
  check("netagent_trigger: no uuid EINVAL", err(syscall(SYS_netagent_trigger, 0, 0)) == EINVAL);
  unsigned char zero[16] = {0};
  check("netagent_trigger: an empty uuid EINVAL", err(syscall(SYS_netagent_trigger, zero, 16)) == EINVAL);
  check("netagent_trigger: no such agent ENOENT", err(syscall(SYS_netagent_trigger, uuid, 16)) == ENOENT);

  unsigned len = 4, val;
  check("__nexus_get_opt: not a nexus ENODEV", err(syscall(SYS_nexus_get_opt, file, 1, &val, &len)) == ENODEV_);
  check("__channel_get_opt: not a channel ENODEV", err(syscall(SYS_channel_get_opt, file, 1, &val, &len)) == ENODEV_);
  check("__nexus_get_opt: no descriptor EBADF", err(syscall(SYS_nexus_get_opt, 999, 1, &val, &len)) == EBADF);
  struct { int fd; unsigned count, slide; } files[1] = {{file, 1, 0}};
  struct { unsigned long address, size, offset, slide_size, slide_start; unsigned max_prot, init_prot; } maps[1] = {{0}};
  check("shared_region_map_and_slide_2_np: no file", syscall(SYS_shared_region_map_and_slide_2_np, 0, files, 1, maps) == 0);
  check("shared_region_map_and_slide_2_np: over 256 files KERN_FAILURE",
        err(syscall(SYS_shared_region_map_and_slide_2_np, 257, files, 1, maps)) == 5);
  check("shared_region_map_and_slide_2_np: bad files EFAULT",
        err(syscall(SYS_shared_region_map_and_slide_2_np, 1, 8, 1, maps)) == EFAULT);
  files[0].count = 2;
  check("shared_region_map_and_slide_2_np: more mappings than given KERN_FAILURE",
        err(syscall(SYS_shared_region_map_and_slide_2_np, 1, files, 1, maps)) == 5);
  files[0].count = 1;
  check("shared_region_map_and_slide_2_np: a directory EINVAL",
        err(syscall(SYS_shared_region_map_and_slide_2_np, 1, files, 1, maps)) == EINVAL);
  files[0].fd = 999;
  check("shared_region_map_and_slide_2_np: no descriptor EBADF",
        err(syscall(SYS_shared_region_map_and_slide_2_np, 1, files, 1, maps)) == EBADF);
  files[0].fd = open("/usr/lib/dyld", O_RDONLY);
  check("shared_region_map_and_slide_2_np: mapped already EINVAL",
        err(syscall(SYS_shared_region_map_and_slide_2_np, 1, files, 1, maps)) == EINVAL);
  check("map_with_linking_np: no region EINVAL", err(syscall(SYS_map_with_linking_np, 0, 0, 0, 0)) == EINVAL);
  printf(failures ? "FAILED\n" : "done\n");
  return failures != 0;
}
