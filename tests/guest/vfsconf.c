// SPDX-License-Identifier: GPL-3.0-or-later

// getvfsbyname and getfsstat must agree about the guest's mounted filesystem types.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/sysctl.h>

int main(void) {
  struct statfs mounts[32];
  int count = getfsstat(mounts, sizeof mounts, MNT_NOWAIT);
  if (count <= 0 || (size_t)count > sizeof mounts / sizeof mounts[0]) return 1;
  const char* types[] = {"apfs", "devfs"};
  for (size_t i = 0; i < sizeof types / sizeof types[0]; ++i) {
    struct vfsconf info = {0};
    if (getvfsbyname(types[i], &info) || strcmp(info.vfc_name, types[i])) return 2;
    if (info.vfc_flags != (i == 0 ? MNT_LOCAL : MNT_MULTILABEL)) return 9;
    int seen = 0;
    for (int j = 0; j < count; ++j) {
      if (strcmp(mounts[j].f_fstypename, types[i])) continue;
      if (mounts[j].f_type != (unsigned)info.vfc_typenum) return 3;
      ++seen;
    }
    if (!seen || seen != info.vfc_refcount) return 4;
    printf("%s: type %d, %d mounts\n", info.vfc_name, info.vfc_typenum, seen);
  }

  struct vfsconf root = {0};
  if (getvfsbyname("apfs", &root)) return 5;
  int mib[] = {CTL_VFS, VFS_GENERIC, VFS_CONF, root.vfc_typenum};
  size_t size = 0;
  if (sysctl(mib, 4, NULL, &size, NULL, 0) || size != sizeof root) return 6;
  uint32_t prefix = 0xdeadbeef;
  size = sizeof prefix;
  if (sysctl(mib, 4, &prefix, &size, NULL, 0) != -1 || errno != ENOMEM ||
      size || prefix != 0xdeadbeef) return 7;
  if (getvfsbyname("idroid-unknownfs", &root) != -1 || errno != ENOENT) return 8;
  puts("done");
  return 0;
}
