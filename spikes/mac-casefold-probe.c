// SPDX-License-Identifier: GPL-3.0-or-later
// xcrun -sdk macosx clang -arch arm64 spikes/mac-casefold-probe.c -o casefold-probe
// Supply a normal directory followed by the --casefold-volume directory and
// optionally files below it (including a spelling with the wrong case).
#include <fcntl.h>
#include <stdio.h>
#include <sys/attr.h>
#include <unistd.h>

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  unsigned fsid[2] = {0};
  for (int i = 1; i < argc; ++i) {
    const char* path = argv[i];
    const int sensitive = i == 1;
    const int fd = open(path, O_RDONLY);
    struct attrlist vol = {.bitmapcount = ATTR_BIT_MAP_COUNT,
                           .volattr = ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES};
    struct attrlist common = {.bitmapcount = ATTR_BIT_MAP_COUNT, .commonattr = ATTR_CMN_FSID};
    unsigned id[3], a[9], b[9];  // length followed by fsid_t or vol_capabilities_attr_t
    const unsigned mask = VOL_CAP_FMT_CASE_SENSITIVE | VOL_CAP_FMT_CASE_PRESERVING;
    const unsigned expected = VOL_CAP_FMT_CASE_PRESERVING | (sensitive ? VOL_CAP_FMT_CASE_SENSITIVE : 0);
    if (fd < 0 || pathconf(path, _PC_CASE_SENSITIVE) != sensitive ||
        fpathconf(fd, _PC_CASE_SENSITIVE) != sensitive || pathconf(path, _PC_CASE_PRESERVING) != 1 ||
        getattrlist(path, &vol, a, sizeof a, 0) || fgetattrlist(fd, &vol, b, sizeof b, 0) ||
        a[0] != sizeof a || b[0] != sizeof b || (a[1] & mask) != expected || (b[1] & mask) != expected ||
        getattrlist(path, &common, id, sizeof id, 0) || id[0] != sizeof id) {
      printf("FAIL %s\n", path);
      return 1;
    }
    close(fd);
    if (i <= 2) fsid[i - 1] = id[1];
    printf("%s fsid=%x sensitive=%d\n", path, id[1], sensitive);
    if (i >= 2 && (id[1] == fsid[0] || id[1] != fsid[1])) return 1;
  }
  return 0;
}
