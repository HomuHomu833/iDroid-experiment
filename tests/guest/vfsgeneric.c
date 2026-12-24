// SPDX-License-Identifier: GPL-3.0-or-later

// vfs.generic (XNU bsd/vfs/vfs_subr.c): the kernel's file systems, as lsvfs, df -t and getvfsbyname
// ask for them, and the mounted ones by their fsid, as umount and KernelEventAgent do.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

// bsd/sys/mount.h, for the names a public SDK leaves out.
struct conf {
  uint32_t reserved1;
  char name[15];
  int number, mounted, flags;
  uint32_t reserved2, reserved3;
};
struct idctl {
  int version;
  int32_t fsid[2];
  void* ptr;
  size_t len;
  uint32_t spare[12];
};
enum { kOldStatfs = 0x10001, kUnmount = 0x10002, kQuery = 0x10003, kStatfs64 = 0x1000b };

static int bad;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static int conf_of(int number, struct conf* c, size_t* len) {
  int mib[4] = {3, 0, 2, number};
  return sysctl(mib, 4, c, len, NULL, 0) == 0 ? 0 : errno;
}

// 0 or the errno of a ctlbyfsid command.
static int ctl(int command, const int32_t* fsid, void* arg, size_t arg_len, void* out, size_t* len) {
  int mib[8];
  size_t n = 7;
  if (sysctlnametomib("vfs.generic.ctlbyfsid", mib, &n) != 0) return errno;
  mib[n] = command;
  struct idctl c = {.version = 1, .fsid = {fsid[0], fsid[1]}, .ptr = arg, .len = arg_len};
  return sysctl(mib, (unsigned)n + 1, out, len, &c, sizeof c) == 0 ? 0 : errno;
}

static int hang(int32_t pid) {
  int v = -1;
  size_t len = sizeof v;
  return sysctlbyname("vfs.generic.noremotehang", &v, &len, &pid, sizeof pid) == 0 ? v : -errno;
}
static int set_hang(int32_t pid) {
  return sysctlbyname("vfs.generic.noremotehang", NULL, NULL, &pid, sizeof pid) == 0 ? 0 : errno;
}

int main(void) {
  int unused;
  size_t len = sizeof unused;
  const int mac = sysctlbyname("kern.hibernatecount", &unused, &len, NULL, 0) == 0;

  static struct statfs mounts[32];
  const int count = getfsstat(mounts, sizeof mounts, MNT_NOWAIT);
  int apfs = 0, devfs = 0, volume = -1;
  for (int i = 0; i < count; i++) {
    apfs += !strcmp(mounts[i].f_fstypename, "apfs");
    devfs += !strcmp(mounts[i].f_fstypename, "devfs");
    if (volume < 0 && !strcmp(mounts[i].f_fstypename, "apfs") && strcmp(mounts[i].f_mntonname, "/")) volume = i;
  }

  // As getvfsbyname walks them.
  int max = 0;
  len = sizeof max;
  int mib[4] = {3, 0, 1};
  check("maxtypenum by number", sysctl(mib, 3, &max, &len, NULL, 0) == 0 && len == 4 && max > 1);
  len = sizeof max;
  check("... and by name", sysctlbyname("vfs.generic.maxtypenum", &max, &len, NULL, 0) == 0 && max == 27);
  char names[128] = "";
  int others = 0, right = 1;
  for (int i = 0; i < max; i++) {
    struct conf c;
    len = sizeof c;
    const int e = conf_of(i, &c, &len);
    if (e) {
      others += e != ENOTSUP;
      continue;
    }
    snprintf(names + strlen(names), sizeof names - strlen(names), "%s ", c.name);
    right &= len == 40 && c.number == i;
    if (!strcmp(c.name, "apfs")) right &= c.mounted == apfs && c.flags == MNT_LOCAL;
    if (!strcmp(c.name, "devfs")) right &= c.mounted == devfs;
  }
  printf("file systems: %s\n", names);
  check("the kernel's own file systems", !strcmp(names, mac ? "devfs nullfs apfs " : "devfs routefs bindfs apfs "));
  check("... each with its number and mounts, the gaps ENOTSUP", right && !others);
  struct conf c;
  len = 39;
  check("conf with too little room is ENOMEM", conf_of(19, &c, &len) == ENOMEM && len == 0);
  mib[2] = 2;
  len = sizeof c;
  check("conf without a number is EISDIR", sysctl(mib, 3, &c, &len, NULL, 0) == -1 && errno == EISDIR);
  int longer[5] = {3, 0, 2, 19, 1};
  check("... with two, ENOTDIR", sysctl(longer, 5, &c, &len, NULL, 0) == -1 && errno == ENOTDIR);

  static int32_t ids[32][2];
  len = 0;
  check("vfsidlist says how long it is",
        sysctlbyname("vfs.generic.vfsidlist", NULL, &len, NULL, 0) == 0 && len == (size_t)count * 8);
  len = sizeof ids;
  int same = sysctlbyname("vfs.generic.vfsidlist", ids, &len, NULL, 0) == 0 && len == (size_t)count * 8;
  for (int i = 0; same && i < count; i++) same = !memcmp(ids[i], &mounts[i].f_fsid, 8);
  check("... and lists the mounts' fsids", same);
  len = 8;
  check("... all or none", sysctlbyname("vfs.generic.vfsidlist", ids, &len, NULL, 0) == -1 && errno == ENOMEM && !len);
  check("... read only", sysctlbyname("vfs.generic.vfsidlist", NULL, NULL, &max, 4) == -1 && errno == EPERM);

  int32_t id[2], root[2], none[2] = {0x7777, 26};
  memcpy(id, &mounts[volume].f_fsid, 8);
  memcpy(root, &mounts[0].f_fsid, 8);
  static struct statfs got;
  uint8_t old[336];
  if (geteuid() == 0) {
    int flags = MNT_NOWAIT;
    len = sizeof got;
    check("statfs64 by fsid", ctl(kStatfs64, id, &flags, sizeof flags, &got, &len) == 0 && len == sizeof got &&
                                  !strcmp(got.f_mntonname, mounts[volume].f_mntonname) &&
                                  got.f_blocks == mounts[volume].f_blocks && !memcmp(&got.f_fsid, id, 8));
    len = sizeof old;
    check("the old statfs by fsid", ctl(kOldStatfs, id, NULL, 0, old, &len) == 0 && len == sizeof old);
    len = sizeof got - 1;
    check("too little room is ENOMEM", ctl(kStatfs64, id, NULL, 0, &got, &len) == ENOMEM);
    len = sizeof got;
    check("flags cut short are EINVAL", ctl(kStatfs64, id, &flags, 2, &got, &len) == EINVAL);
    check("flags that cannot be read are EFAULT", ctl(kStatfs64, id, (void*)8, 4, &got, &len) == EFAULT);
    uint32_t query[32] = {1};
    len = sizeof query;
    check("a query finds nothing wrong", ctl(kQuery, id, NULL, 0, query, &len) == 0 && len == 128 && !query[0]);
    len = sizeof got;
    check("no such fsid is ENOENT", ctl(kStatfs64, none, NULL, 0, &got, &len) == ENOENT);
    check("... nor by this way the root volume", ctl(kStatfs64, root, NULL, 0, &got, &len) == ENOENT);
    check("a command it does not know is ENOTSUP", ctl(0x10004, id, NULL, 0, NULL, NULL) == ENOTSUP);
    int by[8];
    size_t n = 7;
    sysctlnametomib("vfs.generic.ctlbyfsid", by, &n);
    by[n] = kStatfs64;
    struct idctl wrong = {.version = 2, .fsid = {id[0], id[1]}};
    check("another version is EINVAL", sysctl(by, (unsigned)n + 1, NULL, NULL, &wrong, sizeof wrong) == -1 && errno == EINVAL);
    check("... and no request at all", sysctl(by, (unsigned)n + 1, &got, &len, NULL, 0) == -1 && errno == EINVAL);
  }

  // noremotehang: a pid sets it, minus the pid takes it back, and either reads it when asked to.
  const int me = getpid();
  check("noremotehang is off at first", hang(me) == 0);
  check("... set, and another process sees it", set_hang(me) == 0 && hang(me) == 1);
  if (fork() == 0) _exit(hang(me) == 1 && hang(getpid()) == 0 ? 0 : 1);
  int st = 1;
  wait(&st);
  check("... which has not got it itself", st == 0);
  check("... and taken back", set_hang(-me) == 0 && hang(me) == 0);
  check("no such process is ESRCH", hang(0x7ffffff0) == -ESRCH);
  len = 4;
  check("without a pid it is EINVAL", sysctlbyname("vfs.generic.noremotehang", &max, &len, NULL, 0) == -1 && errno == EINVAL);
  if (geteuid() == 0) {
    pid_t child = fork();
    if (child == 0) {
      seteuid(501);
      len = sizeof got;
      _exit(set_hang(me) == EPERM && ctl(kStatfs64, id, NULL, 0, &got, &len) == EPERM ? 0 : 1);
    }
    waitpid(child, &st, 0);
    check("another user may set neither, nor go by fsid", st == 0);
  }

  if (bad) return printf("%d failed\n", bad), 1;
  printf("done\n");
  return 0;
}
