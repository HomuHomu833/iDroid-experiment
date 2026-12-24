// SPDX-License-Identifier: GPL-3.0-or-later

// fsctl and ffsctl: the requests XNU answers itself (bsd/vfs/vfs_syscalls.c fsctl_internal), those of
// a volume (bsd/sys/fsctl.h, hfs core/hfs_fsctl.h), and ENOTTY for one no file system knows. dmc's,
// which take an entitlement, are in fcntlentitled.c.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

extern int fsctl(const char* path, unsigned long request, void* data, unsigned options);
extern int __fcntl(int fd, int command, void* arg);
extern int ffsctl(int fd, unsigned long request, void* data, unsigned options);
enum { kUnknown = 0x40044afeu, kStatus = 0x40046818u, kGraft = 0xc0104a66u, kOnlyOpen = 0xc0044115u,
       kMounted = 0x40046812u, kLastChange = 0x40046813u, kTypeName = 0x8010410au, kDiskGet = 0x40384112u,
       kDiskSet = 0x80384113u, kExclaveDirs = 0xc010411bu };

static int bad;
static void check(const char* what, int ok) {
  printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}
static int fails(int err, int r) {
  if (r == -1 && errno == err) return 1;
  printf("  answer %d, errno %d\n", r, errno);
  return 0;
}

static void unknown(int fd) {
  uint32_t v = 7;
  check("a request no file system knows is ENOTTY",
        fails(ENOTTY, fsctl(".", kUnknown, &v, 0)) && fails(ENOTTY, ffsctl(fd, kUnknown, &v, 0)));
  check("and writes nothing", v == 7);
  check("of no path: ENOENT", fails(ENOENT, fsctl("nothing/here", kUnknown, &v, 0)));
  check("of no descriptor: EBADF", fails(EBADF, ffsctl(200, kUnknown, &v, 0)));
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  check("of a socket: EINVAL", fails(EINVAL, ffsctl(s, kUnknown, &v, 0)));
  close(s);
  check("of a device: ENOTTY", fails(ENOTTY, fsctl("/dev/null", kStatus, &v, 0)));
  check("what a request carries is read first", fails(EFAULT, ffsctl(fd, 0xc0044afe, (void*)8, 0)));
  check("fcntl's commands are EINVAL", fails(EINVAL, ffsctl(fd, 99, &v, 0)) && fails(EINVAL, ffsctl(fd, 51, &v, 0)));
  int64_t at = 0;
  check("so is FSIOC_FIOSEEKHOLE", fails(EINVAL, ffsctl(fd, 0xc0084110, &at, 0)));
}

static void only_open(int fd) {
  uint32_t v = 0;
  check("FSIOC_FD_ONLY_OPEN_ONCE of a path is EINVAL", fails(EINVAL, fsctl("file", kOnlyOpen, &v, 0)));
  int copy = dup(fd);
  check("a duplicate is no other open", ffsctl(fd, kOnlyOpen, &v, 0) == 0);
  close(copy);
  int other = open("file", O_RDONLY);
  check("another open is EBUSY", fails(EBUSY, ffsctl(fd, kOnlyOpen, &v, 0)));
  close(other);
  check("until it is closed", ffsctl(fd, kOnlyOpen, &v, 0) == 0);
}

static void volume(int fd) {
  uint32_t very_low = 0, low = 0, near_low = 0, desired = 0, v = ~0u;
  check("the limits of free space",
        fsctl(".", 0x4004681b, &very_low, 0) == 0 && ffsctl(fd, 0x4004681c, &low, 0) == 0 &&
            fsctl(".", 0x40044a12, &near_low, 0) == 0 && fsctl(".", 0x4004681d, &desired, 0) == 0);
  check("are in order", very_low && very_low < low && low < near_low && near_low < desired);
  v = low + 1;
  check("one is set", fsctl(".", 0x80046815, &v, 0) == 0 && fsctl(".", 0x4004681c, &v, 0) == 0 && v == low + 1);
  v = desired;
  check("but not past the next: EINVAL", fails(EINVAL, fsctl(".", 0x80046815, &v, 0)));
  v = low;
  fsctl(".", 0x80046815, &v, 0);
  struct statfs fs;
  statfs(".", &fs);
  check("the volume's status", ffsctl(fd, kStatus, &v, 0) == 0 && !!(v & 4) == (fs.f_bavail < low) &&
                                   !!(v & 0x200) == (fs.f_bavail < very_low));
  uint32_t same = ~v;
  check("which fcntl tells too", __fcntl(fd, (int)kStatus, &same) == 0 && same == v);
  check("and ioctl of a file does not", fails(ENOTTY, ioctl(fd, kStatus, &same)));
  struct timeval boot;
  size_t len = sizeof boot;
  sysctlbyname("kern.boottime", &boot, &len, NULL, 0);
  check("when it was mounted", fsctl(".", kMounted, &v, 0) == 0 && v == (uint32_t)boot.tv_sec);
  check("under its old name as well", fsctl(".", 0x40006812, &v, 0) == 0);
  check("and last changed before", fsctl(".", kLastChange, &v, 0) == 0 && v && v <= (uint32_t)boot.tv_sec);
  struct { uint16_t count, index; uint8_t in, pad[3]; void* buffer; } graft = {5, 5, 5, {0}, NULL};
  check("it has no graft", fsctl(".", kGraft, &graft, 0) == 0 && !graft.count && !graft.in);

  char name[16] = "msdos";
  if (geteuid()) {
    check("FSIOC_SET_FSTYPENAME_OVERRIDE as a user is EPERM", fails(EPERM, fsctl(".", kTypeName, name, 0)));
  } else {
    check("FSIOC_SET_FSTYPENAME_OVERRIDE",
          fsctl(".", kTypeName, name, 0) == 0 && statfs(".", &fs) == 0 && !strcmp(fs.f_fstypename, "msdos"));
    memset(name, 'x', sizeof name);
    check("a name without an end is EINVAL", fails(EINVAL, fsctl(".", kTypeName, name, 0)));
    memset(name, 0, sizeof name);
    check("and \"\" ends it",
          fsctl(".", kTypeName, name, 0) == 0 && statfs(".", &fs) == 0 && !strcmp(fs.f_fstypename, "apfs"));
  }
  uint64_t disk[7] = {1, 1, 1, 1, 1, 1, 1};
  check("DISK_CONDITIONER_IOC_GET: none", fsctl(".", kDiskGet, disk, 0) == 0 && !disk[0] && !disk[1]);
  check("DISK_CONDITIONER_IOC_SET is EPERM", fails(EPERM, fsctl(".", kDiskSet, disk, 0)));
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  char folder[] = "/tmp/fsctlXXXXXX";
  if (!mkdtemp(folder) || chdir(folder)) return 1;
  int fd = open("file", O_CREAT | O_RDWR, 0644);
  if (fd < 0) return 1;
  unknown(fd);
  only_open(fd);
  volume(fd);
  uint64_t dirs[2] = {0, 0};
  errno = 0;
  int r = fsctl("/", kExclaveDirs, dirs, 0);  // CONFIG_EXCLAVES is a Mac's
  check("exclaves' folders take an entitlement", r == -1 && (errno == EPERM || errno == ENOTTY));
  close(fd);
  unlink("file");
  chdir("/");
  rmdir(folder);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
