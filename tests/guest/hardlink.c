// SPDX-License-Identifier: GPL-3.0-or-later
// A second name of a file (link(2)), which Android denies apps: ikernel keeps it itself
// (kernel/path.h link_body). What shlock(1) does with its lock files, then each call that
// could show the second name as something other than the file.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static int failed;
static void check(const char* what, int ok) {
  printf("%s %s\n", what, ok ? "ok" : "FAIL");
  failed |= !ok;
}
static struct stat sa, sb;
static int same(const char* a, const char* b, int links) {
  return !lstat(a, &sa) && !lstat(b, &sb) && sa.st_ino == sb.st_ino && S_ISREG(sa.st_mode) && S_ISREG(sb.st_mode) &&
         sa.st_nlink == links && sb.st_nlink == links;
}
static int alone(const char* p) { return !lstat(p, &sa) && S_ISREG(sa.st_mode) && sa.st_nlink == 1; }
static int gone(const char* p) { return lstat(p, &sa) == -1 && errno == ENOENT; }
static void put(const char* p, const char* text) {
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  write(fd, text, strlen(text));
  close(fd);
}
static int holds(const char* p, const char* text) {
  char b[32] = {0};
  int fd = open(p, O_RDONLY | O_NOFOLLOW);
  if (fd < 0) return 0;
  long n = read(fd, b, sizeof b - 1);
  close(fd);
  return n == (long)strlen(text) && !strcmp(b, text);
}

int main(void) {
  char dir[] = "/tmp/hardlink.XXXXXX", buf[64], copy[64];
  const char* copied[] = {"c", "f", "g", "h", "s", "other"};
  if (!mkdtemp(dir) || chdir(dir)) { printf("no folder FAIL\nFAILED\n"); return 1; }

  snprintf(copy, sizeof copy, "%s.copy", dir);

  // shlock: a new lock, a held one, then a stale one broken.
  put("tmp", "101");
  check("link", !link("tmp", "lock"));
  check("both names are one file with 2 links", same("tmp", "lock", 2));
  put("other", "102");
  check("a held lock is EEXIST", link("other", "lock") == -1 && errno == EEXIST && alone("other"));
  check("removing the first name", !unlink("tmp") && gone("tmp") && alone("lock") && holds("lock", "101"));
  check("breaking a stale lock", !link("lock", "tmp2") && same("lock", "tmp2", 2) && !unlink("lock") && !unlink("tmp2") &&
                                     gone("lock") && gone("tmp2"));

  // One file behind both names.
  put("a", "one");
  check("a second link", !link("a", "b"));
  put("b", "two");
  check("a write through one is read through the other", holds("a", "two") && holds("b", "two"));
  check("chmod through the second", !chmod("b", 0600) && same("a", "b", 2) && (sa.st_mode & 07777) == 0600);
  check("chmod with the sticky bit", !chmod("a", 01640) && same("a", "b", 2) && (sb.st_mode & 07777) == 01640);
  check("chmod without it", !chmod("a", 0644) && same("a", "b", 2) && (sb.st_mode & 07777) == 0644);
  check("readlink is EINVAL", readlink("b", buf, sizeof buf) == -1 && errno == EINVAL);
  check("no attribute shows", listxattr("a", buf, sizeof buf, 0) == 0 && listxattr("b", buf, sizeof buf, 0) == 0);
  int fd = open("b", O_RDONLY);
  check("fstat", !fstat(fd, &sb) && sb.st_nlink == 2 && sb.st_ino == sa.st_ino);
  close(fd);

  int regular = 0, inodes = 0, others = 0;
  DIR* d = opendir(".");
  for (struct dirent* e; d && (e = readdir(d));) {
    if (e->d_name[0] == '.') continue;
    if (strcmp(e->d_name, "a") && strcmp(e->d_name, "b")) { others++; continue; }
    regular += e->d_type == DT_REG;
    inodes += e->d_ino == sa.st_ino;
  }
  if (d) closedir(d);
  check("readdir", regular == 2 && inodes == 2 && others == 1);

  struct attrlist al = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE, 0, 0, ATTR_FILE_LINKCOUNT, 0};
  static char bulk[4096];
  int dfd = open(".", O_RDONLY), entries = getattrlistbulk(dfd, &al, bulk, sizeof bulk, 0), good = 0, names = 0;
  close(dfd);
  char* p = bulk;
  for (int i = 0; i < entries; i++) {
    uint32_t len, type, links;
    attrreference_t name;
    memcpy(&len, p, 4);
    memcpy(&name, p + 24, sizeof name);
    memcpy(&type, p + 32, 4);
    memcpy(&links, p + 36, 4);
    const char* nm = p + 24 + name.attr_dataoffset;
    if (!strcmp(nm, "a") || !strcmp(nm, "b")) { names++; good += type == 1 /* VREG */ && links == 2; }
    p += len;
  }
  check("getattrlistbulk", entries == 3 && names == 2 && good == 2);

  // rename: of one name onto the other nothing, of either name both stay, onto one the other stays.
  check("rename onto the same file", !rename("a", "b") && same("a", "b", 2) && !rename("b", "a") && same("a", "b", 2));
  check("rename the first", !rename("a", "c") && gone("a") && same("c", "b", 2) && holds("b", "two"));
  check("rename the second", !rename("b", "e") && gone("b") && same("c", "e", 2) && holds("e", "two"));
  put("new", "new");
  check("replace the first", !rename("new", "c") && alone("c") && holds("c", "new") && alone("e") && holds("e", "two"));
  put("new", "newer");
  check("replace the second", !link("e", "f") && !rename("new", "f") && alone("f") && holds("f", "newer") && alone("e") &&
                                  holds("e", "two"));

  // A guest's own symbolic link stays one.
  check("a symbolic link", !symlink("e", "s") && !lstat("s", &sa) && S_ISLNK(sa.st_mode) && readlink("s", buf, sizeof buf) == 1);

  // A clone of the folder has a file under each name.
  check("clone the folder", !link("e", "h") && !clonefile(dir, copy, 0) && !chdir(copy) && alone("e") && alone("h") &&
                                holds("e", "two") && holds("h", "two") && !unlink("e") && holds("h", "two"));
  for (unsigned i = 0; i < 6; i++) unlink(copied[i]);
  check("the clone is empty", !chdir(dir) && !rmdir(copy) && !unlink("h"));

  // What is there already is said before that it could not be made there (mkdir -p relies on it).
  check("mkdir of a system folder is EEXIST", mkdir("/usr", 0755) == -1 && errno == EEXIST);
  check("mkfifo over one is EEXIST", mkfifo("/usr", 0644) == -1 && errno == EEXIST);
  check("clonefile onto one is EEXIST", clonefile("e", "/usr", 0) == -1 && errno == EEXIST);

  // Removing the folder's files leaves nothing behind.
  check("link before cleaning up", !link("e", "g"));
  const char* all[] = {"c", "e", "f", "g", "s", "other"};
  for (unsigned i = 0; i < sizeof all / sizeof *all; i++)
    if (unlink(all[i])) check(all[i], 0);
  chdir("/");
  check("the folder is empty", !rmdir(dir));
  printf(failed ? "FAILED\n" : "done\n");
  return failed;
}
