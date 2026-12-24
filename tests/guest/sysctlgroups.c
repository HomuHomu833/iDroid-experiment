// SPDX-License-Identifier: GPL-3.0-or-later

// Groups of sysctl names (XNU bsd/kern/kern_newsysctl.c): "sysctl kern.sysv" asks for the group's
// number and format, then for one variable after another (sysctl.next) while they are in the group.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

enum { kName = 1, kNext = 2, kFormat = 4, kNode = 1 };

static int bad;
static void check(const char* what, int ok) {
  printf("%-66s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

// {0, which, oid...}: 0 or errno.
static int ask(int which, const int* oid, size_t n, void* out, size_t* len) {
  int mib[CTL_MAXNAME + 2] = {0, which};
  memcpy(mib + 2, oid, n * sizeof(int));
  return sysctl(mib, (u_int)(n + 2), out, len, NULL, 0) == 0 ? 0 : errno;
}

static int number_of(const char* name, int* oid, size_t* n) {
  *n = CTL_MAXNAME;
  return sysctlnametomib(name, oid, n) == 0 ? 0 : errno;
}

// How many variables are under a group, walked as sysctl(8) does; -1 when one is wrong.
static int walk(const char* group, const char* wanted, int* found) {
  int oid[CTL_MAXNAME], at[CTL_MAXNAME];
  size_t n, atn;
  if (number_of(group, oid, &n)) return -1;
  memcpy(at, oid, sizeof at);
  atn = n;
  const size_t glen = strlen(group);
  int count = 0;
  *found = 0;
  for (; count < 5000; ++count) {
    int next[CTL_MAXNAME];
    size_t len = sizeof next;
    const int e = ask(kNext, at, atn, next, &len);
    if (e == ENOENT) return count;
    if (e) return -1;
    atn = len / sizeof(int);
    memcpy(at, next, len);
    if (atn < n || memcmp(at, oid, n * sizeof(int))) return count;
    char name[256] = "";
    len = sizeof name;
    if (ask(kName, at, atn, name, &len) || strncmp(name, group, glen) || name[glen] != '.') {
      printf("  under %s: \"%s\"\n", group, name);
      return -1;
    }
    int back[CTL_MAXNAME];
    size_t backn;
    if (number_of(name, back, &backn) || backn != atn || memcmp(back, at, len = atn * sizeof(int))) {
      printf("  %s: another number back\n", name);
      return -1;
    }
    char format[128];
    len = sizeof format;
    if (ask(kFormat, at, atn, format, &len) || (format[0] & CTLTYPE) == kNode) {
      printf("  %s: no format\n", name);
      return -1;
    }
    if (!strcmp(name, wanted)) *found = 1;
  }
  return -1;
}

static void group(const char* name, int first, int second, size_t parts, const char* wanted) {
  int oid[CTL_MAXNAME], found = 0;
  size_t n, len;
  char what[128], buf[256] = "";
  snprintf(what, sizeof what, "%s: the group's number", name);
  check(what, number_of(name, oid, &n) == 0 && n == parts && oid[0] == first && (parts < 2 || oid[1] == second));
  len = sizeof buf;
  int e = ask(kFormat, oid, n, buf, &len);
  unsigned kind;
  memcpy(&kind, buf, sizeof kind);
  snprintf(what, sizeof what, "%s: a node, format N", name);
  check(what, e == 0 && (kind & CTLTYPE) == kNode && !strcmp(buf + 4, "N") && len == 6);
  len = sizeof buf;
  e = ask(kName, oid, n, buf, &len);
  snprintf(what, sizeof what, "%s: its name from the number", name);
  check(what, e == 0 && !strcmp(buf, name));
  const int count = walk(name, wanted, &found);
  snprintf(what, sizeof what, "%s: its variables, %s one of them (%d)", name, wanted, count);
  check(what, count > 0 && found);
  len = sizeof buf;
  snprintf(what, sizeof what, "%s: has no value, by number or by name", name);
  int ok = sysctl(oid, (u_int)n, buf, &len, NULL, 0) == -1 && errno == ENOENT;
  len = sizeof buf;
  check(what, ok && sysctlbyname(name, buf, &len, NULL, 0) == -1 && errno == ENOENT);
}

int main(void) {
  const int mac = access("/System/Library/CoreServices/Finder.app", F_OK) == 0;
  int oid[CTL_MAXNAME + 2], next[CTL_MAXNAME], found;
  size_t n, len;
  char buf[256];

  group("kern", 1, 0, 1, "kern.ostype");
  group("hw", 6, 0, 1, "hw.ncpu");
  group("vm", 2, 0, 1, "vm.swapusage");
  group("vfs.generic", 3, 0, 2, "vfs.generic.vfsidlist");
  group("net.inet.tcp", 4, 2, 3, "net.inet.tcp.mssdflt");
  if (mac) {
    group("kern.sysv", 1, 42, 2, "kern.sysv.shmmax");
  } else {
    check("kern.sysv: the group is not on iOS", number_of("kern.sysv", oid, &n) == ENOENT);
  }

  check("a name with a dot at the end", number_of("vfs.generic.", oid, &n) == 0 && n == 2);
  check("part of a name is not a group", number_of("vfs.gen", next, &n) || n != 2 || next[1] != 0);

  // The classic numbers, which programs have built in.
  check("hw.ncpu is 6.3", number_of("hw.ncpu", oid, &n) == 0 && n == 2 && oid[0] == 6 && oid[1] == 3);
  check("net.inet.tcp.mssdflt is 4.2.6.3", number_of("net.inet.tcp.mssdflt", oid, &n) == 0 && n == 4 &&
                                              oid[0] == 4 && oid[1] == 2 && oid[2] == 6 && oid[3] == 3);
  check("net.link.generic.system.ifcount is 4.18.0.1.1",
        number_of("net.link.generic.system.ifcount", oid, &n) == 0 && n == 5 && oid[1] == 18 && oid[4] == 1);
  int links = 0;
  len = sizeof links;
  check("and has a value", sysctl(oid, 5, &links, &len, NULL, 0) == 0 && links > 0);

  // A variable with more numbers after it, and numbers with no name.
  const int past[] = {6, 3, 9};
  len = sizeof buf;
  check("the value past a variable: EISDIR", sysctl((int*)past, 3, buf, &len, NULL, 0) == -1 && errno == EISDIR);
  len = sizeof buf;
  check("the format past a variable: EISDIR", ask(kFormat, past, 3, buf, &len) == EISDIR);
  len = sizeof buf;
  check("the name past a variable: the number left", ask(kName, past, 3, buf, &len) == 0 && !strcmp(buf, "hw.ncpu.9"));
  const int none[] = {6, 9999};
  len = sizeof buf;
  check("no format for an unknown number", ask(kFormat, none, 2, buf, &len) == ENOENT);
  len = sizeof buf;
  check("the name of an unknown number: the number", ask(kName, none, 2, buf, &len) == 0 && !strcmp(buf, "hw.9999"));

  // sysctl.next's own answers.
  len = sizeof next;
  check("the first after hw: 6.1", ask(kNext, (int[]){6}, 1, next, &len) == 0 && len == 8 && next[0] == 6 && next[1] == 1);
  len = 4;
  check("a buffer too small: ENOMEM", ask(kNext, (int[]){6}, 1, next, &len) == ENOMEM);
  len = 0;
  check("no buffer: the size", ask(kNext, (int[]){6}, 1, NULL, &len) == 0 && len == 8);
  len = sizeof next;
  check("after the last: ENOENT", ask(kNext, (int[]){0x7fffffff}, 1, next, &len) == ENOENT);

  // sysctl -a: every variable there is, each once and in order.
  int at[CTL_MAXNAME] = {1}, all = 0, order = 1;
  size_t atn = 1;
  found = 0;
  for (; all < 20000; ++all) {
    len = sizeof next;
    if (ask(kNext, at, atn, next, &len)) break;
    const size_t nextn = len / sizeof(int), common = nextn < atn ? nextn : atn;
    size_t i = 0;
    while (i < common && next[i] == at[i]) ++i;
    order &= i == common ? nextn > atn : next[i] > at[i];
    memcpy(at, next, len);
    atn = nextn;
    len = sizeof buf;
    if (ask(kName, at, atn, buf, &len) == 0 && !strcmp(buf, "hw.memsize")) found = 1;
  }
  printf("  %d variables\n", all);
  check("every variable, in the order of the numbers", all > 300 && all < 20000 && order && found);

  printf("%s\n", bad ? "failed" : "done");
  return bad != 0;
}
