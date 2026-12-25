// SPDX-License-Identifier: GPL-3.0-or-later

// kern.clockrate (CTL_KERN, KERN_CLOCKRATE) answers with a struct clockinfo: by number, as
// the callers that were written for BSD ask, and by name; its length when only that is
// asked; and what sysctl(8) reads of it, an opaque value of the format "S,clockinfo".
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>

static int failed;
#define CHECK(what, cond) \
  do { \
    if (!(cond)) { printf("FAIL %s (line %d, errno %d)\n", what, __LINE__, errno); failed = 1; } \
  } while (0)

static int as_xnu(const struct clockinfo* c) {
  return c->hz == 100 && c->tick == 10000 && c->tickadj == 0 && c->stathz == 100 && c->profhz == 100;
}

int main(void) {
  int mib[2] = {CTL_KERN, KERN_CLOCKRATE};
  struct clockinfo c;
  size_t len = sizeof c;

  memset(&c, 0xff, sizeof c);
  errno = 0;
  CHECK("by number", sysctl(mib, 2, &c, &len, NULL, 0) == 0);
  CHECK("by number: its length", len == sizeof c && len == 20);
  CHECK("by number: 100 a second, a tick of 10000 microseconds", as_xnu(&c));

  len = 0;
  errno = 0;
  CHECK("the length alone", sysctl(mib, 2, NULL, &len, NULL, 0) == 0 && len == sizeof c);

  memset(&c, 0xff, sizeof c);
  len = sizeof c;
  errno = 0;
  CHECK("by name", sysctlbyname("kern.clockrate", &c, &len, NULL, 0) == 0);
  CHECK("by name: the same answer", len == sizeof c && as_xnu(&c));

  int found[8];
  size_t count = 8;
  errno = 0;
  CHECK("the name's number", sysctlnametomib("kern.clockrate", found, &count) == 0);
  CHECK("the name's number is CTL_KERN, KERN_CLOCKRATE", count == 2 && found[0] == CTL_KERN && found[1] == KERN_CLOCKRATE);

  struct clockinfo small_buf[2];
  memset(small_buf, 0xff, sizeof small_buf);
  len = sizeof c - 4;
  errno = 0;
  CHECK("a buffer too small for it", sysctl(mib, 2, small_buf, &len, NULL, 0) == -1 && errno == ENOMEM);

  // sysctl.oidfmt (0.4): the kind, then the format.
  int fmt[4] = {0, 4, CTL_KERN, KERN_CLOCKRATE};
  struct { unsigned kind; char format[60]; } how;
  memset(&how, 0, sizeof how);
  len = sizeof how;
  errno = 0;
  CHECK("its format", sysctl(fmt, 4, &how, &len, NULL, 0) == 0);
  CHECK("its format: an opaque value", (how.kind & 0xf) == 5);
  CHECK("its format: S,clockinfo", strcmp(how.format, "S,clockinfo") == 0);

  if (failed) return 1;
  puts("done");
  return 0;
}
