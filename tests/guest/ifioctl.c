// SPDX-License-Identifier: GPL-3.0-or-later

// What ifconfig and configd ask of an interface (XNU bsd/net/if.c ifioctl, ifioctl_ifreq):
// settings a new interface has, and the errors of those that lo0 and en0 lack.
// The numbers are of bsd/sys/sockio.h and sockio_private.h.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

static int bad, s;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static union {
  char name[16];
  uint8_t bytes[1024];
  uint32_t words[256];
  uint64_t longs[128];
} r;

// The request of `size` bytes with the interface's name and 0xff after it: 0, or its error.
static int ask(const char* name, int number, int size) {
  memset(&r, 0xff, sizeof r);
  memset(r.name, 0, sizeof r.name);
  strcpy(r.name, name);
  return ioctl(s, 0xc0000000ul | (unsigned long)size << 16 | 'i' << 8 | (unsigned long)number, &r) ? errno : 0;
}

int main(void) {
  static const int zero[] = {23,  53,  93,  95,  96,  97,  136, 157, 162, 182, 183, 186, 192,
                             199, 202, 204, 207, 209, 216, 218, 224, 225, 226, 228};
  static const int absent[] = {58, 63, 64, 71, 127};
  static const char* const names[] = {"lo0", "en0"};
  s = socket(AF_INET, SOCK_DGRAM, 0);
  for (int n = 0; n < 2; ++n) {
    const char* name = names[n];
    puts(name);
    int wrong = 0;
    for (unsigned i = 0; i < sizeof zero / sizeof *zero; ++i)
      if (ask(name, zero[i], 32) || r.words[4] || r.words[5] != 0xffffffffu) {
        printf("  SIOC number %d: %#x\n", zero[i], r.words[4]);
        ++wrong;
      }
    check("the settings a new interface has: 0, and nothing after", !wrong);
    wrong = 0;
    for (unsigned i = 0; i < sizeof absent / sizeof *absent; ++i) wrong += ask(name, absent[i], 32) != EOPNOTSUPP;
    check("no tunnel address, VLAN, bond or generic request", !wrong && ask(name, 61, 817) == EOPNOTSUPP);
    check("no extended flags: eight bytes", !ask(name, 206, 32) && !r.longs[2]);
    check("no start delay", !ask(name, 164, 32) && !r.longs[2]);
    check("no log level", !ask(name, 156, 32) && !r.longs[2] && !r.longs[3]);
    check("no direct link: one byte", !ask(name, 222, 32) && !r.bytes[16] && r.bytes[17] == 0xff);
    check("no description", !ask(name, 144, 148) && !r.words[4] && !r.bytes[20] && !r.bytes[147] && r.bytes[148] == 0xff);
    check("no throttling, and lo0 cannot", n ? !ask(name, 149, 20) && !r.words[4] : ask(name, 149, 20) == ENXIO);
    check("no network agents", !ask(name, 167, 32) && !r.words[4]);
    check("no NAT64 prefix or CLAT46 address", ask(name, 193, 96) == ENOENT && ask(name, 201, 36) == ENOENT);
    const int quality = ask(name, 138, 32) ? 0 : (int)r.words[4];
    check("the state tells the link quality", !ask(name, 170, 32) && r.bytes[16] == (n ? 2 : 0) && !r.bytes[17] &&
                                                  (int8_t)r.bytes[18] == quality && !r.bytes[19]);
  }

  uint32_t list[3] = {9, 9, 9};
  const unsigned long protocols = 0xc02069c4;
  memset(&r, 0, sizeof r);
  strcpy(r.name, "en0");
  check("two protocols without a list", !ioctl(s, protocols, &r) && r.words[4] == 2);
  r.words[4] = 1;
  r.longs[3] = (uint64_t)list;
  check("a short list", !ioctl(s, protocols, &r) && r.words[4] == 1 && list[0] == PF_INET && list[1] == 9);
  r.words[4] = 3;
  check("a long one", !ioctl(s, protocols, &r) && r.words[4] == 2 && list[1] == PF_INET6 && list[2] == 9);
  r.words[5] = 1;
  check("the reserved word must be 0", ioctl(s, protocols, &r) && errno == EINVAL);

  memset(&r, 0, sizeof r);
  strcpy(r.name, "en0");
  r.bytes[16] = AF_INET;
  check("no network signature", ioctl(s, 0xc02869af, &r) && errno == ENOENT);
  r.bytes[16] = AF_UNIX;
  check("  which is of IPv4 or IPv6", ioctl(s, 0xc02869af, &r) && errno == EINVAL);
  check("connectivity probes: root's to know", ask("en0", 172, 32) == (geteuid() ? EPERM : 0));
  seteuid(501);
  check("  not mobile's", ask("en0", 172, 32) == EPERM);
  check("settings are root's to change", ask("en0", 161, 32) == EPERM && ask("lo0", 221, 32) == EPERM);
  memset(&r, 0, sizeof r);
  strcpy(r.name, "en0");
  r.words[4] = 1400;
  check("  the MTU too", ioctl(s, 0x80206934, &r) && errno == EPERM);  // SIOCSIFMTU
  check("a request no interface knows", ask("en0", 250, 32) == EOPNOTSUPP);
  check("no such interface", ask("en7", 23, 32) == ENXIO);

  printf("ifioctl: %d failed\n", bad);
  if (!bad) puts("done");
  return bad != 0;
}
