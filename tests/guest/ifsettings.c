// SPDX-License-Identifier: GPL-3.0-or-later

// What ifconfig and configd change of an interface (XNU bsd/net/if.c ifioctl, ifioctl_ifreq): what
// was set is read back, by another process too, and what XNU refuses is refused with its error.
// The numbers are of bsd/sys/sockio.h and sockio_private.h.
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad, s;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static union {
  char name[16];
  uint8_t bytes[256];
  int32_t words[64];
  uint64_t longs[32];
} r;

enum { kSet = 0x80206900, kBoth = (int)0xc0206900 };  // _IOW and _IOWR with a struct ifreq
static int ask(const char* name, unsigned request) {
  memset(r.name, 0, sizeof r.name);
  strcpy(r.name, name);
  return ioctl(s, (unsigned long)request, &r) ? errno : 0;
}
static int set(const char* name, unsigned request, int value) {
  memset(&r, 0, sizeof r);
  r.words[4] = value;
  return ask(name, request);
}
static int get(const char* name, int number) {
  memset(&r, 0, sizeof r);
  const int error = ask(name, (unsigned)kBoth | (unsigned)number);
  return error ? -error : r.words[4];
}
// `number` reads what `request` set
static int kept(const char* name, unsigned request, int number, int value) {
  return !set(name, request, value) && get(name, number) == value;
}

static void events(void) {
  const uint32_t filter[3] = {1, 1, 2};  // Apple's, KEV_NETWORK_CLASS, KEV_DL_SUBCLASS
  uint32_t message[64] = {0};
  const int listener = socket(32, SOCK_RAW, 1);  // PF_SYSTEM, SYSPROTO_EVENT
  if (listener < 0 || ioctl(listener, 0x800c6502ul, filter)) {
    check("an event socket", 0);
    return;
  }
  const pid_t child = fork();
  if (!child) _exit(set("lo0", (unsigned)kSet | 24, 7));
  int status = -1;
  waitpid(child, &status, 0);
  struct pollfd p = {listener, POLLIN, 0};
  const long n = poll(&p, 1, 5000) == 1 ? recv(listener, message, sizeof message, 0) : -1;
  check("another process's metric is an event", !status && n == 48 && message[5] == 2 && message[6] == 1 &&
                                                    !message[7] && !strcmp((char*)&message[8], "lo"));
  check("  and seen here", get("lo0", 23) == 7);
  close(listener);
}

int main(void) {
  static const char* const names[] = {"lo0", "en0"};
  // Pairs that are on or off, the request that sets one and the number that reads it
  static const unsigned toggles[][2] = {
      {(unsigned)kBoth | 163, 162}, {(unsigned)kBoth | 181, 183}, {(unsigned)kBoth | 208, 207}, {(unsigned)kBoth | 205, 204},
      {(unsigned)kBoth | 219, 218}, {(unsigned)kBoth | 215, 216}, {(unsigned)kBoth | 203, 202}, {(unsigned)kBoth | 221, 222},
      {(unsigned)kBoth | 171, 172}, {kSet | 95, 95}, {kSet | 96, 96}, {kSet | 97, 97}, {kSet | 226, 226}};
  s = socket(AF_INET, SOCK_DGRAM, 0);
  for (int n = 0; n < 2; ++n) {
    const char* name = names[n];
    puts(name);
    int wrong = 0;
    for (unsigned i = 0; i < sizeof toggles / sizeof *toggles; ++i)
      if (!kept(name, toggles[i][0], (int)toggles[i][1], 1) || !kept(name, toggles[i][0], (int)toggles[i][1], 0)) {
        printf("  SIOC number %u\n", toggles[i][1]);
        ++wrong;
      }
    check("settings turned on and off", !wrong);
    set(name, (unsigned)kBoth | 205, 1);
    set(name, (unsigned)kBoth | 163, 1);
    check("  are the extended flags", get(name, 206) == 0x200 && get(name, 142) == 0x800000);
    check("time stamps on and off", !set(name, (unsigned)kBoth | 184, 0) && get(name, 186) == 1 &&
                                        !set(name, (unsigned)kBoth | 185, 0) && !get(name, 186));
    check("metric", kept(name, kSet | 24, 23, 5));
    check("low Internet, up and down", kept(name, (unsigned)kBoth | 191, 192, 2) && kept(name, (unsigned)kBoth | 191, 192, 3));
    check("MTU", kept(name, kSet | 52, 51, 1400));
    check("  not under 72 or over the interface's", set(name, kSet | 52, 71) == EINVAL &&
                                                        set(name, kSet | 52, n ? 1501 : 65536) == EINVAL && get(name, 51) == 1400);
    check("L4S", kept(name, kSet | 228, 228, 2) && set(name, kSet | 228, 3) == EINVAL);
    check("QoS marking mode", kept(name, (unsigned)kBoth | 180, 182, 2) && set(name, (unsigned)kBoth | 180, 3) == EINVAL);
    check("link quality, to its threshold", !set(name, (unsigned)kBoth | 214, 45) && get(name, 138) == 50 &&
                                                set(name, (unsigned)kBoth | 214, 101) == EINVAL);
    check("interface state", !set(name, (unsigned)kBoth | 169, 0x01050006) && get(name, 170) == 0x010a0006 &&
                                 set(name, (unsigned)kBoth | 169, 1) == ENOTSUP);

    const int flags = get(name, 17);
    check("flags: debug", !set(name, kSet | 16, flags | 4) && get(name, 17) == (flags | 4));
    check("  not those of the link", !set(name, kSet | 16, 1) && (get(name, 17) & 0x8052) == (flags & 0x8052));
    check("  down", !set(name, kSet | 16, flags & ~1) && !(get(name, 17) & 1));
    check("  and up again", !set(name, kSet | 16, flags) && get(name, 17) == flags);

    check("throttling, but not lo0", n ? !set(name, 0xc0146994, 1) && !ask(name, 0xc0146995) && r.words[4] == 1 &&
                                             get(name, 140) == 1 && set(name, 0xc0146994, 2) == EINVAL
                                       : set(name, 0xc0146994, 1) == ENXIO && get(name, 140) == -ENXIO);
    memset(&r, 0, sizeof r);
    r.words[4] = 7;
    r.words[5] = 0x10001;
    const int logged = !ask(name, (unsigned)kBoth | 155) && get(name, 156) == 7 && r.words[5] == 1;
    check("log level", logged && set(name, (unsigned)kBoth | 155, 7) == EINVAL);

    memset(&r, 0, sizeof r);
    r.words[4] = 5;
    memcpy(r.bytes + 20, "hello", 5);
    const int described = !ask(name, 0xc094698f);
    memset(&r, 0xff, sizeof r);
    check("description", described && !ask(name, 0xc0946990) && r.words[4] == 5 && !memcmp(r.bytes + 20, "hello\0\0", 7));
    r.words[4] = 129;
    check("  of 128 bytes at most", ask(name, 0xc094698f) == EINVAL);

    memset(&r, 0, sizeof r);
    r.bytes[16] = AF_INET6;
    r.bytes[17] = 20;
    memset(r.bytes + 20, 9, 20);
    const int signed_ = !ask(name, 0xc02869ae);
    memset(r.bytes + 17, 0, 23);
    check("network signature", signed_ && !ask(name, 0xc02869af) && r.bytes[17] == 20 && r.bytes[39] == 9);
    memset(r.bytes + 16, 0, 24);
    r.bytes[16] = AF_INET;
    check("  of that family", ask(name, 0xc02869af) == ENOENT);

    memset(&r, 0, sizeof r);
    r.bytes[17] = 0x64;
    r.words[8] = 12;
    const int prefix = !ask(name, 0xc06069c2);
    memset(&r, 0, sizeof r);
    check("NAT64 prefix", prefix && !ask(name, 0xc06069c1) && r.bytes[17] == 0x64 && r.words[8] == 12);
    r.words[8] = 9;
    check("  of a length it can have", ask(name, 0xc06069c2) == EINVAL);

    check("a development kernel's settings", set(name, kSet | 177, 0) == EINVAL && set(name, kSet | 225, 1) == EINVAL &&
                                                 set(name, (unsigned)kBoth | 187, 1) == EOPNOTSUPP &&
                                                 set(name, (unsigned)kBoth | 200, 1) == EOPNOTSUPP);
    check("no capability to turn on, no VLAN or address of a link", set(name, kSet | 90, 1) == EINVAL &&
                                                                        set(name, kSet | 126, 0) == EOPNOTSUPP &&
                                                                        set(name, kSet | 60, 0) == EOPNOTSUPP);
    check("management: an entitled program's", set(name, (unsigned)kBoth | 92, 1) == EPERM);
    check("router mode, but not lo0", n ? kept(name, (unsigned)kBoth | 141, 209, 1) : set(name, (unsigned)kBoth | 141, 1) == ENODEV);
    check("medium: any, but not lo0's", set(name, (unsigned)kBoth | 55, 0x20) == (n ? 0 : EOPNOTSUPP));
    check("link address", n ? get(name, 158) != -1 && r.bytes[16] == 6 && r.bytes[17] == 18 : get(name, 158) == -EADDRNOTAVAIL);
  }

  uint32_t order[3] = {4, 1, 4};
  struct { uint32_t count, reserved; uint64_t list; } o = {2, 0, (uint64_t)order};
  check("order of the interfaces", !ioctl(s, 0xc01069b2ul, &o));
  o.count = 3;
  check("  names none twice", ioctl(s, 0xc01069b2ul, &o) && errno == EINVAL);
  order[2] = 5;
  check("  or one there is not", ioctl(s, 0xc01069b2ul, &o) && errno == EINVAL);
  struct { int32_t total, count; uint64_t list; } cloners = {9, 0, 0};
  check("the kinds of interface that can be made", !ioctl(s, 0xc0106981ul, &cloners) && cloners.total >= 0 && cloners.total != 9);
  check("  not one of another name", set("nothing0", (unsigned)kBoth | 120, 0) == EINVAL && set("nothing0", kSet | 121, 0) == EINVAL);
  events();

  seteuid(501);
  int wrong = 0;
  for (unsigned i = 0; i < sizeof toggles / sizeof *toggles; ++i)
    wrong += set("en0", toggles[i][0], 1) != (toggles[i][1] == 202 ? 0 : EPERM);
  check("mobile changes none, but for packet logs", !wrong);
  check("  nor flags, MTU, metric, description or order",
        set("en0", kSet | 16, 0) == EPERM && set("en0", kSet | 52, 1300) == EPERM && set("en0", kSet | 24, 1) == EPERM &&
            set("en0", 0xc094698f, 0) == EPERM && ioctl(s, 0xc01069b2ul, &o) && errno == EPERM);
  check("  and makes no interface", set("nothing0", (unsigned)kBoth | 120, 0) == EPERM);

  printf("ifsettings: %d failed\n", bad);
  if (!bad) puts("done");
  return bad != 0;
}
