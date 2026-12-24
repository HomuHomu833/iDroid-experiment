// SPDX-License-Identifier: GPL-3.0-or-later

// The packet capture devices (XNU bsd/net/bpf.c, bsd/net/bpf_filter.c): their settings, filters and
// buffers, and the packets of this process's own traffic. The numbers are of bsd/net/bpf.h.
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-62s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

enum { NONE = 0x20000000, GET = 0x40000000, SET = 0x80000000u, BOTH = 0xc0000000u };
#define B(way, number, size) ((unsigned long)((uint32_t)(way) | (uint32_t)(size) << 16 | 'B' << 8 | (number)))
struct insn { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct program { uint32_t count; struct insn* at; };
struct setup { uint8_t uuid[16]; char name[16]; };

static uint32_t buffer[16384];
static uint8_t* const got = (uint8_t*)buffer;
static int size = 4096;

static int answer(int fd, unsigned long request, void* arg) { return ioctl(fd, request, arg) ? errno : 0; }
static int set(int fd, int number, uint32_t value) { return answer(fd, B(SET, number, 4), &value); }
static int get(int fd, int number) {
  uint32_t value = 0xdead;
  return answer(fd, B(GET, number, 4), &value) ? -1 : (int)value;
}
static int on(int fd, const char* name) {
  char request[32] = {0};
  strncpy(request, name, 15);
  return answer(fd, B(SET, 108, 32), request);
}
static int filter(int fd, struct insn* at, uint32_t count) {
  struct program p = {count, at};
  return answer(fd, B(SET, 103, 16), &p);
}
static int waiting(int fd) {
  fd_set set;
  struct timeval none = {0, 0};
  FD_ZERO(&set);
  FD_SET(fd, &set);
  return select(fd + 1, &set, NULL, NULL, &none);
}
static int limit(int fd, long seconds, int micros) {
  struct timeval t = {seconds, micros};
  return answer(fd, B(SET, 109, 16), &t);
}
static uint32_t u32(const uint8_t* p) { return (uint32_t)(p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]); }
static uint32_t u16(const uint8_t* p) { return (uint32_t)(p[0] << 8 | p[1]); }
static uint32_t host32(const uint8_t* p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint32_t host16(const uint8_t* p) { uint16_t v; memcpy(&v, p, 2); return v; }

static uint32_t sum(const uint8_t* p, uint32_t n, uint32_t v) {
  for (; n > 1; n -= 2, p += 2) v += u16(p);
  if (n) v += (uint32_t)*p << 8;
  while (v >> 16) v = (v & 0xffff) + (v >> 16);
  return v;
}
// Whether both checksums of an IPv4 packet are right
static int sums(const uint8_t* ip) {
  const uint32_t n = u16(ip + 2) - 20;
  return sum(ip, 20, 0) == 0xffff && sum(ip + 20, n, sum(ip + 12, 8, ip[9] + n)) == 0xffff;
}

static int udp(struct sockaddr_in* at) {
  const int fd = socket(AF_INET, SOCK_DGRAM, 0);
  socklen_t n = sizeof *at;
  memset(at, 0, sizeof *at);
  at->sin_len = sizeof *at;
  at->sin_family = AF_INET;
  at->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  bind(fd, (struct sockaddr*)at, sizeof *at);
  getsockname(fd, (struct sockaddr*)at, &n);
  return fd;
}

static void settings(void) {
  struct stat st;
  const int fd = open("/dev/bpf0", O_RDWR), other = open("/dev/bpf1", O_RDWR);
  check("a device opens", fd >= 0 && other >= 0);
  check("one that is open is busy", open("/dev/bpf0", O_RDWR) < 0 && errno == EBUSY);
  check("one far past the last is not there", open("/dev/bpf200", O_RDWR) < 0 && errno == ENOENT);
  check("it is a character device of root's", !fstat(fd, &st) && st.st_mode == (S_IFCHR | 0600) && !st.st_uid &&
                                                  (uint32_t)st.st_rdev == 23u << 24);
  check("its settings", get(fd, 102) == 4096 && get(fd, 114) == SIGIO && get(fd, 116) == 0 && get(fd, 118) == 1 &&
                            get(fd, 122) == 0 && get(fd, 138) == 3 && get(fd, 128) == 0 && get(fd, 144) == 0);
  int value[2] = {0};
  size_t length = sizeof(int);
  check("and what the sysctls say of them", !sysctlbyname("debug.bpf_bufsize", &value[0], &length, NULL, 0) && value[0] == 4096 &&
                                                !sysctlbyname("debug.bpf_wantpktap", &value[1], &length, NULL, 0) && value[1] == get(fd, 127));
  uint16_t version[2] = {0};
  check("version 1.1", !answer(fd, B(GET, 113, 4), version) && version[0] == 1 && version[1] == 1);
  check("without an interface: read and write", read(fd, got, 4096) < 0 && errno == ENXIO && write(fd, got, 64) < 0 && errno == ENXIO);
  check("its type, name and list", get(fd, 106) == -1 && errno == EINVAL && answer(fd, B(GET, 107, 32), got) == EINVAL &&
                                       answer(fd, B(BOTH, 121, 12), got) == EINVAL && answer(fd, B(NONE, 105, 0), 0) == EINVAL);
  check("and select, which says so by not waiting", waiting(fd) == 1);
  const int kq = kqueue();
  struct kevent e;
  EV_SET(&e, fd, EVFILT_READ, EV_ADD, 0, 0, 0);
  check("a kevent of it", kevent(kq, &e, 1, NULL, 0, NULL) < 0 && errno == ENXIO);

  uint32_t n = 1;
  check("the least buffer", !answer(fd, B(BOTH, 102, 4), &n) && n == 32 && get(fd, 102) == 32);
  n = 1u << 30;
  check("the largest", !answer(fd, B(BOTH, 102, 4), &n) && n == 32u << 20);
  n = (uint32_t)size;
  check("one between", !answer(fd, B(BOTH, 102, 4), &n) && n == (uint32_t)size);
  check("an unknown request", answer(fd, B(GET, 200, 4), got) == EINVAL && isatty(fd) == 0);
  check("bad settings", set(fd, 115, 32) == EINVAL && set(fd, 139, 4) == EINVAL && set(fd, 135, 2) == EINVAL &&
                            set(fd, 140, 1 << 25) == EINVAL && set(fd, 123, 150) == EINVAL && set(fd, 143, 1) == EINVAL &&
                            limit(fd, -1, 0) == EINVAL && limit(fd, 0, 1000000) == EINVAL);
  struct timeval t = {0};
  check("a time limit, in ticks of 10 ms", !limit(fd, 1, 234567) && !answer(fd, B(GET, 110, 16), &t) && t.tv_sec == 1 && t.tv_usec == 240000);
  limit(fd, 0, 0);
  check("only what was sent to it", !set(fd, 119, 0) && get(fd, 138) == 1 && get(fd, 118) == 0 && !set(fd, 119, 1));
  check("an interface there is none of", on(fd, "en77") == ENXIO);
  check("lo0", on(fd, "lo0") == 0 && get(fd, 106) == 0 && !answer(fd, B(GET, 107, 32), got) && !strcmp((char*)got, "lo0"));
  uint32_t types[1] = {77};
  struct __attribute__((packed)) { uint32_t count; uint32_t* at; } list = {1, types};
  check("its types", !answer(fd, B(BOTH, 121, 12), &list) && list.count == 1 && types[0] == 0);
  list.count = 0;
  check("with no room for them", answer(fd, B(BOTH, 121, 12), &list) == ENOMEM);
  check("another type", set(fd, 120, 1) == EINVAL && !set(fd, 120, 0));
  check("a buffer's size is set before", answer(fd, B(BOTH, 102, 4), &n) == EINVAL);
  EV_SET(&e, fd, EVFILT_WRITE, EV_ADD, 0, 0, 0);
  check("a kevent for writing", kevent(kq, &e, 1, NULL, 0, NULL) < 0 && errno == EINVAL);
  close(kq);

  struct insn all = {6, 0, 0, 0xffffffff}, no_end = {0, 0, 0, 1}, far[] = {{0x15, 0, 1, 0}, {6, 0, 0, 1}}, zero[] = {{0x34, 0, 0, 0}, {6, 0, 0, 1}};
  check("a filter", !filter(fd, &all, 1) && !filter(fd, NULL, 0));
  check("filters that are none", filter(fd, &no_end, 1) == EINVAL && filter(fd, far, 2) == EINVAL && filter(fd, zero, 2) == EINVAL &&
                                     filter(fd, &all, 0) == EINVAL && filter(fd, &all, 513) == EINVAL && filter(fd, NULL, 1) == EINVAL);
  check("a read of another size", read(fd, got, 100) < 0 && errno == EINVAL);
  check("reading with nothing there", !fcntl(fd, F_SETFL, O_NONBLOCK) && read(fd, got, (size_t)size) < 0 && errno == EAGAIN);
  check("writing nothing, and too much", write(fd, got, 0) == 0 && write(fd, got, 20000) < 0 && errno == EMSGSIZE);
  close(fd);
  close(other);
  const int again = open("/dev/bpf0", O_RDWR);
  check("closed, it opens again as new", again >= 0 && get(again, 102) == 4096 && get(again, 106) == -1);
  close(again);
  seteuid(501);
  const int denied = open("/dev/bpf0", O_RDWR), error = errno;
  seteuid(0);
  check("another user has none", denied < 0 && error == EACCES);
}

static int start(const char* name) {
  const int fd = open("/dev/bpf0", O_RDWR);
  uint32_t n = (uint32_t)size;
  ioctl(fd, B(BOTH, 102, 4), &n);
  if (on(fd, name)) return -1;
  return fd;
}

static void datagrams(void) {
  struct sockaddr_in a, b;
  const int fd = start("lo0"), from = udp(&a), to = udp(&b);
  struct insn port[] = {{0x28, 0, 0, 26}, {0x15, 0, 1, ntohs(b.sin_port)}, {6, 0, 0, 0xffffffff}, {6, 0, 0, 0}};
  check("a filter of a port", !filter(fd, port, 4));
  set(fd, 112, 1);
  check("nothing to read", waiting(fd) == 0);
  sendto(to, "wrong way", 9, 0, (struct sockaddr*)&a, sizeof a);
  sendto(from, "hello", 5, 0, (struct sockaddr*)&b, sizeof b);
  int there = 0;
  check("there is", waiting(fd) == 1 && !ioctl(fd, 0x4004667f, &there) && there == 20 + 4 + 28 + 5);
  const int kq = kqueue();
  struct kevent e;
  const struct timespec second = {1, 0};
  EV_SET(&e, fd, EVFILT_READ, EV_ADD, 0, 0, 0);
  check("a kevent says how much", kevent(kq, &e, 1, &e, 1, &second) == 1 && e.data == 20 + 4 + 28 + 5);
  close(kq);
  struct timeval now;
  gettimeofday(&now, NULL);
  const ssize_t n = read(fd, got, (size_t)size);
  const uint8_t *ip = got + 24;
  check("one packet, with its header", n == 57 && host32(got + 8) == 37 && host32(got + 12) == 37 && host16(got + 16) == 20 &&
                                           labs((long)host32(got) - now.tv_sec) < 3 && host32(got + 20) == AF_INET);
  check("its addresses", ip[0] == 0x45 && u16(ip + 2) == 33 && ip[9] == 17 && u32(ip + 12) == INADDR_LOOPBACK &&
                             u32(ip + 16) == INADDR_LOOPBACK && !memcmp(ip + 20, &a.sin_port, 2) && !memcmp(ip + 22, &b.sin_port, 2));
  check("its length, sums and what it says", u16(ip + 24) == 13 && sums(ip) && !memcmp(ip + 28, "hello", 5));
  uint32_t stats[2];
  check("counts", !answer(fd, B(GET, 111, 8), stats) && stats[0] == 2 && stats[1] == 0);
  check("nothing again", waiting(fd) == 0 && !limit(fd, 0, 50000) && read(fd, got, (size_t)size) == 0);
  char text[16];
  check("and the datagram came", recv(to, text, sizeof text, 0) == 5);
  struct insn three = {6, 0, 0, 30};
  filter(fd, &three, 1);
  sendto(from, "hello", 5, 0, (struct sockaddr*)&b, sizeof b);
  sendto(from, "again", 5, 0, (struct sockaddr*)&b, sizeof b);
  check("the first bytes alone, two at a time", read(fd, got, (size_t)size) == 52 + 50 && host32(got + 8) == 30 && host32(got + 12) == 37 &&
                                                    host32(got + 52 + 8) == 30 && host32(got + 52 + 20) == AF_INET);
  limit(fd, 0, 0);
  set(fd, 112, 0);
  filter(fd, NULL, 0);
  sendto(from, "wait", 4, 0, (struct sockaddr*)&b, sizeof b);
  check("until a buffer is full it says nothing", waiting(fd) == 0);
  char large[1000] = {0};
  for (int i = 0; i < 9; ++i) sendto(from, large, sizeof large, 0, (struct sockaddr*)&b, sizeof b);
  check("full, and more were dropped", waiting(fd) == 1 && !answer(fd, B(GET, 111, 8), stats) && stats[0] == 10 && stats[1] == 3);
  check("a buffer of whole packets", read(fd, got, (size_t)size) == 56 + 3 * 1052 && waiting(fd) == 0);
  set(fd, 112, 1);
  check("and what is in the other", waiting(fd) == 1 && read(fd, got, (size_t)size) == 3 * 1052);
  set(fd, 139, 1);
  sendto(from, "hello", 5, 0, (struct sockaddr*)&b, sizeof b);
  check("lo0 has only what is sent", waiting(fd) == 0);
  close(fd);

  const int more = open("/dev/bpf0", O_RDWR);
  uint32_t uint = (uint32_t)size;
  ioctl(more, B(BOTH, 102, 4), &uint);
  check("longer headers, and packets as they differ", !set(more, 124, 1) && !set(more, 135, 1) && get(more, 137) == 1 && !on(more, "lo0") && !set(more, 112, 1));
  sendto(from, "hello", 5, 0, (struct sockaddr*)&b, sizeof b);
  read(more, got, (size_t)size);
  check("a header of 64 bytes, with the process", host16(got + 16) == 64 && got[18] == 0 && got[19] == 1 && host32(got + 20) == (uint32_t)getpid() &&
                                                      !strncmp((char*)got + 24, getprogname(), 16));
  sendto(from, "hello", 5, 0, (struct sockaddr*)&b, sizeof b);
  read(more, got, (size_t)size);
  const uint32_t same = got[18];
  check("what is the same is left out", same == 8 && host32(got + 8) == 37 - same && !memcmp(got + 64 + 37 - same - 5, "hello", 5));
  uint64_t counts[7];
  check("and counted", !answer(more, B(GET, 136, 56), counts) && counts[0] == 2 && counts[3] == 1 && counts[4] == 1 && counts[5] == same);

  struct setup s = {{0}, "lo0"};
  const int copy = open("/dev/bpf1", O_RDWR);
  uint32_t length = (uint32_t)size;
  ioctl(copy, B(BOTH, 102, 4), &length);
  check("the settings of none", answer(copy, B(SET, 131, 32), &s) == ENOENT);
  ioctl(more, B(GET, 130, 16), s.uuid);
  sendto(from, "keep!", 5, 0, (struct sockaddr*)&b, sizeof b);
  check("of another, with what it has", !answer(copy, B(SET, 131, 32), &s) && !set(copy, 112, 1) && read(copy, got, (size_t)size) > 0 &&
                                            host16(got + 16) == 64);
  char both[32] = "lo0";
  check("both are counted", !answer(copy, B(BOTH, 125, 32), both) && host32((uint8_t*)both + 16) == 2);
  close(copy);
  close(more);
  close(from);
  close(to);
}

struct seen { uint32_t flags, seq, ack, length, port; };
static int segments(int fd, struct seen* list, int most) {
  int count = 0;
  ssize_t n;
  while ((n = read(fd, got, (size_t)size)) > 0)
    for (uint8_t* p = got; p < got + n && count < most; p += (host16(p + 16) + host32(p + 8) + 3) & ~3u) {
      const uint8_t* ip = p + host16(p + 16) + 4;
      if (ip[9] != 6 || !sums(ip)) { printf("  not a TCP packet\n"); continue; }
      list[count++] = (struct seen){ip[33], u32(ip + 24), u32(ip + 28), u16(ip + 2) - 40, u16(ip + 20)};
    }
  return count;
}

static void others(void) {
  const int fd = start("lo0"), ping = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP), six = socket(AF_INET6, SOCK_DGRAM, 0);
  struct sockaddr_in to = {sizeof to, AF_INET, 0, {htonl(INADDR_LOOPBACK)}, {0}};
  uint8_t echo[16] = {8, 0, 0, 0, 0x12, 0x34, 0, 1, 'p', 'i', 'n', 'g'};
  const uint32_t check_of = ~sum(echo, sizeof echo, 0);
  echo[2] = (uint8_t)(check_of >> 8);
  echo[3] = (uint8_t)check_of;
  set(fd, 112, 1);
  limit(fd, 0, 50000);
  char text[64];
  sendto(ping, echo, sizeof echo, 0, (struct sockaddr*)&to, sizeof to);
  recv(ping, text, sizeof text, 0);
  ssize_t n = read(fd, got, (size_t)size);
  const uint8_t *ask = got + 24, *reply = ask + 60;
  check("a ping and its answer", n == 60 * 2 && ask[9] == 1 && !memcmp(ask + 20, echo, sizeof echo) && reply[9] == 1 && reply[20] == 0 &&
                                     !memcmp(reply + 24, echo + 4, 12) && sum(reply + 20, 16, 0) == 0xffff);
  struct sockaddr_in6 own = {sizeof own, AF_INET6, 0, 0, {{{0}}}, 0};
  ((uint8_t*)&own.sin6_addr)[15] = 1;
  socklen_t length = sizeof own;
  bind(six, (struct sockaddr*)&own, sizeof own);
  getsockname(six, (struct sockaddr*)&own, &length);
  sendto(six, "seven", 5, 0, (struct sockaddr*)&own, sizeof own);
  n = read(fd, got, (size_t)size);
  const uint8_t* ip = got + 24;
  check("an IPv6 datagram", n == 20 + 4 + 40 + 13 && host32(got + 20) == AF_INET6 && ip[0] == 0x60 && u16(ip + 4) == 13 && ip[6] == 17 &&
                                ip[23] == 1 && ip[39] == 1 && !memcmp(ip + 40, &own.sin6_port, 2) && !memcmp(ip + 48, "seven", 5) &&
                                sum(ip + 40, 13, sum(ip + 8, 32, 17 + 13)) == 0xffff);
  close(ping);
  close(six);
  close(fd);
}

static void* later(void* arg) {
  struct sockaddr_in* to = arg;
  usleep(150000);
  const int fd = socket(AF_INET, SOCK_DGRAM, 0);
  sendto(fd, "late", 4, 0, (struct sockaddr*)to, sizeof *to);
  close(fd);
  return NULL;
}

static void streams(void) {
  size = sizeof buffer;
  struct sockaddr_in at = {sizeof at, AF_INET, 0, {htonl(INADDR_LOOPBACK)}, {0}};
  socklen_t n = sizeof at;
  const int fd = start("lo0"), door = socket(AF_INET, SOCK_STREAM, 0), one = socket(AF_INET, SOCK_STREAM, 0);
  bind(door, (struct sockaddr*)&at, sizeof at);
  listen(door, 1);
  getsockname(door, (struct sockaddr*)&at, &n);
  set(fd, 112, 1);
  limit(fd, 0, 50000);
  fcntl(one, F_SETFL, O_NONBLOCK);
  connect(one, (struct sockaddr*)&at, sizeof at);
  const int two = accept(door, NULL, NULL);
  int error = 1;
  n = sizeof error;
  getsockopt(one, SOL_SOCKET, SO_ERROR, &error, &n);
  char text[32];
  write(one, "question", 8);
  read(two, text, sizeof text);
  send(two, "answer", 6, 0);
  recv(one, text, sizeof text, 0);
  write(one, "more", 4);
  read(two, text, sizeof text);
  shutdown(one, SHUT_WR);
  struct seen s[16] = {{0}};
  const int count = segments(fd, s, 16);
  for (int i = 0; i < count; ++i) printf("  %02x seq %u ack %u length %u from %u\n", s[i].flags, s[i].seq, s[i].ack, s[i].length, s[i].port);
  const uint32_t here = s[0].seq, there = s[1].seq;
  check("a connection's beginning", !error && count == 7 && s[0].flags == 2 && s[1].flags == 0x12 && s[1].ack == here + 1 && s[2].flags == 0x10 &&
                                        s[2].seq == here + 1 && s[2].ack == there + 1 && s[1].port == ntohs(at.sin_port));
  check("what each says", s[3].flags == 0x18 && s[3].seq == here + 1 && s[3].length == 8 && s[4].seq == there + 1 && s[4].ack == here + 9 &&
                              s[4].length == 6 && s[5].seq == here + 9 && s[5].ack == there + 7 && s[5].length == 4);
  check("and its end", s[6].flags == 0x11 && s[6].seq == here + 13);
  char* large = calloc(1, 40000);
  write(two, large, 40000);
  const int parts = segments(fd, s, 16);
  uint32_t total = 0;
  int row = 1;
  for (int i = 0; i < parts; ++i) {
    row &= s[i].seq == there + 7 + total;
    total += s[i].length;
  }
  check("much at once, in packets of the interface", parts == 3 && row && total == 40000);
  free(large);
  close(one);
  close(two);
  close(door);

  limit(fd, 0, 0);
  answer(fd, B(NONE, 104, 0), 0);
  pthread_t thread;
  struct sockaddr_in to;
  const int sink = udp(&to);
  pthread_create(&thread, NULL, later, &to);
  check("a read waits for a packet", read(fd, got, (size_t)size) == 56 && !memcmp(got + 52, "late", 4));
  pthread_join(thread, NULL);
  close(sink);
  close(fd);
}

static void outside(void) {
  struct sockaddr_in to = {sizeof to, AF_INET, htons(9), {htonl(0xc0000201)}, {0}};
  const int fd = start("en0"), from = socket(AF_INET, SOCK_DGRAM, 0);
  check("en0", fd >= 0 && get(fd, 106) == 1);
  set(fd, 112, 1);
  limit(fd, 0, 50000);
  struct insn port[] = {{0x28, 0, 0, 36}, {0x15, 0, 1, 9}, {6, 0, 0, 0xffffffff}, {6, 0, 0, 0}};
  filter(fd, port, 4);
  if (sendto(from, "out", 3, 0, (struct sockaddr*)&to, sizeof to) != 3) {
    printf("  no network: %d\n", errno);
  } else {
    const ssize_t n = read(fd, got, (size_t)size);
    const uint8_t *frame = got + 18, *ip = frame + 14;
    connect(from, (struct sockaddr*)&to, sizeof to);
    struct sockaddr_in me;
    socklen_t length = sizeof me;
    getsockname(from, (struct sockaddr*)&me, &length);
    check("a frame of it", n == 18 + 14 + 31 && host16(got + 16) == 18 && u16(frame + 12) == 0x800 && sums(ip) &&
                               u32(ip + 16) == 0xc0000201 && !memcmp(ip + 12, &me.sin_addr, 4) && !memcmp(ip + 28, "out", 3));
    check("whose sender is en0", memcmp(frame + 6, "\0\0\0\0\0\0", 6) != 0);
  }
  check("a frame that is short", write(fd, got, 10) < 0 && errno == EMSGSIZE);
  close(from);
  close(fd);
}

int main(void) {
  setbuf(stdout, NULL);
  alarm(20);
  settings();
  datagrams();
  others();
  streams();
  outside();
  if (bad) printf("%d wrong\n", bad);
  else printf("done\n");
  return bad != 0;
}
