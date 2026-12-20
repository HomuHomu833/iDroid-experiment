// SPDX-License-Identifier: GPL-3.0-or-later

// netstat's socket lists (XNU bsd/netinet/in_pcblist.c; network_cmds netstat.tproj/inet.c):
// net.inet.{tcp,udp}.pcblist_n and .pcbcount, read the way netstat reads them, with
// sockets of this process and of a child. Record layouts: XNU bsd/netinet/in_pcb.h,
// bsd/sys/socketvar.h, bsd/netinet/tcp_var.h (all pack(4)); kinds are XSO_* there.
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static uint32_t u32(const char* p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint16_t u16(const char* p) { uint16_t v; memcpy(&v, p, 2); return v; }

// What a list says about the socket on local port `port` (network order); with `unconnected`,
// only one without a foreign port (a listener shares its port with what it accepted).
struct found { int seen, vflag, state, family, pid, qlimit, options, connected; uint16_t fport; };

static int walk(const char* name, uint16_t port, int unconnected, struct found* f) {
  size_t len = 0;
  if (sysctlbyname(name, NULL, &len, NULL, 0) != 0 || len < 48) return -1;
  char* buf = malloc(len);
  if (sysctlbyname(name, buf, &len, NULL, 0) != 0) { free(buf); return -1; }
  int count = (int)u32(buf + 4), records = 0;
  memset(f, 0, sizeof *f);
  int lport = -1, which = 0;
  for (size_t at = 24; at + 24 < len; at += (u32(buf + at) + 7) & ~7u) {
    const char* r = buf + at;
    uint32_t kind = u32(r + 4);
    if (kind == 0x10) {  // XSO_INPCB: lport at 18, vflag at 44
      ++records;
      lport = u16(r + 18);
      which = lport == port && (!unconnected || u16(r + 16) == 0);
      if (which) { f->seen++; f->vflag = (unsigned char)r[44]; f->fport = u16(r + 16); }
    } else if (kind == 0x1 && which) {  // XSO_SOCKET: so_options 20, so_state 26, family 40, qlimit 48, e_pid 72
      f->options = (int)u32(r + 20);
      f->connected = (u16(r + 26) & 0x2) != 0;
      f->family = (int)u32(r + 40);
      f->qlimit = (short)u16(r + 48);
      f->pid = (int)u32(r + 72);
    } else if (kind == 0x20 && which) {  // XSO_TCPCB: t_state at 36
      f->state = (int)u32(r + 36);
    }
  }
  free(buf);
  return records == count ? count : -2;
}

static uint16_t bound_port(int s) {
  struct sockaddr_in a;
  socklen_t l = sizeof a;
  getsockname(s, (struct sockaddr*)&a, &l);
  return a.sin_port;
}

int main(void) {
  struct sockaddr_in any = {.sin_len = sizeof any, .sin_family = AF_INET};
  any.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int l = socket(AF_INET, SOCK_STREAM, 0);
  bind(l, (struct sockaddr*)&any, sizeof any);
  listen(l, 5);
  uint16_t lport = bound_port(l);
  struct sockaddr_in to = any;
  to.sin_port = lport;
  int c = socket(AF_INET, SOCK_STREAM, 0);
  connect(c, (struct sockaddr*)&to, sizeof to);
  int a = accept(l, NULL, NULL);
  uint16_t cport = bound_port(c);
  int u = socket(AF_INET, SOCK_DGRAM, 0);
  bind(u, (struct sockaddr*)&any, sizeof any);
  uint16_t uport = bound_port(u);
  struct sockaddr_in6 any6 = {.sin6_len = sizeof any6, .sin6_family = AF_INET6};
  int l6 = socket(AF_INET6, SOCK_STREAM, 0);
  bind(l6, (struct sockaddr*)&any6, sizeof any6);
  listen(l6, 3);
  struct sockaddr_in6 b6;
  socklen_t bl = sizeof b6;
  getsockname(l6, (struct sockaddr*)&b6, &bl);

  int ready[2];
  pipe(ready);
  pid_t child = fork();
  if (child == 0) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    bind(s, (struct sockaddr*)&any, sizeof any);
    uint16_t p = bound_port(s);
    write(ready[1], &p, sizeof p);
    pause();
    _exit(0);
  }
  uint16_t child_port = 0;
  read(ready[0], &child_port, sizeof child_port);

  struct found f;
  int n = walk("net.inet.tcp.pcblist_n", lport, 1, &f);
  check("tcp pcblist_n: as many records as the header counts", n >= 3);
  check("the listener: LISTEN, IPv4, SO_ACCEPTCONN, backlog",
        f.seen == 1 && f.state == 1 && f.vflag == 1 && f.family == AF_INET && (f.options & 0x2) &&
            f.qlimit == 5);
  check("the listener: this process's", f.pid == getpid());
  walk("net.inet.tcp.pcblist_n", cport, 0, &f);
  check("the client: ESTABLISHED, connected to the listener",
        f.seen == 1 && f.state == 4 && f.connected && f.fport == lport);
  walk("net.inet.tcp.pcblist_n", b6.sin6_port, 0, &f);
  check("a dual-stack listener: tcp46 (INP_IPV4 | INP_IPV6)", f.seen == 1 && f.vflag == 3 && f.family == 30);
  int count = 0;
  size_t cl = sizeof count;
  check("tcp pcbcount", sysctlbyname("net.inet.tcp.pcbcount", &count, &cl, NULL, 0) == 0 && count == n);

  n = walk("net.inet.udp.pcblist_n", uport, 0, &f);
  check("udp pcblist_n", n >= 2 && f.seen == 1 && f.state == 0 && !f.connected);
  walk("net.inet.udp.pcblist_n", child_port, 0, &f);
  check("the child's socket too, as the child's", f.seen == 1 && f.pid == child);
  walk("net.inet.udp.pcblist_n", lport, 0, &f);
  check("no TCP socket in the UDP list", f.seen == 0);

  size_t len = 0;
  sysctlbyname("net.inet.udp.pcblist_n", NULL, &len, NULL, 0);
  char small[24];
  size_t sl = sizeof small;
  errno = 0;
  check("a buffer of only the header: ENOMEM",
        sysctlbyname("net.inet.udp.pcblist_n", small, &sl, NULL, 0) == -1 && errno == ENOMEM);
  char* buf = malloc(len);
  int one = 1;
  errno = 0;
  check("a new value: EPERM",
        sysctlbyname("net.inet.udp.pcblist_n", buf, &len, &one, sizeof one) == -1 && errno == EPERM);
  free(buf);

  fflush(stdout);
  if (access("/usr/sbin/netstat", X_OK) == 0) {
    pid_t ns = fork();
    if (ns == 0) {
      execl("/usr/sbin/netstat", "netstat", "-an", "-f", "inet", (char*)NULL);
      _exit(127);
    }
    int status = -1;
    waitpid(ns, &status, 0);
    check("netstat -an runs", WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }

  kill(child, SIGKILL);
  waitpid(child, NULL, 0);
  close(a), close(c), close(l), close(u), close(l6);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
