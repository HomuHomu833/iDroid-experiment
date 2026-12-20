// SPDX-License-Identifier: GPL-3.0-or-later

// netstat's PF_SYSTEM lists (XNU bsd/kern/kern_control.c, kern_event.c; network_cmds
// netstat.tproj/systm.c): net.systm.kctl.{reg_list,pcblist,stats,pcbcount} and
// net.systm.kevt.{pcblist,stats,pcbcount}, with sockets of this process and of a child,
// and the event socket filter ioctls. Record layouts: XNU bsd/sys/kern_control_private.h,
// kern_event_private.h, socketvar.h; kinds are XSO_* there.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/kern_event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static uint32_t u32(const char* p) { uint32_t v; memcpy(&v, p, 4); return v; }

// A list's records: each XSO_KCB / XSO_EVT record and the XSO_SOCKET that follows it.
struct rec { uint32_t a, b, c, unit, id; int pid, family, protocol; char name[96]; };

static int walk(const char* mib, struct rec* out, int max, uint32_t want_kind) {
  size_t len = 0;
  if (sysctlbyname(mib, NULL, &len, NULL, 0) != 0) return -1;
  char* buf = malloc(len + 1);
  if (sysctlbyname(mib, buf, &len, NULL, 0) != 0) { free(buf); return -1; }
  int count = (int)u32(buf + 4), n = 0;
  for (size_t at = 24; at + 24 < len && n <= max; at += (u32(buf + at) + 7) & ~7u) {
    const char* r = buf + at;
    uint32_t kind = u32(r + 4);
    if (kind == want_kind && n < max) {
      struct rec* x = &out[n++];
      memset(x, 0, sizeof *x);
      if (kind == 0x80) {  // XSO_KCB: unit 16, kctlid 20, name 32
        x->unit = u32(r + 16);
        x->id = u32(r + 20);
        memcpy(x->name, r + 32, 96);
      } else if (kind == 0x100) {  // XSO_EVT: vendor, class, subclass filters at 16
        x->a = u32(r + 16);
        x->b = u32(r + 20);
        x->c = u32(r + 24);
      } else if (kind == 0x40) {  // XSO_KCREG: id 8, flags 16, pcbcount 44, name 104
        x->id = u32(r + 8);
        x->a = u32(r + 16);
        x->b = u32(r + 44);
        memcpy(x->name, r + 104, 96);
      }
    } else if (kind == 0x1 && n) {  // XSO_SOCKET: protocol 36, family 40, e_pid 72
      out[n - 1].protocol = (int)u32(r + 36);
      out[n - 1].family = (int)u32(r + 40);
      out[n - 1].pid = (int)u32(r + 72);
    }
  }
  free(buf);
  return n == count ? count : -2;
}

static int event_socket(uint32_t subclass) {
  int s = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
  struct kev_request req = {KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, subclass};
  if (s >= 0 && ioctl(s, SIOCSKEVFILT, &req) != 0) return -1;
  return s;
}

static const struct rec* find_event(const struct rec* r, int n, uint32_t subclass) {
  for (int i = 0; i < n; ++i)
    if (r[i].a == KEV_VENDOR_APPLE && r[i].b == KEV_NETWORK_CLASS && r[i].c == subclass) return &r[i];
  return NULL;
}

static struct rec recs[512];

int main(void) {
  // Event sockets and their filter.
  int e = socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
  struct stat st;
  check("event socket is a socket", e >= 0 && fstat(e, &st) == 0 && S_ISSOCK(st.st_mode));
  struct kev_request req = {0, 0, 0};
  check("SIOCGKEVFILT: no event until a filter is set",
        ioctl(e, SIOCGKEVFILT, &req) == 0 && req.vendor_code == 0xffffffffu && req.kev_class == 0);
  struct kev_request set = {KEV_VENDOR_APPLE, KEV_NETWORK_CLASS, 177};
  check("SIOCSKEVFILT", ioctl(e, SIOCSKEVFILT, &set) == 0);
  check("SIOCGKEVFILT returns the filter set",
        ioctl(e, SIOCGKEVFILT, &req) == 0 && req.vendor_code == 1 && req.kev_class == 1 && req.kev_subclass == 177);

  int ready[2], done[2];
  pipe(ready);
  pipe(done);
  pid_t child = fork();
  if (child == 0) {
    int s = event_socket(178);
    char c = s >= 0 ? 'y' : 'n';
    write(ready[1], &c, 1);
    read(done[0], &c, 1);
    _exit(0);
  }
  char c = 0;
  read(ready[0], &c, 1);
  check("child opened an event socket", c == 'y');

  int n = walk("net.systm.kevt.pcblist", recs, 512, 0x100);
  check("kevt.pcblist: records match its count", n >= 2);
  const struct rec* mine = find_event(recs, n, 177);
  const struct rec* theirs = find_event(recs, n, 178);
  check("kevt.pcblist: this process's socket and filter",
        mine && mine->pid == getpid() && mine->family == AF_SYSTEM && mine->protocol == SYSPROTO_EVENT);
  check("kevt.pcblist: the child's socket", theirs && theirs->pid == child);
  int count = 0;
  size_t len = sizeof count;
  check("kevt.pcbcount agrees", sysctlbyname("net.systm.kevt.pcbcount", &count, &len, NULL, 0) == 0 && count == n);
  write(done[1], "x", 1);
  waitpid(child, NULL, 0);

  // Kernel controls.
  struct ctl_info info;
  memset(&info, 0, sizeof info);
  check("CTLIOCGINFO with no name is EINVAL", ioctl(e, CTLIOCGINFO, &info) == -1 && errno == EINVAL);
  strcpy(info.ctl_name, "com.apple.network.statistics");
  int k1 = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  int k2 = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
  check("CTLIOCGINFO", k1 >= 0 && ioctl(k1, CTLIOCGINFO, &info) == 0 && info.ctl_id != 0);
  struct sockaddr_ctl sc = {sizeof sc, AF_SYSTEM, AF_SYS_CONTROL, info.ctl_id, 0, {0}};
  check("connect two control sockets", connect(k1, (struct sockaddr*)&sc, sizeof sc) == 0 &&
                                           connect(k2, (struct sockaddr*)&sc, sizeof sc) == 0);

  n = walk("net.systm.kctl.pcblist", recs, 512, 0x80);
  check("kctl.pcblist: records match its count", n >= 2);
  int ours = 0;
  uint32_t units[2] = {0, 0};
  for (int i = 0; i < n; ++i)
    if (recs[i].pid == getpid() && recs[i].id == info.ctl_id && ours < 2) {
      units[ours++] = recs[i].unit;
      if (strcmp(recs[i].name, info.ctl_name) || recs[i].family != AF_SYSTEM ||
          recs[i].protocol != SYSPROTO_CONTROL)
        ours = -100;
    }
  check("kctl.pcblist: both sockets, with the control's name", ours == 2);
  check("kctl.pcblist: unit 0 picks a different unit for each", units[0] && units[1] && units[0] != units[1]);
  check("kctl.pcbcount agrees",
        sysctlbyname("net.systm.kctl.pcbcount", &count, &len, NULL, 0) == 0 && count == n);

  n = walk("net.systm.kctl.reg_list", recs, 512, 0x40);
  const struct rec* reg = NULL;
  for (int i = 0; i < n; ++i)
    if (recs[i].id == info.ctl_id) reg = &recs[i];
  check("kctl.reg_list: the statistics control", reg && !strcmp(reg->name, info.ctl_name));
  check("kctl.reg_list: its flags and sockets", reg && reg->a == 0x18 && reg->b >= 2);

  uint64_t stats[14] = {0};
  len = sizeof stats;
  check("kctl.stats: struct kctlstat",
        sysctlbyname("net.systm.kctl.stats", stats, &len, NULL, 0) == 0 && len == 112 && stats[2] >= 2 && stats[4] >= 2);
  len = sizeof stats;
  check("kevt.stats: struct kevtstat",
        sysctlbyname("net.systm.kevt.stats", stats, &len, NULL, 0) == 0 && len == 56 && stats[0] >= 1);
  len = 8;
  check("kctl.stats: a short buffer gets what fits",
        sysctlbyname("net.systm.kctl.stats", stats, &len, NULL, 0) == 0 && len == 8);

  char small[32];
  len = sizeof small;
  check("kctl.pcblist: a short buffer is ENOMEM",
        sysctlbyname("net.systm.kctl.pcblist", small, &len, NULL, 0) == -1 && errno == ENOMEM);
  len = sizeof small;
  check("kevt.pcblist: a new value is EPERM",
        sysctlbyname("net.systm.kevt.pcblist", small, &len, small, sizeof small) == -1 && errno == EPERM);

  if (access("/usr/sbin/netstat", X_OK) == 0) {
    int out[2];
    pipe(out);
    pid_t p = fork();
    if (p == 0) {
      dup2(out[1], 1);
      execl("/usr/sbin/netstat", "netstat", "-an", "-f", "systm", (char*)NULL);
      _exit(127);
    }
    close(out[1]);
    static char text[65536];
    size_t got = 0;
    ssize_t r;
    while (got < sizeof text - 1 && (r = read(out[0], text + got, sizeof text - 1 - got)) > 0) got += (size_t)r;
    int status = 0;
    waitpid(p, &status, 0);
    check("netstat -an -f systm exits 0", WIFEXITED(status) && WEXITSTATUS(status) == 0);
    check("netstat lists the control and both socket kinds",
          strstr(text, "Registered kernel control modules") && strstr(text, "Active kernel event sockets") &&
              strstr(text, "Active kernel control sockets") && strstr(text, "com.apple.network.statistics"));
    fputs(text, stdout);
  }
  printf("%s\n", bad ? "FAILED" : "done");
  return bad != 0;
}
