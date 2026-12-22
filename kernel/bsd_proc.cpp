// SPDX-License-Identifier: GPL-3.0-or-later

// proc_info: the queries about this process that libSystem, libdispatch and Foundation
// make about themselves.
#include <dirent.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <vector>

#include "commpage.h"
#include "darwin.h"
#include "fileport.h"
#include "gpu.h"
#include "identity.h"
#include "kevent.h"
#include "loader.h"
#include "log.h"
#include "maps_reader.h"
#include "path.h"
#include "pidfd.h"
#include "systm.h"
#include "trap.h"
#include "tcp_endpoints.h"
#include "proc.h"
#include "vm.h"
#include "wifi.h"

namespace idroid {
extern char g_exe_path[1024];
}

namespace idroid::trap {
namespace {

namespace d = idroid::darwin;

const char* exe_name(const char* path) {
  const char* s = strrchr(path, '/');
  return s ? s + 1 : path;
}

time_t g_start = time(nullptr);

bool next_stat_tok(const char*& p, const char* e, const char** s_out, const char** e_out) {
  while (p < e && (*p == ' ' || *p == '\t')) ++p;
  if (p >= e || *p == '\n' || *p == '\r') return false;
  *s_out = p;
  while (p < e && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') ++p;
  *e_out = p;
  return true;
}

bool parse_u64_tok(const char* s, const char* e, uint64_t* out) {
  if (s >= e) return false;
  uint64_t v = 0;
  for (; s < e; ++s) {
    if (*s < '0' || *s > '9') return false;
    v = v * 10 + static_cast<uint64_t>(*s - '0');
  }
  *out = v;
  return true;
}

bool parse_i64_tok(const char* s, const char* e, int64_t* out) {
  if (s >= e) return false;
  bool neg = false;
  if (*s == '-') {
    neg = true;
    ++s;
  }
  uint64_t v = 0;
  if (!parse_u64_tok(s, e, &v)) return false;
  *out = neg ? -static_cast<int64_t>(v) : static_cast<int64_t>(v);
  return true;
}

}  // namespace

// Darwin sys/proc_info.h, proc_taskinfo. Linux /proc/PID/stat fields 14,
// 15, 20 and 24 are CPU ticks, thread count and resident pages. Skip comm
// through its last ')' since executable names may contain spaces and ')'.
void task_counters(int hp, uint8_t (&b)[96], bool want_vsize) {
  if (hp <= 0) return;
  static const long clk_tck = sysconf(_SC_CLK_TCK);
  static const long page_size = sysconf(_SC_PAGESIZE);
  if (clk_tck <= 0 || page_size <= 0) return;
  char path[64], line[1024];
  path::format_proc_pid(path, sizeof path, hp, "/stat");
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return;
  ssize_t nr = read(fd, line, sizeof line - 1);
  close(fd);
  if (nr <= 0) return;
  line[nr] = '\0';
  const char* end = strrchr(line, ')');
  if (!end) return;
  uint64_t user = 0, system = 0, size = 0, minor = 0, major = 0;
  int64_t pages = 0;
  int threads = 0;
  const char* p = end + 1;
  const char* lim = line + nr;
  for (int field = 3; field <= 24; ++field) {
    const char *ts = nullptr, *te = nullptr;
    if (!next_stat_tok(p, lim, &ts, &te)) return;
    switch (field) {
      case 10: if (!parse_u64_tok(ts, te, &minor)) return; break;
      case 12: if (!parse_u64_tok(ts, te, &major)) return; break;
      case 14: if (!parse_u64_tok(ts, te, &user)) return; break;
      case 15: if (!parse_u64_tok(ts, te, &system)) return; break;
      case 20: {
        int64_t t = 0;
        if (!parse_i64_tok(ts, te, &t)) return;
        threads = static_cast<int>(t);
        break;
      }
      case 23: if (!parse_u64_tok(ts, te, &size)) return; break;
      case 24: if (!parse_i64_tok(ts, te, &pages)) return; break;
      default: break;
    }
  }
  if (pages < 0) pages = 0;
  if (threads < 0) threads = 0;
  const uint64_t hz = static_cast<uint64_t>(clk_tck);
  const uint64_t freq = commpage::frequency();
  uint64_t rsz = static_cast<uint64_t>(pages) * static_cast<uint64_t>(page_size);
  uint64_t gv = want_vsize ? proc::guest_vsize(hp) : 0;
  uint64_t values[] = {gv ? gv : rsz, rsz, user * freq / hz, system * freq / hz};
  memcpy(b, values, sizeof values);
  uint32_t faults[] = {static_cast<uint32_t>(minor + major), static_cast<uint32_t>(major)};
  memcpy(b + 52, faults, sizeof faults);
  memcpy(b + 84, &threads, 4);
}

namespace {
Sys copy_out(uint64_t buf, uint64_t cap, const void* src, size_t len) {
  int32_t bufsize = static_cast<int32_t>(cap);
  if (bufsize < 0 || static_cast<size_t>(bufsize) < len) return Sys::fail(d::ENOMEM_);
  if (!idroid::trap::copy_out(buf, src, len)) return Sys::fail(d::EFAULT_);
  return Sys::ok(len);
}

bool can_inspect(int32_t target, int32_t caller) {
  if (target == caller || proc::cred().euid == 0) return true;
  if (identity::ios()) return false;
  proc::Cred tc{};
  return proc::cred_of_pid(target, &tc) && tc.euid == proc::cred().euid;
}

// XNU's cansignal(): init may not be signalled even by root; root may signal anything
// else; a non-root sender's real or effective UID must match the target's real or saved
// UID. (SIGCONT's same-session exception does not apply to proc_terminate.)
bool can_signal(int32_t target, int32_t caller) {
  if (target == caller) return true;
  if (target == 1) return false;
  const proc::Cred cc = proc::cred();
  if (cc.euid == 0) return true;
  proc::Cred tc{};
  return proc::cred_of_pid(target, &tc) &&
         (cc.ruid == tc.ruid || cc.ruid == tc.svuid ||
          cc.euid == tc.ruid || cc.euid == tc.svuid);
}

// host_path, where given, is the file's: one of the sealed System volume reports whole-second
// times, as stat does (darwin.h sealed_volume_times).
void fill_vinfo_stat(uint8_t* dst, struct stat st, const char* host_path = nullptr) {
  if (host_path) d::sealed_volume_times(host_path, st);
  uint32_t dev = static_cast<uint32_t>(st.st_dev);
  uint16_t mode = static_cast<uint16_t>(st.st_mode);
  uint16_t nlink = static_cast<uint16_t>(st.st_nlink);
  uint64_t ino = static_cast<uint64_t>(st.st_ino);
  uint32_t uid = st.st_uid, gid = st.st_gid;
  int64_t at = st.st_atim.tv_sec, an = st.st_atim.tv_nsec;
  int64_t mt = st.st_mtim.tv_sec, mn = st.st_mtim.tv_nsec;
  int64_t ct = st.st_ctim.tv_sec, cn = st.st_ctim.tv_nsec;
  int64_t sz = st.st_size, blks = st.st_blocks;
  int32_t bsz = static_cast<int32_t>(st.st_blksize);
  uint32_t rdev = static_cast<uint32_t>(st.st_rdev);
  memcpy(dst + 0, &dev, 4);
  memcpy(dst + 4, &mode, 2);
  memcpy(dst + 6, &nlink, 2);
  memcpy(dst + 8, &ino, 8);
  memcpy(dst + 16, &uid, 4);
  memcpy(dst + 20, &gid, 4);
  memcpy(dst + 24, &at, 8);
  memcpy(dst + 32, &an, 8);
  memcpy(dst + 40, &mt, 8);
  memcpy(dst + 48, &mn, 8);
  memcpy(dst + 56, &ct, 8);
  memcpy(dst + 64, &cn, 8);
  memcpy(dst + 72, &ct, 8);
  memcpy(dst + 80, &cn, 8);
  memcpy(dst + 88, &sz, 8);
  memcpy(dst + 96, &blks, 8);
  memcpy(dst + 104, &bsz, 4);
  memcpy(dst + 116, &rdev, 4);
}

int vnode_type_of(mode_t m) {
  if (S_ISREG(m)) return 1;
  if (S_ISDIR(m)) return 2;
  if (S_ISBLK(m)) return 3;
  if (S_ISCHR(m)) return 4;
  if (S_ISLNK(m)) return 5;
  if (S_ISSOCK(m)) return 6;
  if (S_ISFIFO(m)) return 7;
  return 0;
}

uint32_t fd_type_of(const struct stat& st) {
  if (S_ISSOCK(st.st_mode)) return 2;  // PROX_FDTYPE_SOCKET
  if (S_ISFIFO(st.st_mode)) return 6;  // PROX_FDTYPE_PIPE
  if (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode) || S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode))
    return 1;  // PROX_FDTYPE_VNODE
  return 5;    // PROX_FDTYPE_KQUEUE / anon
}

bool host_to_guest_path(const char* hpath, char* out, size_t cap) {
  const char* root = path::root();
  size_t rlen = path::root_len();
  if (rlen && strncmp(hpath, root, rlen) == 0 && (hpath[rlen] == 0 || hpath[rlen] == '/')) {
    const char* tail = hpath + rlen;
    snprintf(out, cap, "%s", *tail ? tail : "/");
    return true;
  }
  snprintf(out, cap, "/");
  return false;
}

bool is_hidden_fd(int32_t target, int32_t caller, int fd, int self_dir_fd = -1) {
  if (fd < 0 || fd == self_dir_fd || fd == kLogFd) return true;
  if (target == caller) {
    return is_open_receiver(fd) || fileport::is_internal_fd(fd) || proc::is_image_fd(fd) ||
           gpu::is_host_pidfd(fd) ||
           kevent::is_internal_fd(fd) || net_is_internal_fd(fd) || wifi::is_internal_fd(fd);
  }
  return fd >= fileport::kPrivate;
}

// Parse a decimal /proc/<pid>/fd entry strictly, rejecting non-digits or overflow.
bool parse_fd_name(const char* name, int* out) {
  if (!name || !name[0]) return false;
  uint64_t val = 0;
  for (const char* p = name; *p; ++p) {
    if (*p < '0' || *p > '9') return false;
    val = val * 10 + static_cast<uint64_t>(*p - '0');
    if (val > static_cast<uint64_t>(INT32_MAX)) return false;
  }
  *out = static_cast<int>(val);
  return true;
}

// proc_pidinfo clients size their PROC_PIDLISTFDS buffer from pbi_nfiles.
// Count only slots visible through that same query.
uint32_t visible_fd_count(int32_t target, int32_t caller) {
  if (!can_inspect(target, caller)) return 0;
  int hp = proc::host_pid_of(target);
  if (hp <= 0) return 0;
  char pathbuf[64];
  path::format_proc_pid(pathbuf, sizeof pathbuf, hp, "/fd");
  DIR* dir = opendir(pathbuf);
  if (!dir) return 0;
  uint32_t count = 0;
  int skip = target == caller ? dirfd(dir) : -1;
  while (dirent* ent = readdir(dir)) {
    int fd = -1;
    if (!parse_fd_name(ent->d_name, &fd)) continue;
    if (!is_hidden_fd(target, caller, fd, skip)) ++count;
  }
  closedir(dir);
  return count;
}

}  // namespace

// net.inet.{tcp,udp,raw}.pcblist_n and .pcbcount (XNU bsd/netinet/in_pcblist.c, tcp_subr.c,
// udp_usrreq.c, raw_ip.c), which netstat lists sockets with. Linux keeps its socket tables
// from apps (/proc/net and sock_diag are refused), so the list is of the guest's own
// sockets: every guest process's descriptors, borrowed with pidfd_getfd and asked about.
// shortcut: Android's own sockets, closed TIME_WAIT connections and processes that cannot be
// borrowed from (Android before 12) are missing; list them if a host source ever opens up.
namespace {
#pragma pack(push, 4)
// Layouts: XNU bsd/netinet/in_pcb.h (xinpgen, xinpcb_n), bsd/sys/socketvar.h (xsocket_n,
// xsockbuf_n, xsockstat_n, XSO_*), bsd/netinet/tcp_var.h (xtcpcb_n), all under pack(4).
struct XInpGen {
  uint32_t len, count;
  uint64_t gen, sogen;
};
struct XInpcbN {
  uint32_t len, kind;
  uint64_t inpp;
  uint16_t fport, lport;
  uint64_t ppcb, gencnt;
  int32_t flags;
  uint32_t flow;
  uint8_t vflag, ttl, proto;
  uint32_t faddr[4], laddr[4];  // in6_addr, or IPv4 in the last word (in_addr_4in6)
  uint8_t tos;
  struct {
    uint8_t hlim;
    int32_t cksum;
    uint16_t ifindex;
    int16_t hops;
  } v6;
  uint32_t flowhash, flags2;
};
struct XSocketN {
  uint32_t len, kind;
  uint64_t so;
  int16_t type;
  uint32_t options;
  int16_t linger, state;
  uint64_t pcb;
  int32_t protocol, family;
  int16_t qlen, incqlen, qlimit, timeo;
  uint16_t error;
  int32_t pgid;
  uint32_t oobmark, uid;
  int32_t last_pid, e_pid;
  uint64_t gencnt;
  uint32_t flags, flags1;
  int32_t usecount, retaincnt;
  uint32_t filter_flags;
};
struct XSockbufN {
  uint32_t len, kind, cc, hiwat, mbcnt, mbmax;
  int32_t lowat;
  int16_t flags, timeo;
};
struct XSockstatN {
  uint32_t len, kind;
  uint64_t tc[4][4];  // per traffic class: rx packets, rx bytes, tx packets, tx bytes
};
struct XTcpcbN {
  uint32_t len, kind;
  uint64_t segq;
  int32_t dupacks, timer[4], state;
  uint32_t flags;
  int32_t force;
  uint32_t seqs[8], rcv_nxt, rcv_adv, rcv_wnd, rcv_up, snd_wnd, snd_cwnd, snd_ssthresh, maxopd;
  uint32_t rest1[5], maxseg, rest2[6];
  int32_t softerror;
  uint8_t oob[6];
  uint32_t rest3[8];
};
#pragma pack(pop)
static_assert(sizeof(XInpGen) == 24 && sizeof(XInpcbN) == 104 && offsetof(XInpcbN, faddr) == 48);
static_assert(sizeof(XSocketN) == 104 && offsetof(XSocketN, pgid) == 56 && offsetof(XSocketN, gencnt) == 76);
static_assert(sizeof(XSockbufN) == 32 && sizeof(XSockstatN) == 136);
static_assert(sizeof(XTcpcbN) == 204 && offsetof(XTcpcbN, state) == 36 && offsetof(XTcpcbN, maxseg) == 132);

constexpr uint32_t kXsoSocket = 0x1, kXsoRcvbuf = 0x2, kXsoSndbuf = 0x4, kXsoStats = 0x8,
                   kXsoInpcb = 0x10, kXsoTcpcb = 0x20;
constexpr size_t round64(size_t n) { return (n + 7) & ~size_t{7}; }
constexpr size_t kInpItem = round64(sizeof(XInpcbN)) + round64(sizeof(XSocketN)) +
                            2 * round64(sizeof(XSockbufN)) + round64(sizeof(XSockstatN));

// Appends the records of host socket `fd` if it is one of `proto`'s (IPPROTO_TCP,
// IPPROTO_UDP, or IPPROTO_RAW for the raw and ICMP sockets XNU keeps with them).
bool pcb_records(int fd, int proto, uint64_t handle, uint64_t gen, int32_t pid, uint32_t uid,
                 std::vector<uint8_t>& out) {
  int dom = 0, type = 0, p = 0;
  socklen_t n = sizeof dom;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &n) || (dom != AF_INET && dom != AF_INET6)) return false;
  n = sizeof type;
  getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n);
  n = sizeof p;
  getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &p, &n);
  const bool raw = type == SOCK_RAW || p == IPPROTO_ICMP || p == IPPROTO_ICMPV6;
  if (proto == IPPROTO_RAW ? !raw : (raw || p != proto)) return false;

  sockaddr_storage local{}, remote{};
  socklen_t ll = sizeof local, rl = sizeof remote;
  getsockname(fd, reinterpret_cast<sockaddr*>(&local), &ll);
  const bool connected = getpeername(fd, reinterpret_cast<sockaddr*>(&remote), &rl) == 0;

  XInpcbN inp{};
  inp.len = sizeof inp;
  inp.kind = kXsoInpcb;
  inp.inpp = inp.ppcb = handle;
  inp.gencnt = gen;
  inp.proto = static_cast<uint8_t>(raw ? p : 0);
  auto put = [&](const sockaddr_storage& a, uint16_t& port, uint32_t (&addr)[4]) {
    if (a.ss_family == AF_INET) {
      auto& in = reinterpret_cast<const sockaddr_in&>(a);
      port = in.sin_port;
      memcpy(&addr[3], &in.sin_addr, 4);
    } else if (a.ss_family == AF_INET6) {
      auto& in6 = reinterpret_cast<const sockaddr_in6&>(a);
      port = in6.sin6_port;
      memcpy(addr, &in6.sin6_addr, 16);
    }
  };
  put(local, inp.lport, inp.laddr);
  if (connected) put(remote, inp.fport, inp.faddr);
  if (dom == AF_INET) {
    inp.vflag = 0x1;  // INP_IPV4
    int ttl = 0;
    n = sizeof ttl;
    if (!getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &n)) inp.ttl = static_cast<uint8_t>(ttl);
  } else {  // XNU tcp_usrreq.c, in6_pcb.c: a v4-mapped peer or address makes it IPv4's
    auto& l6 = reinterpret_cast<const sockaddr_in6&>(local).sin6_addr;
    auto& r6 = reinterpret_cast<const sockaddr_in6&>(remote).sin6_addr;
    int v6only = 0;
    n = sizeof v6only;
    getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, &n);
    if (connected) inp.vflag = IN6_IS_ADDR_V4MAPPED(&r6) ? 0x1 : 0x2;
    else if (IN6_IS_ADDR_V4MAPPED(&l6)) inp.vflag = 0x1;
    else inp.vflag = 0x2 | (IN6_IS_ADDR_UNSPECIFIED(&l6) && !v6only ? 0x1 : 0);
  }

  XSocketN so{};
  so.len = sizeof so;
  so.kind = kXsoSocket;
  so.so = so.pcb = handle;
  so.type = static_cast<int16_t>(type);
  so.protocol = raw ? p : proto;
  so.family = dom == AF_INET ? 2 : 30;
  so.uid = uid;
  so.last_pid = so.e_pid = pid;
  so.gencnt = gen;
  so.usecount = 1;
  if (connected) so.state |= 0x2;  // SS_ISCONNECTED

  XSockbufN rcv{}, snd{};
  rcv.len = snd.len = sizeof rcv;
  rcv.kind = kXsoRcvbuf;
  snd.kind = kXsoSndbuf;
  int v = 0;
  n = sizeof v;
  // Linux reports double the size asked for (its bookkeeping); XNU the size itself.
  if (!getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, &n)) rcv.hiwat = static_cast<uint32_t>(v / 2);
  n = sizeof v;
  if (!getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, &n)) snd.hiwat = static_cast<uint32_t>(v / 2);
  rcv.lowat = snd.lowat = 1;

  XSockstatN st{};
  st.len = sizeof st;
  st.kind = kXsoStats;

  XTcpcbN tcb{};
  if (proto == IPPROTO_TCP) {
    tcb.len = sizeof tcb;
    tcb.kind = kXsoTcpcb;
    tcp_info ti{};
    n = sizeof ti;
    if (!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &n) && ti.tcpi_state < sizeof tcp_endpoints::kDarwinStates) {
      tcb.state = tcp_endpoints::kDarwinStates[ti.tcpi_state];
      tcb.maxseg = ti.tcpi_snd_mss;
      tcb.snd_cwnd = ti.tcpi_snd_cwnd * ti.tcpi_snd_mss;
      tcb.snd_ssthresh = ti.tcpi_snd_ssthresh * ti.tcpi_snd_mss;
      tcb.rcv_wnd = ti.tcpi_rcv_space;
      if (tcb.state == 1) {  // a listener: its accept queue and backlog (Linux's TCP_INFO)
        so.options |= 0x2;   // SO_ACCEPTCONN
        so.qlen = static_cast<int16_t>(ti.tcpi_unacked);
        so.qlimit = static_cast<int16_t>(ti.tcpi_sacked);
      }
      // Best effort's traffic class: what Linux counts (from 4.1 and 4.2).
      if (n >= offsetof(tcp_info, tcpi_segs_in) + sizeof ti.tcpi_segs_in) {
        st.tc[0][0] = ti.tcpi_segs_in;
        st.tc[0][1] = ti.tcpi_bytes_received;
        st.tc[0][2] = ti.tcpi_segs_out;
        st.tc[0][3] = ti.tcpi_bytes_acked;
      }
    }
    if (tcb.state != 1) {
      if (ioctl(fd, FIONREAD, &v) == 0) rcv.cc = static_cast<uint32_t>(v);
      if (ioctl(fd, TIOCOUTQ, &v) == 0) snd.cc = static_cast<uint32_t>(v);
    }
  } else {
    if (ioctl(fd, FIONREAD, &v) == 0) rcv.cc = static_cast<uint32_t>(v);
    if (ioctl(fd, TIOCOUTQ, &v) == 0) snd.cc = static_cast<uint32_t>(v);
  }

  auto add = [&](const void* rec, size_t len) {
    const size_t at = out.size();
    out.resize(at + round64(len));
    memcpy(out.data() + at, rec, len);
  };
  add(&inp, sizeof inp);
  add(&so, sizeof so);
  add(&rcv, sizeof rcv);
  add(&snd, sizeof snd);
  add(&st, sizeof st);
  if (proto == IPPROTO_TCP) add(&tcb, sizeof tcb);
  return true;
}

// Calls f(fd, inode, guest pid, euid) once for every socket open in a guest process; `fd`
// is a borrowed copy for another process's socket.
template <typename F>
void each_socket(F f) {
  int32_t hosts[proc::kMaxProcs];
  const int nh = proc::host_pids(hosts, proc::kMaxProcs);
  const int32_t self = getpid(), caller = proc::self_pid();
  std::vector<uint64_t> seen;
  for (int i = 0; i < nh; ++i) {
    const int32_t pid = proc::guest_pid_of(hosts[i]);
    proc::Cred cred{};
    if (pid < 0 || !proc::cred_of_pid(pid, &cred)) continue;
    char dirpath[64];
    path::format_proc_pid(dirpath, sizeof dirpath, hosts[i], "/fd");
    DIR* dir = opendir(dirpath);
    if (!dir) continue;
    const int skip = hosts[i] == self ? dirfd(dir) : -1;
    while (dirent* ent = readdir(dir)) {
      if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
      const int fd = atoi(ent->d_name);
      if (is_hidden_fd(hosts[i] == self ? caller : pid, caller, fd, skip)) continue;
      char fpath[96];
      path::format_proc_pid_fd(fpath, sizeof fpath, hosts[i], fd);
      struct stat st{};
      if (stat(fpath, &st) || !S_ISSOCK(st.st_mode)) continue;
      if (std::find(seen.begin(), seen.end(), st.st_ino) != seen.end()) continue;
      seen.push_back(st.st_ino);
      const int borrowed = hosts[i] == self ? fd : pidfd::duplicate(hosts[i], fd);
      if (borrowed < 0) continue;
      f(borrowed, st.st_ino, pid, cred.euid);
      if (borrowed != fd) close(borrowed);
    }
    closedir(dir);
  }
}

// The records of every guest socket of `proto`, each socket once; returns how many.
int pcb_list(int proto, std::vector<uint8_t>& out) {
  int count = 0;
  each_socket([&](int fd, uint64_t ino, int32_t pid, uint32_t uid) {
    if (pcb_records(fd, proto, ino, count + 1, pid, uid, out)) ++count;
  });
  return count;
}

// net.systm records, XNU bsd/sys/kern_control_private.h and kern_event_private.h.
struct XKctlReg {
  uint32_t len, kind, id, reg_unit, flags;
  uint64_t kctlref;
  uint32_t recvbufsize, sendbufsize, lastunit, pcbcount;
  uint64_t connect, disconnect, send, send_list, setopt, getopt, rcvd;
  char name[96];
};
struct XKctlPcb {
  uint32_t len, kind;
  uint64_t kctpcb;
  uint32_t unit, kctlid;
  uint64_t kctlref;
  char kctlname[96];
};
struct XKevtPcb {
  uint32_t len, kind;
  uint64_t evtpcb;
  uint32_t vendor_code_filter, class_filter, subclass_filter;
};
static_assert(sizeof(XKctlReg) == 200 && offsetof(XKctlReg, kctlref) == 24 && offsetof(XKctlReg, name) == 104);
static_assert(sizeof(XKctlPcb) == 128 && offsetof(XKctlPcb, kctlname) == 32 && sizeof(XKevtPcb) == 32);
constexpr uint32_t kXsoKcreg = 0x40, kXsoKcb = 0x80, kXsoEvt = 0x100;
constexpr size_t kSystmItem = round64(sizeof(XSocketN)) + 2 * round64(sizeof(XSockbufN)) + round64(sizeof(XSockstatN));

// The live PF_SYSTEM sockets of `kind` (control sockets: connected ones), as XNU lists them
// (kctl_pcblist, kevt_pcblist), and the ids of the controls they are connected to.
int systm_list(uint32_t kind, std::vector<uint8_t>* out, std::vector<uint32_t>* ids = nullptr) {
  if (!systm::table) return 0;
  systm::Pcb pcbs[systm::kMaxPcbs];
  systm::Control controls[systm::kMaxControls];
  uint32_t ncontrols;
  {
    shm::Hold hold(systm::table->lock);
    memcpy(pcbs, systm::table->pcbs, sizeof pcbs);
    ncontrols = systm::table->ncontrols;
    memcpy(controls, systm::table->controls, sizeof controls);
  }
  int count = 0;
  each_socket([&](int fd, uint64_t ino, int32_t pid, uint32_t uid) {
    const systm::Pcb* p = nullptr;
    for (const auto& q : pcbs)
      if (q.kind == kind && q.ino == ino) { p = &q; break; }
    if (!p) return;
    ++count;
    if (ids) ids->push_back(p->id);
    if (!out) return;
    auto add = [&](const void* rec, size_t len) {
      const size_t at = out->size();
      out->resize(at + round64(len));
      memcpy(out->data() + at, rec, len);
    };
    uint32_t sendsize = 4096, recvsize = 32768;  // KEV_SNDSPACE, KEV_RECVSPACE
    if (kind == systm::kControl) {
      XKctlPcb k{};
      k.len = sizeof k;
      k.kind = kXsoKcb;
      k.kctpcb = ino;
      k.unit = p->unit;
      k.kctlid = p->id;
      k.kctlref = p->id;
      for (uint32_t i = 0; i < ncontrols; ++i)
        if (controls[i].id == p->id) {
          memcpy(k.kctlname, controls[i].name, sizeof k.kctlname);
          sendsize = controls[i].sendsize;
          recvsize = controls[i].recvsize;
        }
      add(&k, sizeof k);
    } else {
      XKevtPcb k{sizeof(XKevtPcb), kXsoEvt, ino, p->vendor, p->kev_class, p->subclass};
      add(&k, sizeof k);
    }
    int type = SOCK_DGRAM;
    socklen_t n = sizeof type;
    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n);
    XSocketN so{};
    so.len = sizeof so;
    so.kind = kXsoSocket;
    so.so = so.pcb = ino;
    so.type = static_cast<int16_t>(kind == systm::kEvent ? 3 : type);  // event sockets are SOCK_RAW
    so.protocol = kind == systm::kControl ? 2 : 1;  // SYSPROTO_CONTROL, SYSPROTO_EVENT
    so.family = 32;                                 // AF_SYSTEM
    so.uid = uid;
    so.last_pid = so.e_pid = pid;
    so.gencnt = ino;
    so.usecount = 1;
    if (kind == systm::kControl) so.state |= 0x2;  // SS_ISCONNECTED
    XSockbufN rcv{}, snd{};
    rcv.len = snd.len = sizeof rcv;
    rcv.kind = kXsoRcvbuf;
    snd.kind = kXsoSndbuf;
    rcv.hiwat = recvsize;  // what XNU reserves (soreserve); the host buffer is another size
    snd.hiwat = sendsize;
    rcv.lowat = snd.lowat = 1;
    int v = 0;
    if (ioctl(fd, FIONREAD, &v) == 0) rcv.cc = static_cast<uint32_t>(v);
    XSockstatN st{};
    st.len = sizeof st;
    st.kind = kXsoStats;
    add(&so, sizeof so);
    add(&rcv, sizeof rcv);
    add(&snd, sizeof snd);
    add(&st, sizeof st);
  });
  return count;
}

// Writes a list for sysctl's `a`: the header, the items and the header again (XNU's form
// for a reader to check that it did not change meanwhile; only the header when empty).
Sys list_out(const uint64_t* a, uint32_t n, uint64_t gen, size_t item, const std::vector<uint8_t>& items) {
  XInpGen head{sizeof(XInpGen), n, gen, gen};  // struct xsystmgen has the same layout
  uint64_t oldlen = 0;
  if (a[3] && !copy_in(&oldlen, a[3], sizeof oldlen)) return Sys::fail(d::EFAULT_);
  if (!a[2]) {
    // XNU estimates (n + n/8) items and no headers, which a phone's dozens of sockets
    // cover; with fewer here that would leave netstat short, so the headers are added.
    const uint64_t want = 2 * sizeof head + (n + n / 8 + 1) * item;
    if (a[3] && !idroid::trap::copy_out(a[3], &want, sizeof want)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (a[4]) return Sys::fail(d::EPERM_);
  std::vector<uint8_t> all(sizeof head);
  memcpy(all.data(), &head, sizeof head);
  if (n) {
    all.insert(all.end(), items.begin(), items.end());
    all.insert(all.end(), all.begin(), all.begin() + sizeof head);
  }
  const uint64_t len = std::min<uint64_t>(oldlen, all.size());
  if (!idroid::trap::copy_out(a[2], all.data(), len) || !idroid::trap::copy_out(a[3], &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return len < all.size() ? Sys::fail(d::ENOMEM_) : Sys::ok();
}

// A statistics structure: as much as fits, no ENOMEM (XNU kctl_getstat, kevt_getstat).
Sys stats_out(const uint64_t* a, const void* stats, uint64_t size) {
  if (a[4]) return Sys::fail(d::EPERM_);
  uint64_t len = size;
  if (a[2]) {
    if (!a[3] || !copy_in(&len, a[3], sizeof len)) return Sys::fail(d::EFAULT_);
    len = std::min(len, size);
    if (!idroid::trap::copy_out(a[2], stats, len)) return Sys::fail(d::EFAULT_);
  }
  if (a[3] && !idroid::trap::copy_out(a[3], &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}
}  // namespace

Sys pcblist_n(int proto, const uint64_t* a) {
  std::vector<uint8_t> items;
  const int n = pcb_list(proto, items);
  XInpGen head{sizeof(XInpGen), static_cast<uint32_t>(n), static_cast<uint64_t>(n), static_cast<uint64_t>(n)};
  const size_t item = kInpItem + (proto == IPPROTO_TCP ? round64(sizeof(XTcpcbN)) : 0);
  uint64_t oldlen = 0;
  if (a[3] && !copy_in(&oldlen, a[3], sizeof oldlen)) return Sys::fail(d::EFAULT_);
  if (!a[2]) {  // a size query: room for an eighth more, as XNU estimates
    const uint64_t want = 2 * sizeof head + (n + n / 8 + 1) * item;
    if (a[3] && !copy_out(a[3], &want, sizeof want)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (a[4]) return Sys::fail(d::EPERM_);
  std::vector<uint8_t> all(sizeof head);
  memcpy(all.data(), &head, sizeof head);
  if (n) {  // XNU ends a list with the header again, for a reader to check it was stable
    all.insert(all.end(), items.begin(), items.end());
    all.insert(all.end(), all.begin(), all.begin() + sizeof head);
  }
  const uint64_t len = std::min<uint64_t>(oldlen, all.size());
  if (!copy_out(a[2], all.data(), len) || !copy_out(a[3], &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return len < all.size() ? Sys::fail(d::ENOMEM_) : Sys::ok();
}

int pcbcount(int proto) {
  std::vector<uint8_t> items;
  return pcb_list(proto, items);
}

Sys systm_pcblist(bool control, const uint64_t* a) {
  std::vector<uint8_t> items;
  const uint32_t kind = control ? systm::kControl : systm::kEvent;
  const int n = systm_list(kind, a[2] ? &items : nullptr);
  const uint64_t gen = systm::table ? (control ? systm::table->kctl_gen : systm::table->kevt_gen) : 0;
  const size_t head = round64(control ? sizeof(XKctlPcb) : sizeof(XKevtPcb));
  return list_out(a, static_cast<uint32_t>(n), gen, head + kSystmItem, items);
}

Sys kctl_reg_list(const uint64_t* a) {
  if (!systm::table) return list_out(a, 0, 0, sizeof(XKctlReg), {});
  std::vector<uint32_t> ids;
  systm_list(systm::kControl, nullptr, &ids);
  std::vector<uint8_t> items;
  uint32_t n;
  uint64_t gen;
  {
    shm::Hold hold(systm::table->lock);
    n = systm::table->ncontrols;
    gen = systm::table->kctl_gen;
    for (uint32_t i = 0; i < n; ++i) {
      const systm::Control& c = systm::table->controls[i];
      XKctlReg r{};
      r.len = sizeof r;
      r.kind = kXsoKcreg;
      r.id = c.id;
      r.flags = c.flags;
      r.kctlref = c.id;
      r.recvbufsize = c.recvsize;
      r.sendbufsize = c.sendsize;
      for (const uint32_t id : ids) r.pcbcount += id == c.id;
      for (const auto& p : systm::table->pcbs)
        if (p.kind == systm::kControl && p.id == c.id) r.lastunit = std::max(r.lastunit, p.unit);
      memcpy(r.name, c.name, sizeof r.name);
      const size_t at = items.size();
      items.resize(at + sizeof r);
      memcpy(items.data() + at, &r, sizeof r);
    }
  }
  return list_out(a, n, gen, sizeof(XKctlReg), items);
}

int systm_pcbcount(bool control) { return systm_list(control ? systm::kControl : systm::kEvent, nullptr); }

Sys systm_stats(bool control, const uint64_t* a) {
  uint64_t st[14] = {};  // struct kctlstat (14 counters) or struct kevtstat (its first 7)
  const int live = systm_pcbcount(control);
  if (systm::table) {
    shm::Hold hold(systm::table->lock);
    if (control) {
      st[0] = st[1] = systm::table->ncontrols;  // kcs_reg_total, kcs_reg_count: none unregister
      st[2] = live;
      st[3] = systm::table->kctl_gen;
      st[4] = systm::table->connections;
    } else {
      // shortcut: kes_posted and the failure counters stay 0, nothing counts the events
      // wifi.cpp delivers; count them there if a tool ever reads them.
      st[0] = live;
      st[1] = systm::table->kevt_gen;
    }
  }
  return stats_out(a, st, control ? 14 * 8 : 7 * 8);
}

// Frees the systm table entries for sockets no guest process has open any more.
void systm_sweep() {
  if (!systm::table) return;
  std::vector<uint64_t> live;
  each_socket([&](int, uint64_t ino, int32_t, uint32_t) { live.push_back(ino); });
  shm::Hold hold(systm::table->lock);
  for (systm::Pcb& p : systm::table->pcbs)
    if (p.kind && std::find(live.begin(), live.end(), p.ino) == live.end()) p.kind = systm::kFree;
}

// proc_info_extended_id(callnum, pid, flavor, flags, ext_id, arg, buffer, buffersize): the
// same queries, answered only if the pid still names the process the caller means
// (PIF_COMPARE_IDVERSION 1: ext_id is its idversion; PIF_COMPARE_UNIQUEID 2: its unique
// id). Here every process has idversion 1 and its pid as unique id.
Sys proc_info(Ctx&, const uint64_t* a);
Sys proc_info_extended_id(Ctx& c, const uint64_t* a) {
  uint32_t flags = static_cast<uint32_t>(a[3]);
  if ((flags & 3) == 3) return Sys::fail(d::EINVAL_);
  if (static_cast<int>(a[0]) == 2) {
    int32_t pid = static_cast<int32_t>(a[1]) ? static_cast<int32_t>(a[1]) : proc::self_pid();
    if (((flags & 1) && a[4] != 1) || ((flags & 2) && a[4] != static_cast<uint64_t>(pid))) return Sys::fail(d::ESRCH_);
  }
  const uint64_t b[6] = {a[0], a[1], a[2], a[5], a[6], a[7]};
  return proc_info(c, b);
}

// proc_info(callnum, pid, flavor, arg, buffer, buffersize)
Sys proc_info(Ctx&, const uint64_t* a) {
  int call = static_cast<int>(a[0]);
  int pid = static_cast<int>(a[1]);
  int flavor = static_cast<int>(a[2]);
  uint64_t buf = a[4], cap = a[5];
  const int32_t caller = proc::self_pid();
  int self = caller;
  int32_t target_ppid = 0;
  char target_path[path::kMax] = {};
  if (call == 2) {
    // Any process in the table: answers are about it (`self` below means the target).
    int32_t t = pid ? pid : self;
    if (!proc::path_of(t, target_path, sizeof target_path)) return Sys::fail(d::ESRCH_);
    target_ppid = proc::ppid_of(t);
    self = t;
    pid = t;
  }
  switch (call) {
    case 1: {  // LISTPIDS
      int32_t bufsize = static_cast<int32_t>(cap);
      // proc_listpids passes the selection type in the pid argument and value in flavor.
      // Keep non-root iOS callers restricted to themselves, matching iOS sandboxing.
      if ((!identity::ios() || proc::cred().euid == 0) &&
          (pid == 1 || pid == 2 || pid == 4 || pid == 5 || pid == 6)) {
        int32_t pids[proc::kMaxProcs];
        int count = proc::filter_pids(pid, static_cast<uint32_t>(flavor), pids);
        if (!buf) return Sys::ok((count + 20) * sizeof(int32_t));
        if (bufsize < static_cast<int32_t>(sizeof(int32_t))) return Sys::fail(d::ENOMEM_);
        size_t fit = static_cast<size_t>(bufsize) / sizeof(int32_t);
        if (fit < static_cast<size_t>(count)) count = static_cast<int>(fit);
        size_t bytes = static_cast<size_t>(count) * sizeof(int32_t);
        if (bytes && !idroid::trap::copy_out(buf, pids, bytes)) return Sys::fail(d::EFAULT_);
        return Sys::ok(bytes);
      }
      if (!buf) return Sys::ok(4 * 64);
      int32_t p = caller;
      return copy_out(buf, cap, &p, 4);
    }
    case 2: {  // PIDINFO
      if (pid != self && pid != 0) return Sys::fail(d::ESRCH_);
      proc::Cred cr{};
      proc::cred_of_pid(pid, &cr);  // the target's ids
      // struct proc_bsdinfo (136 bytes) and struct proc_taskinfo (96 bytes), as XNU lays them
      // out; PROC_PIDTASKALLINFO is the one followed by the other.
      auto bsdinfo = [&](uint8_t* b) {
        uint32_t v[12] = {0x10 /*LP64*/ | proc::pcontrol_flags(pid), 2 /*SRUN*/, 0, static_cast<uint32_t>(self),
                          static_cast<uint32_t>(target_ppid), cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid,
                          cr.svgid};
        memcpy(b, v, 48);
        strncpy(reinterpret_cast<char*>(b + 48), exe_name(target_path), 16);
        strncpy(reinterpret_cast<char*>(b + 64), exe_name(target_path), 32);
        if (d::g_macos_ssv) {
          uint32_t nfiles = visible_fd_count(pid, caller);
          memcpy(b + 96, &nfiles, 4);
        }
        uint32_t pgid = static_cast<uint32_t>(self);
        memcpy(b + 100, &pgid, 4);
        // pbi_start_tvsec and pbi_start_tvusec: when the process started.
        int64_t sec;
        int32_t usec;
        if (!proc::start_time_of(self, &sec, &usec)) {
          sec = static_cast<int64_t>(g_start);
          usec = 0;
        }
        const uint64_t tv[2] = {static_cast<uint64_t>(sec), static_cast<uint64_t>(usec)};
        memcpy(b + 120, tv, 16);
      };
      auto taskinfo = [pid](uint8_t* b) {
        uint8_t task[96] = {};
        uint64_t vsz = 1ull << 32, rsz = 64ull << 20;
        memcpy(task, &vsz, 8);
        memcpy(task + 8, &rsz, 8);
        int hp = proc::host_pid_of(pid);
        task_counters(hp, task);
        proc::Memory m{};
        if (proc::memory(hp, m)) {
          uint32_t csw = static_cast<uint32_t>(m.csw);
          memcpy(task + 80, &csw, 4);  // pti_csw
        }
        memcpy(b, task, sizeof task);
      };
      switch (flavor) {
        case 1: {  // PROC_PIDLISTFDS: array of { int32_t proc_fd; uint32_t proc_fdtype; }
          int hp = proc::host_pid_of(pid);
          if (hp <= 0) return Sys::fail(d::ESRCH_);
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          int32_t bufsize = static_cast<int32_t>(cap);
          if (buf && bufsize < 0) return Sys::fail(d::ENOMEM_);
          char dirpath[64];
          path::format_proc_pid(dirpath, sizeof dirpath, hp, "/fd");
          DIR* dir = opendir(dirpath);
          if (!dir) return Sys::ok(0);
          struct FdEnt { int32_t fd; uint32_t type; };
          std::vector<FdEnt> fds;
          const int self_dir_fd = (pid == caller) ? dirfd(dir) : -1;
          while (dirent* ent = readdir(dir)) {
            int fd = -1;
            if (!parse_fd_name(ent->d_name, &fd)) continue;
            if (is_hidden_fd(pid, caller, fd, self_dir_fd)) continue;
            char fpath[96];
            path::format_proc_pid_fd(fpath, sizeof fpath, hp, fd);
            struct stat st{};
            if (stat(fpath, &st) != 0) continue;
            fds.push_back({fd, fd_type_of(st)});
          }
          closedir(dir);
          size_t total = fds.size() * sizeof(FdEnt);
          if (!buf) return Sys::ok(total);
          size_t fit = (static_cast<size_t>(bufsize) / sizeof(FdEnt)) * sizeof(FdEnt);
          if (fit > total) fit = total;
          if (fit && !idroid::trap::copy_out(buf, fds.data(), fit)) return Sys::fail(d::EFAULT_);
          return Sys::ok(fit);
        }
        case 2: {  // PROC_PIDTASKALLINFO: proc_bsdinfo, then proc_taskinfo
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint8_t b[136 + 96] = {};
          bsdinfo(b);
          taskinfo(b + 136);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 3: {  // PROC_PIDTBSDINFO
          uint8_t b[136] = {};
          bsdinfo(b);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 13: {  // PROC_PIDT_SHORTBSDINFO
          uint8_t b[64] = {};
          uint32_t v[4] = {static_cast<uint32_t>(self), static_cast<uint32_t>(target_ppid),
                           static_cast<uint32_t>(self), 2};
          memcpy(b, v, 16);
          strncpy(reinterpret_cast<char*>(b + 16), exe_name(target_path), 16);
          uint32_t tail[7] = {0x10 /*LP64*/ | proc::pcontrol_flags(pid), cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid, cr.svgid};
          memcpy(b + 32, tail, sizeof tail);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 11: {  // PROC_PIDPATHINFO: copies the NUL-terminated path and returns 0
          size_t len = strlen(target_path) + 1;
          int32_t bufsize = static_cast<int32_t>(cap);
          if (bufsize < 0 || static_cast<size_t>(bufsize) < len) return Sys::fail(d::ENOMEM_);
          if (!idroid::trap::copy_out(buf, target_path, len)) return Sys::fail(d::EFAULT_);
          return Sys::ok(0);
        }
        case 18: {  // PROC_PIDT_BSDINFOWITHUNIQID: proc_bsdinfo + proc_uniqidentifierinfo
          uint8_t b[192] = {};
          bsdinfo(b);
          uint64_t uniq = static_cast<uint64_t>(self);
          uint64_t parent = target_ppid > 0 ? static_cast<uint64_t>(target_ppid) : 0;
          int32_t version = 1;
          memcpy(b + 136 + 16, &uniq, 8);
          memcpy(b + 136 + 24, &parent, 8);
          memcpy(b + 136 + 32, &version, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 17: {  // PROC_PIDUNIQIDENTIFIERINFO: uuid, uniqueid, puniqueid, idversion
          uint8_t b[56] = {};
          uint64_t uniq = static_cast<uint64_t>(self);
          uint64_t puniq = target_ppid > 0 ? static_cast<uint64_t>(target_ppid) : 0;
          memcpy(b + 16, &uniq, 8);
          memcpy(b + 24, &puniq, 8);
          int32_t idv = 1;
          memcpy(b + 32, &idv, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 4: {  // PROC_PIDTASKINFO
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint8_t b[96] = {};
          taskinfo(b);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 8: case 22: case 23: case 31: {  // PROC_PIDREGIONPATHINFO[2|3]: proc_regioninfo (96) + vnode_info_path (1176)
          // bsd/sys/proc_info.h: flavors 8/22 take a starting guest address in arg; flavor 23
          // searches mapped vnodes matching the guest filesystem identifier (dev_t) in arg.
          // Flavor 31 (PROC_PIDREGIONPATH): like 22, but fills struct proc_regionpath.
          int hp = proc::host_pid_of(pid);
          if (hp <= 0) return Sys::fail(d::ESRCH_);
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint64_t want = a[3];
          char mpath[64];
          path::format_proc_pid(mpath, sizeof mpath, hp, "/maps");
          int fd = open(mpath, O_RDONLY | O_CLOEXEC);
          if (fd < 0) return Sys::fail(d::ESRCH_);
          uint8_t b[96 + 1176] = {};
          bool found = false;
          const uint64_t glo = vm::kGuestLo, ghi = vm::guest_hi();
          auto check_vma = [&](uint64_t lo, uint64_t hi, uint64_t off, int prot, bool shared,
                               const char* p) -> bool {
            if (lo >= ghi) return false;
            if (hi <= glo) return true;
            if (flavor != 23 && hi <= want) return true;
            if (prot == 0) return true;
            while (*p == ' ' || *p == '\t') ++p;
            char name[512] = {};
            if (*p == '/') {
              size_t len = strcspn(p, "\r\n");
              if (len >= sizeof name) len = sizeof name - 1;
              memcpy(name, p, len);
              name[len] = 0;
            }
            const char* fpath = loader::cache_region_path(name, lo, hi, off);
            if (!fpath[0] && (flavor == 22 || flavor == 23 || flavor == 31)) return true;
            struct stat st{};
            bool have_stat = fpath[0] && stat(fpath, &st) == 0;
            if (flavor == 23) {
              if (!have_stat) return true;
              int32_t dev = volume_dev(fpath);
              if (dev < 0 || static_cast<uint64_t>(static_cast<uint32_t>(dev)) != want) return true;
            }
            if (flavor == 31) {
              uint64_t sz = hi - lo;
              memcpy(b + 0, &lo, 8);
              memcpy(b + 8, &sz, 8);
              host_to_guest_path(fpath, reinterpret_cast<char*>(b + 16), 1024);
              found = true;
              return false;
            }
            uint32_t uprot = static_cast<uint32_t>(prot);
            uint32_t max_prot = 7, inh = 1;
            uint32_t flags = shared ? 1u : 0u;
            uint64_t sz = hi - lo;
            uint32_t share_mode = shared ? 4u : 2u;
            memcpy(b + 0, &uprot, 4);
            memcpy(b + 4, &max_prot, 4);
            memcpy(b + 8, &inh, 4);
            memcpy(b + 12, &flags, 4);
            memcpy(b + 16, &off, 8);
            memcpy(b + 60, &share_mode, 4);  // pri_share_mode
            memcpy(b + 80, &lo, 8);          // pri_address
            memcpy(b + 88, &sz, 8);          // pri_size
            if (fpath[0]) {
              if (have_stat) {
                fill_vinfo_stat(b + 96, st, fpath);
                int vtype = vnode_type_of(st.st_mode);
                memcpy(b + 96 + 136, &vtype, 4);
              }
              host_to_guest_path(fpath, reinterpret_cast<char*>(b + 96 + 152), 1024);
            }
            found = true;
            return false;
          };
          const uint64_t start = (flavor == 23) ? glo : (want > glo ? want : glo);
          const uint64_t qflags =
              (flavor == 22 || flavor == 23 || flavor == 31) ? PROCMAP_QUERY_FILE_BACKED_VMA : 0;
          memobj::scan_maps_fd(fd, start, check_vma, qflags);
          close(fd);
          if (!found) return Sys::fail(d::EINVAL_);
          if (flavor == 31) return copy_out(buf, cap, b, 16 + 1024);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 9: {  // PROC_PIDVNODEPATHINFO: pvi_cdir (1176) + pvi_rdir (1176)
          int hp = proc::host_pid_of(pid);
          if (hp <= 0) return Sys::fail(d::ESRCH_);
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint8_t b[1176 * 2] = {};
          auto fill_stat = [](uint8_t* dst, const char* hpath) {
            struct stat st{};
            if (hpath && stat(hpath, &st) == 0) {
              fill_vinfo_stat(dst, st, hpath);
              int vtype = vnode_type_of(st.st_mode);
              memcpy(dst + 136, &vtype, 4);
            }
          };
          char gcwd[512] = "/";
          if (pid == caller) {
            snprintf(gcwd, sizeof gcwd, "%s", path::process_cwd());
          } else {
            proc::cwd_of(pid, gcwd, sizeof gcwd);
          }
          snprintf(reinterpret_cast<char*>(b + 152), 1024, "%s", gcwd);
          char hcwd[path::kMax];
          if (path::resolve(gcwd, true, hcwd) == 0) fill_stat(b, hcwd);
          else fill_stat(b, path::root());
          snprintf(reinterpret_cast<char*>(b + 1176 + 152), 1024, "/");
          fill_stat(b + 1176, path::root());
          return copy_out(buf, cap, b, sizeof b);
        }
        case 30: {  // PROC_PIDPLATFORMINFO: the platform the binary was built for
          uint32_t platform = loader::g_platform;
          return copy_out(buf, cap, &platform, 4);
        }
        case 20: {  // PROC_PIDCOALITIONINFO: resource and jetsam coalition ids, then reserved
          uint64_t ids[2] = {1, 2};
          proc::coalition_of_pid(pid, ids);
          uint64_t b[5] = {ids[0], ids[1], 0, 0, 0};
          return copy_out(buf, cap, b, sizeof b);
        }
        default:
          if (flavor == 24 || flavor == 25) return Sys::fail(d::ESRCH_);  // no exit reason yet
          ILOG(kMissing, "proc_info pidinfo flavor %d", flavor);
          return Sys::fail(d::ENOTSUP_);
      }
    }
    case 3: {  // PROC_INFO_CALL_PIDFDINFO(pid, flavor, fd, buffer, buffersize)
      int32_t t = pid ? pid : caller;
      int hp = proc::host_pid_of(t);
      if (hp <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(t, caller)) return Sys::fail(d::EPERM_);
      int fd = static_cast<int>(a[3]);
      if (is_hidden_fd(t, caller, fd))
        return Sys::fail(d::EBADF_);
      char fpath[96];
      path::format_proc_pid_fd(fpath, sizeof fpath, hp, fd);
      struct stat st{};
      if (stat(fpath, &st) != 0) return Sys::fail(d::EBADF_);
      uint32_t actual_type = fd_type_of(st);
      if (flavor == 1 || flavor == 2) {  // PROC_PIDFDVNODEINFO / PROC_PIDFDVNODEPATHINFO
        if (actual_type != 1) return Sys::fail(d::EBADF_);
        uint8_t b[24 + 152 + 1024] = {};
        memcpy(b + 16, &actual_type, 4);
        char link[path::kMax];
        ssize_t n = readlink(fpath, link, sizeof link - 1);
        link[n > 0 ? n : 0] = 0;
        fill_vinfo_stat(b + 24, st, link);
        int vtype = vnode_type_of(st.st_mode);
        memcpy(b + 24 + 136, &vtype, 4);
        if (flavor == 2 && n > 0) host_to_guest_path(link, reinterpret_cast<char*>(b + 24 + 152), 1024);
        size_t sz = flavor == 1 ? (24 + 152) : (24 + 152 + 1024);
        return copy_out(buf, cap, b, sz);
      }
      if (flavor == 3) {  // PROC_PIDFDSOCKETINFO: proc_fileinfo (24) + socket_info (768) = 792 (bsd/sys/proc_info.h)
        if (!S_ISSOCK(st.st_mode)) return Sys::fail(d::ENOTSOCK_);
        uint8_t b[24 + 768] = {};
        uint32_t ftype = 2;
        memcpy(b + 16, &ftype, 4);
        fill_vinfo_stat(b + 24, st);
        uint64_t handle = static_cast<uint64_t>(st.st_ino);
        memcpy(b + 24 + 136, &handle, 8);  // soi_so
        int family = 0;                    // AF_UNSPEC when remote metadata is unavailable
        int stype = 0, proto = 0, kind = 0;  // SOCKINFO_GENERIC
        if (t == caller) {
          int hdom = 0;
          socklen_t slen = sizeof hdom;
          if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &hdom, &slen) == 0) {
            if (hdom == AF_UNIX) { family = 1; kind = 3 /*SOCKINFO_UN*/; }
            else if (hdom == AF_INET) { family = 2; kind = 1 /*SOCKINFO_IN*/; }
            else if (hdom == AF_INET6) { family = 30; kind = 1 /*SOCKINFO_IN*/; }
          }
          slen = sizeof stype;
          if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0) stype = 0;
          slen = sizeof proto;
          if (getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &slen) != 0) proto = 0;
          if (kind == 1 && stype == SOCK_STREAM) kind = 2;  // SOCKINFO_TCP
          if (proto == IPPROTO_TCP) tcp_endpoints::connected(fd);
        }
        tcp_endpoints::Tuple tcp{};
        if (tcp_endpoints::lookup(st, tcp)) {
          // bsd/sys/proc_info.h: socket_info.soi_proto.pri_tcp, with
          // network-order ports and IPv4 in the last four bytes of in4in6_addr.
          family = tcp.family == AF_INET ? 2 : 30;
          stype = SOCK_STREAM;
          proto = IPPROTO_TCP;
          kind = 2;
          uint8_t* ip = b + 24 + 240;
          const int32_t foreign = tcp.remote_port, local = tcp.local_port;
          memcpy(ip, &foreign, 4);
          memcpy(ip + 4, &local, 4);
          ip[24] = tcp.family == AF_INET ? 1 : 2;
          memcpy(ip + 32, &tcp.remote, 16);
          memcpy(ip + 48, &tcp.local, 16);
          memcpy(b + 24 + 144, &handle, 8);  // soi_pcb
          b[24 + 168] = tcp.state == 4 ? 2 : 0;  // SOI_S_ISCONNECTED
          ip[80] = tcp.state;                    // tcpsi_state
        }
        memcpy(b + 24 + 152, &stype, 4);   // soi_type
        memcpy(b + 24 + 156, &proto, 4);   // soi_protocol
        memcpy(b + 24 + 160, &family, 4);  // soi_family
        memcpy(b + 24 + 232, &kind, 4);    // soi_kind
        return copy_out(buf, cap, b, sizeof b);
      }
      if (flavor == 6) {  // PROC_PIDFDPIPEINFO: proc_fileinfo (24) + pipe_info (160)
        if (!S_ISFIFO(st.st_mode)) return Sys::fail(d::EBADF_);
        uint8_t b[24 + 160] = {};
        uint32_t ftype = 6;
        memcpy(b + 16, &ftype, 4);
        fill_vinfo_stat(b + 24, st);
        uint64_t handle = static_cast<uint64_t>(st.st_ino);
        memcpy(b + 24 + 136, &handle, 8);
        return copy_out(buf, cap, b, sizeof b);
      }
      if (flavor == 7) {  // PROC_PIDFDKQUEUEINFO: proc_fileinfo (24) + kqueue_info (144)
        if (actual_type != 5) return Sys::fail(d::EBADF_);
        uint8_t b[24 + 144] = {};
        uint32_t ftype = 5;
        memcpy(b + 16, &ftype, 4);
        fill_vinfo_stat(b + 24, st);
        return copy_out(buf, cap, b, sizeof b);
      }
      return Sys::fail(d::ENOTSUP_);
    }
    case 9: {  // PIDRUSAGE: each rusage_info version extends the preceding one.
      static const uint32_t kSizes[7] = {96, 144, 160, 248, 296, 304, 464};
      if (flavor < 0 || flavor > 6) return Sys::fail(d::EINVAL_);
      if (pid <= 0) return Sys::fail(d::ESRCH_);
      int hp = proc::host_pid_of(pid);
      if (hp <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
      uint64_t usage[58] = {};
      uint8_t task[96] = {};
      task_counters(hp, task, false);
      memcpy(usage + 2, task + 16, 16);  // user and system time in Mach ticks
      memcpy(usage + 6, task + 56, 4);   // pageins
      proc::Memory m{};
      if (proc::memory(hp, m)) {
        usage[7] = m.locked;
        usage[8] = m.resident;
        usage[9] = m.footprint();
      }
      usage[10] = proc::start_abstime_of(pid);  // ri_proc_start_abstime
      if (flavor >= 2) {
        auto io = proc::disk_io(hp);
        usage[18] = io.read;
        usage[19] = io.written;
        if (flavor >= 3) {
          uint64_t u = 0, s = 0;
          memcpy(&u, task + 16, 8);
          memcpy(&s, task + 24, 8);
          usage[20] = u + s;  // ri_cpu_time_qos_default
          if (flavor >= 4) {
            usage[29] = io.written;    // ri_logical_writes
            usage[30] = m.peak;        // ri_lifetime_max_phys_footprint
            usage[33] = (u + s) * 40;  // ri_billed_energy (nanojoules)
          }
        }
      }
      return idroid::trap::copy_out(buf, usage, kSizes[flavor]) ? Sys::ok() : Sys::fail(d::EFAULT_);
    }
    case 0xb: {  // PROC_INFO_CALL_LISTCOALITIONS: pid=flavor (1=all, 2=single), flavor=coaltype
      const uint32_t euid = proc::cred().euid;
      if (identity::ios() && euid != 0) return Sys::fail(d::EPERM_);
      int coal_type = (pid == 1) ? -1 : (pid == 2 ? flavor : -2);
      if (coal_type == -2) return Sys::fail(d::EINVAL_);
      int32_t bufsize = static_cast<int32_t>(cap);
      if (buf && bufsize < 0) return Sys::fail(d::ENOMEM_);
      proc::CoalitionEntry entries[proc::kMaxProcs * 2];
      int count = proc::list_coalitions(coal_type, euid != 0, euid, entries, proc::kMaxProcs * 2);
      size_t total = static_cast<size_t>(count) * sizeof(proc::CoalitionEntry);
      if (!buf || !bufsize) return Sys::ok(total);
      size_t fit = (static_cast<size_t>(bufsize) / sizeof(proc::CoalitionEntry)) * sizeof(proc::CoalitionEntry);
      if (fit > total) fit = total;
      if (fit && !idroid::trap::copy_out(buf, entries, fit)) return Sys::fail(d::EFAULT_);
      return Sys::ok(fit);
    }
    case 7: {  // PROC_INFO_CALL_TERMINATE: libproc's proc_terminate
      // XNU chooses SIGKILL for a tracked, clean process and SIGTERM otherwise, sends the
      // signal, and returns it as proc_info's result. iDroid does not track memorystatus
      // dirty state, so take the clean-process path launchd expects for the prelogin jobs.
      if (pid <= 0) return Sys::fail(d::EINVAL_);
      if (pid == caller) return Sys::fail(d::EPERM_);
      // XNU finds the process before checking whether the caller may signal it.
      if (proc::host_pid_of(pid) <= 0) return Sys::fail(d::ESRCH_);
      if (!can_signal(pid, caller)) return Sys::fail(d::EPERM_);
      int error = proc::terminate_process(pid);
      if (error) return Sys::fail(error);
      return Sys::ok(SIGKILL);
    }
    case 5:   // SETCONTROL
      // PROC_SELFSET_PCONTROL: only for the caller itself (XNU proc_info.c).
      if (flavor == 1) {
        if (pid != self) return Sys::fail(d::EINVAL_);
        const int e = proc::set_pcontrol(static_cast<uint32_t>(a[3]));
        return e ? Sys::fail(e) : Sys::ok();
      }
      return Sys::ok();
    case 8:   // DIRTYCONTROL
    case 0xe: // UDATA_INFO
      return Sys::ok();
    case 0xf:  // PROC_INFO_CALL_SET_DYLD_IMAGES (XNU bsd/kern/proc_info.c)
      // Record the caller's address as an opaque value, including NULL. No copyin.
      if (pid != self || !proc::update_dyld_info(buf, static_cast<uint32_t>(cap)))
        return Sys::fail(d::EINVAL_);
      return Sys::ok();
    default:
      ILOG(kMissing, "proc_info call %d flavor %d", call, flavor);
      return Sys::fail(d::ENOTSUP_);
  }
}

}  // namespace idroid::trap

namespace idroid::systm {
void sweep() { trap::systm_sweep(); }
}  // namespace idroid::systm
