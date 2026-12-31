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
#include <atomic>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <string>
#include <optional>
#include <vector>

#include "commpage.h"
#include "darwin.h"
#include "cpu_topo.h"
#include "fileport.h"
#include "gpu.h"
#include "identity.h"
#include "if_address.h"
#include "ipc.h"
#include "kevent.h"
#include "loader.h"
#include "log.h"
#include "maps_reader.h"
#include "open_guard.h"
#include "path.h"
#include "pidfd.h"
#include "systm.h"
#include "proc_stat_parse.h"
#include "trap.h"
#include "tcp_endpoints.h"
#include "signals.h"
#include "threads.h"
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

void copy_comm(uint8_t* dst, size_t cap, const char* src) {
  size_t len = strnlen(src, cap - 1);
  memcpy(dst, src, len);
  dst[len] = '\0';
}

time_t g_start = time(nullptr);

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
    if (!proc_stat::next_stat_tok(p, lim, &ts, &te)) return;
    switch (field) {
      case 10: if (!proc_stat::parse_u64_tok(ts, te, &minor)) return; break;
      case 12: if (!proc_stat::parse_u64_tok(ts, te, &major)) return; break;
      case 14: if (!proc_stat::parse_u64_tok(ts, te, &user)) return; break;
      case 15: if (!proc_stat::parse_u64_tok(ts, te, &system)) return; break;
      case 20: {
        int64_t t = 0;
        if (!proc_stat::parse_i64_tok(ts, te, &t)) return;
        threads = proc_stat::clamp_thread_count(t);
        break;
      }
      case 23: if (!proc_stat::parse_u64_tok(ts, te, &size)) return; break;
      case 24: if (!proc_stat::parse_i64_tok(ts, te, &pages)) return; break;
      default: break;
    }
  }
  const uint64_t hz = static_cast<uint64_t>(clk_tck);
  const uint64_t freq = commpage::frequency();
  uint64_t rsz = proc_stat::pages_to_bytes(pages, static_cast<uint64_t>(page_size));
  uint64_t gv = want_vsize ? proc::guest_vsize(hp) : 0;
  uint64_t values[] = {gv ? gv : rsz, rsz,
                       proc_stat::ticks_to_counter(user, freq, hz),
                       proc_stat::ticks_to_counter(system, freq, hz)};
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

// struct vinfo_stat (Darwin sys/proc_info.h). host_path, where given, is the file's: XNU fills
// this from the same attributes as stat, so it is what the guest's stat answers. fd: that file
// opened by this process, or -1.
void fill_vinfo_stat(uint8_t* dst, const struct stat& st, const char* host_path = nullptr, int fd = -1) {
  d::stat64_ s{};
  if (host_path) s = stat_of_file(host_path, st, fd);
  else d::stat_from_linux(st, &s);
  memcpy(dst + 0, &s.dev, 4);
  memcpy(dst + 4, &s.mode, 2);
  memcpy(dst + 6, &s.nlink, 2);
  memcpy(dst + 8, &s.ino, 8);
  memcpy(dst + 16, &s.uid, 4);
  memcpy(dst + 20, &s.gid, 4);
  memcpy(dst + 24, &s.atime, 16);
  memcpy(dst + 40, &s.mtime, 16);
  memcpy(dst + 56, &s.ctime, 16);
  memcpy(dst + 72, &s.birthtime, 16);
  memcpy(dst + 88, &s.size, 8);
  memcpy(dst + 96, &s.blocks, 8);
  memcpy(dst + 104, &s.blksize, 4);
  memcpy(dst + 108, &s.flags, 4);
  memcpy(dst + 112, &s.gen, 4);
  memcpy(dst + 116, &s.rdev, 4);
}

// The file a path names, held open without opening it. The guest cannot close or replace the
// descriptor, nor a fork's child keep it (open_guard.h).
class HeldFile {
 public:
  explicit HeldFile(const char* host_path) {
    Hold hold(g_open_lock);
    fd_ = open(host_path, O_PATH | O_CLOEXEC);
    if (fd_ >= 0) g_pending_opens.push_back(fd_);
    else err_ = errno;
  }
  ~HeldFile() {
    if (fd_ < 0) return;
    Hold hold(g_open_lock);
    std::erase(g_pending_opens, fd_);
    close(fd_);
  }
  HeldFile(const HeldFile&) = delete;
  HeldFile& operator=(const HeldFile&) = delete;
  int fd() const { return fd_; }
  int err() const { return err_; }  // where fd() is -1

 private:
  int fd_;
  int err_ = 0;
};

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
struct XUnpcbN {  // bsd/sys/unpcb.h struct xunpcb_n
  uint32_t len, kind;
  uint64_t unpp, vnode, ino, conn, refs, reflink;
  int32_t cc, mbcnt, flags;
  uint64_t gencnt;
  uint8_t addr[256], caddr[256];  // sockaddr_un: its own, its peer's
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
struct XSockGen {  // bsd/net/route_private.h struct xrtsockgen, bsd/sys/vsock.h struct xvsockpgen
  uint64_t len, count, gen, sogen;
};
struct XRouteSockPcb {  // bsd/net/route_private.h struct xrtsockpcb
  uint32_t len, kind;
  uint64_t gencnt;
  uint16_t family, protocol;
  uint8_t faddr[256], laddr[256];
};
static_assert(sizeof(XUnpcbN) == 588 && offsetof(XUnpcbN, addr) == 76);
static_assert(sizeof(XRouteSockPcb) == 536 && offsetof(XRouteSockPcb, faddr) == 20);
static_assert(sizeof(XInpGen) == 24 && sizeof(XInpcbN) == 104 && offsetof(XInpcbN, faddr) == 48);
static_assert(sizeof(XSocketN) == 104 && offsetof(XSocketN, pgid) == 56 && offsetof(XSocketN, gencnt) == 76);
static_assert(sizeof(XSockbufN) == 32 && sizeof(XSockstatN) == 136);
static_assert(sizeof(XTcpcbN) == 204 && offsetof(XTcpcbN, state) == 36 && offsetof(XTcpcbN, maxseg) == 132);

constexpr uint32_t kXsoSocket = 0x1, kXsoRcvbuf = 0x2, kXsoSndbuf = 0x4, kXsoStats = 0x8,
                   kXsoInpcb = 0x10, kXsoTcpcb = 0x20, kXsoUnpcb = 0x200, kXsoRoutepcb = 0x400;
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
  netif::to_guest(local);
  netif::to_guest(remote);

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

// The live local (AF_UNIX) sockets of every guest process, or with `route` its PF_ROUTE ones, as
// XNU lists them (unp_pcblist_n, route_pcblist); returns how many, of both types for local ones.
int local_list(bool route, bool stream, std::vector<uint8_t>* out) {
  std::vector<uint64_t> systm_inos;  // PF_SYSTEM sockets are local ones on the host too
  if (systm::table) {
    shm::Hold hold(systm::table->lock);
    for (const auto& p : systm::table->pcbs)
      if (p.kind) systm_inos.push_back(p.ino);
  }
  int count = 0;
  each_socket([&](int fd, uint64_t ino, int32_t pid, uint32_t uid) {
    int type = 0, v = 0;
    socklen_t n = sizeof type;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) || (type != SOCK_STREAM && type != SOCK_DGRAM)) return;
    uint8_t name[256], peer[256];
    const LocalSocket kind = net_local_socket(fd, name, peer);
    if (kind != (route ? LocalSocket::kRoute : LocalSocket::kLocal)) return;
    if (std::find(systm_inos.begin(), systm_inos.end(), ino) != systm_inos.end()) return;
    ++count;
    if (!out || (!route && stream != (type == SOCK_STREAM))) return;
    auto add = [&](const void* rec, size_t len) {
      const size_t at = out->size();
      out->resize(at + round64(len));
      memcpy(out->data() + at, rec, len);
    };
    XSocketN so{};
    so.len = sizeof so;
    so.kind = kXsoSocket;
    so.so = so.pcb = so.gencnt = ino;
    so.type = static_cast<int16_t>(route ? SOCK_RAW : type);
    so.family = route ? 17 : 1;  // PF_ROUTE, PF_LOCAL
    so.uid = uid;
    so.last_pid = so.e_pid = pid;
    so.usecount = 1;
    if (route || peer[0]) so.state |= 0x2;  // SS_ISCONNECTED, which raw_usrreq's attach sets too
    n = sizeof v;
    if (!getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &v, &n) && v) so.options |= 0x2;  // SO_ACCEPTCONN
    XSockbufN rcv{}, snd{};
    rcv.len = snd.len = sizeof rcv;
    rcv.kind = kXsoRcvbuf;
    snd.kind = kXsoSndbuf;
    // net.local.stream.{send,recv}space, net.local.dgram.{maxdgram,recvspace}, RAWSNDQ and RAWRCVQ
    snd.hiwat = route || type == SOCK_STREAM ? 8192 : 2048;
    rcv.hiwat = route || type == SOCK_STREAM ? 8192 : 4096;
    rcv.lowat = snd.lowat = 1;
    if (!so.options && ioctl(fd, FIONREAD, &v) == 0) rcv.cc = static_cast<uint32_t>(v);
    XSockstatN st{};
    st.len = sizeof st;
    st.kind = kXsoStats;
    if (route) {
      XRouteSockPcb pcb{};
      pcb.len = sizeof pcb;
      pcb.kind = kXsoRoutepcb;
      pcb.gencnt = ino;
      pcb.family = 17;
      add(&pcb, sizeof pcb);
    } else {
      XUnpcbN pcb{};
      pcb.len = sizeof pcb;
      pcb.kind = kXsoUnpcb;
      pcb.unpp = pcb.gencnt = ino;
      pcb.cc = static_cast<int32_t>(rcv.cc);
      // An unnamed socket has no address at all. shortcut: xunp_conn is 0, as the host does not tell
      // which socket the peer is; the peer's name does say it for a named one.
      if (name[0] > 2) {
        memcpy(pcb.addr, name, sizeof pcb.addr);
        pcb.vnode = ino;
      }
      if (peer[0] > 2) memcpy(pcb.caddr, peer, sizeof pcb.caddr);
      add(&pcb, sizeof pcb);
    }
    add(&so, sizeof so);
    add(&rcv, sizeof rcv);
    add(&snd, sizeof snd);
    add(&st, sizeof st);
  });
  return count;
}

// Writes a list for sysctl's `a`: the header, the items and the header again (XNU's form
// for a reader to check that it did not change meanwhile; only the header when empty).
template <typename Head = XInpGen>  // struct xsystmgen and struct xunpgen have the same layout
Sys list_out(const uint64_t* a, uint32_t n, uint64_t gen, size_t item, const std::vector<uint8_t>& items) {
  const Head head{sizeof(Head), n, gen, gen};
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

}  // namespace

// XNU kctl_getstat, kevt_getstat, ip_getstat and the like.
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

Sys local_pcblist_n(bool stream, const uint64_t* a) {
  std::vector<uint8_t> items;
  const int n = local_list(false, stream, a[2] ? &items : nullptr);
  return list_out(a, static_cast<uint32_t>(n), static_cast<uint64_t>(n), round64(sizeof(XUnpcbN)) + kSystmItem, items);
}

int local_pcbcount() { return local_list(false, true, nullptr); }

Sys route_pcblist(const uint64_t* a) {
  std::vector<uint8_t> items;
  const int n = local_list(true, false, a[2] ? &items : nullptr);
  return list_out<XSockGen>(a, static_cast<uint32_t>(n), static_cast<uint64_t>(n), sizeof(XRouteSockPcb) + kSystmItem, items);
}

Sys no_sockets(const uint64_t* a) { return list_out<XSockGen>(a, 0, 0, 0, {}); }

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
namespace {

// XNU bsd/kern/proc_info.c proc_pidinfo: the least a flavor's buffer holds, and whether a
// zombie answers. -1: no such flavor (PROC_PID_RUSAGE, 16, has none there either).
int pidinfo_size(int flavor, bool no_buffer) {
  switch (flavor) {
    case 1: case 14: case 26: case 27: return no_buffer ? 0 : 8;  // LISTFDS, LISTFILEPORTS, LISTUPTRS, LISTDYNKQUEUES
    case 2: return 232;                    // TASKALLINFO
    case 3: return 136;                    // TBSDINFO
    case 4: case 7: return 96;             // TASKINFO, REGIONINFO
    case 5: case 15: return 112;           // THREADINFO, THREADID64INFO
    case 6: case 28: return 8;             // LISTTHREADS, LISTTHREADIDS
    case 8: case 22: case 23: return 1272;  // REGIONPATHINFO, 2, 3
    case 9: return 2352;                   // VNODEPATHINFO
    case 10: return 1288;                  // THREADPATHINFO
    case 11: return 1024;                  // PATHINFO
    case 12: return 16;                    // WORKQUEUEINFO
    case 13: return 64;                    // T_SHORTBSDINFO
    case 17: return 56;                    // UNIQIDENTIFIERINFO
    case 18: return 192;                   // T_BSDINFOWITHUNIQID
    case 19: case 32: case 33: case 34: return 8;  // ARCHINFO, IPCTABLEINFO, THREADSCHEDINFO, THREADCOUNTS
    case 20: return 40;                    // COALITIONINFO
    case 21: case 30: return 4;            // NOTEEXIT, PLATFORMINFO
    case 24: return 32;                    // EXITREASONINFO
    case 25: return 24;                    // EXITREASONBASICINFO
    case 29: return no_buffer ? 0 : 56;    // VMRTFAULTINFO: vm_rtfault_record_t
    case 31: return 1040;                  // REGIONPATH
    default: return -1;
  }
}

bool finds_zombies(int flavor, uint64_t arg) {
  switch (flavor) {
    case 21: case 24: case 25: case 30: return true;
    case 3: case 13: case 17: case 18: return arg != 0;
    default: return false;
  }
}

// The same for proc_pidfdinfo's.
int fdinfo_size(int flavor, bool no_buffer) {
  switch (flavor) {
    case 1: return 176;                    // VNODEINFO
    case 2: return 1200;                   // VNODEPATHINFO
    case 3: return 792;                    // SOCKETINFO
    case 4: return 1184;                   // PSEMINFO
    case 5: return 1192;                   // PSHMINFO
    case 6: return 184;                    // PIPEINFO
    case 7: return 168;                    // KQUEUEINFO
    case 8: return 160;                    // ATALKINFO
    case 9: return no_buffer ? 0 : 104;    // KQUEUE_EXTINFO
    case 10: return 56;                    // CHANNELINFO
    default: return -1;
  }
}

// struct proc_fileinfo (24 bytes): fi_openflags, fi_status, fi_offset, fi_type, fi_guardflags.
void fill_fileinfo(uint8_t* b, int hp, int fd, uint32_t type, bool port) {
  char fdinfo[96], text[128] = {};
  path::format_proc_pid(fdinfo, sizeof fdinfo, hp, "/fdinfo/");
  const size_t at = strlen(fdinfo);
  snprintf(fdinfo + at, sizeof fdinfo - at, "%d", fd);
  unsigned long long pos = 0;
  unsigned flags = 0;
  if (int f = open(fdinfo, O_RDONLY | O_CLOEXEC); f >= 0) {
    if (read(f, text, sizeof text - 1) > 0) sscanf(text, "pos: %llu flags: %o", &pos, &flags);
    close(f);
  }
  const int mode = flags & O_ACCMODE;
  // sys/fcntl.h: FREAD, FWRITE, FNONBLOCK, FAPPEND. PROC_FP_CLEXEC is the descriptor's, not a port's.
  const uint32_t head[2] = {(mode != O_WRONLY ? 1u : 0) | (mode != O_RDONLY ? 2u : 0) | (flags & O_NONBLOCK ? 4u : 0) |
                                (flags & O_APPEND ? 8u : 0),
                            (!port && (flags & O_CLOEXEC) ? 2u : 0) |
                                (!port && hp == getpid() && fd_clofork(fd) ? 4u : 0)};  // PROC_FP_CLFORK
  memcpy(b, head, sizeof head);
  memcpy(b + 8, &pos, 8);
  memcpy(b + 16, &type, 4);
}

// struct kqueue_info (144 bytes), as XNU's fill_kqueueinfo.
void fill_kqueue(uint8_t* b, const kevent::QueueInfo& q) {
  const uint16_t mode = 0x1000;  // S_IFIFO
  const int64_t size = q.events;
  memcpy(b + 4, &mode, 2);
  memcpy(b + 8, &q.id, 8);
  memcpy(b + 88, &size, 8);
  memcpy(b + 104, &q.stride, 4);
  memcpy(b + 136, &q.state, 4);
}

// The knotes of a queue as struct kevent_extinfo, at most what fits; answers how many there are.
Sys queue_events(bool workloop, uint64_t which, uint64_t buf, uint64_t cap, int missing) {
  const int fit = static_cast<int>(std::min<uint64_t>(cap / kevent::kExtInfoSize, 128 * 1024));
  std::vector<uint8_t> all;
  int n = 0;
  for (int room = std::min(fit, 64);; room = std::min(fit, n)) {
    all.resize(static_cast<size_t>(room) * kevent::kExtInfoSize);
    n = kevent::queue_knotes(workloop, which, all.data(), room);
    if (n < 0) return missing ? Sys::fail(missing) : Sys::ok();
    if (n <= room || room == fit) break;
  }
  const size_t bytes = static_cast<size_t>(std::min(n, fit)) * kevent::kExtInfoSize;
  if (bytes && !idroid::trap::copy_out(buf, all.data(), bytes)) return Sys::fail(d::EFAULT_);
  return Sys::ok(static_cast<uint64_t>(n));
}

// proc_pidfdinfo for process t's descriptor fd; `port`: a file port's file, open here as fd.
Sys fd_info(int32_t t, int32_t caller, int hp, int fd, int flavor, uint64_t buf, uint64_t cap, bool port) {
  char fpath[96];
  path::format_proc_pid_fd(fpath, sizeof fpath, hp, fd);
  struct stat st{};
  if (stat(fpath, &st) != 0) return Sys::fail(d::EBADF_);
  uint32_t actual_type = fd_type_of(st);
  if (flavor == 1 || flavor == 2) {  // PROC_PIDFDVNODEINFO / PROC_PIDFDVNODEPATHINFO
    if (actual_type != 1) return Sys::fail(d::EBADF_);
    uint8_t b[24 + 152 + 1024] = {};
    fill_fileinfo(b, hp, fd, 1, port);
    // Another process's file is held here while it is read: the name it was opened by can
    // be another file's by now, or no file's.
    std::optional<HeldFile> held;
    if (t != caller) {
      held.emplace(fpath);
      if (held->fd() < 0) return Sys::fail(held->err() == ENOENT ? d::EBADF_ : d::err(held->err()));
      // The number may have been given to something else since the stat above.
      if (fstat(held->fd(), &st) != 0 || fd_type_of(st) != 1) return Sys::fail(d::EBADF_);
      path::format_proc_self_fd(fpath, sizeof fpath, held->fd());
    }
    char link[path::kMax];
    ssize_t n = readlink(fpath, link, sizeof link - 1);
    link[n > 0 ? n : 0] = 0;
    fill_vinfo_stat(b + 24, st, link, held ? held->fd() : fd);
    int vtype = vnode_type_of(st.st_mode);
    memcpy(b + 24 + 136, &vtype, 4);
    if (flavor == 2 && n > 0) host_to_guest_path(link, reinterpret_cast<char*>(b + 24 + 152), 1024);
    size_t sz = flavor == 1 ? (24 + 152) : (24 + 152 + 1024);
    return copy_out(buf, cap, b, sz);
  }
  if (flavor == 3) {  // PROC_PIDFDSOCKETINFO: proc_fileinfo (24) + socket_info (768) = 792 (bsd/sys/proc_info.h)
    if (!S_ISSOCK(st.st_mode)) return Sys::fail(d::ENOTSOCK_);
    uint8_t b[24 + 768] = {};
    fill_fileinfo(b, hp, fd, 2, port);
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
    fill_fileinfo(b, hp, fd, 6, port);
    fill_vinfo_stat(b + 24, st);
    uint64_t handle = static_cast<uint64_t>(st.st_ino);
    memcpy(b + 24 + 136, &handle, 8);
    return copy_out(buf, cap, b, sizeof b);
  }
  // shortcut: only this process's kqueues can be read (each keeps its table to itself); share
  // the tables if a tool has to look into another process's.
  if (flavor == 7) {  // PROC_PIDFDKQUEUEINFO: proc_fileinfo (24) + kqueue_info (144)
    kevent::QueueInfo q{};
    if (t == caller ? !kevent::queue_info(false, static_cast<uint32_t>(fd), &q) : actual_type != 5)
      return Sys::fail(d::EBADF_);
    uint8_t b[24 + 144] = {};
    fill_fileinfo(b, hp, fd, 5, port);
    fill_kqueue(b + 24, q);
    return copy_out(buf, cap, b, sizeof b);
  }
  if (flavor == 9) {  // PROC_PIDFDKQUEUE_EXTINFO
    if (t != caller) return actual_type == 5 ? Sys::ok() : Sys::fail(d::EBADF_);
    return queue_events(false, static_cast<uint32_t>(fd), buf, cap, d::EBADF_);
  }
  if (flavor == 8) return Sys::fail(d::EINVAL_);  // ATALKINFO: XNU has the size and no case
  // shortcut: POSIX semaphores and shared memory are plain host files here, listed as vnodes;
  // answer PSEMINFO and PSHMINFO when their descriptors are told apart. No guest has a channel.
  return Sys::fail(d::EBADF_);
}

// The threads of a process: this one's as task_threads has them; of another, the host's (with
// iDroid's own few helpers among them), which do not show their pthread, so a handle is the id.
std::vector<LiveThread> threads_of(int32_t pid, int32_t caller, int hp) {
  std::vector<LiveThread> out;
  if (pid == caller) {
    out.resize(1024);
    out.resize(live_threads(out.data(), 1024));
    return out;
  }
  char dirpath[64];
  path::format_proc_pid(dirpath, sizeof dirpath, hp, "/task");
  DIR* dir = opendir(dirpath);
  if (!dir) return out;
  while (dirent* ent = readdir(dir)) {
    int tid = -1;
    if (parse_fd_name(ent->d_name, &tid)) out.push_back({0, 0, tid, static_cast<uint64_t>(tid)});
  }
  closedir(dir);
  return out;
}

// struct proc_threadinfo of the thread whose id (or handle) is `which`; answers its id, 0 for none.
int32_t thread_info(int32_t pid, int32_t caller, int hp, uint64_t which, bool by_id, uint8_t (&out)[112]) {
  for (const LiveThread& t : threads_of(pid, caller, hp)) {
    if ((by_id ? static_cast<uint64_t>(t.tid) : t.handle) != which) continue;
    uint32_t words = 28;
    // THREAD_EXTENDED_INFO and proc_threadinfo are laid out alike.
    const bool ok = pid == caller ? thread_info_port(t.port, 5, reinterpret_cast<uint32_t*>(out), &words) == 0
                                  : thread_info_of(hp, t.tid, out);
    return ok ? t.tid : 0;
  }
  return 0;
}

// struct vnode_info_path (1176 bytes) of a guest path.
void fill_vnode_path(uint8_t* b, const char* guest) {  // a real name (path.h)
  char host[path::kMax], name[path::kMax];
  if (path::resolve_real(guest, true, host) != 0) snprintf(host, sizeof host, "%s", path::root());
  struct stat st{};
  if (stat(host, &st) == 0) {
    fill_vinfo_stat(b, st, host);
    const int vtype = vnode_type_of(st.st_mode);
    memcpy(b + 136, &vtype, 4);
  }
  snprintf(name, sizeof name, "%s", guest);
  path::to_process_name(name);
  snprintf(reinterpret_cast<char*>(b + 152), 1024, "%s", name);
}

// A file port's file, open in this process until this goes.
struct PortFile {
  explicit PortFile(uint64_t key) : fd(fileport::copy(key)) {}
  ~PortFile() {
    if (fd < 0) return;
    kevent::fd_closed(fd);
    close(fd);
  }
  PortFile(const PortFile&) = delete;
  PortFile& operator=(const PortFile&) = delete;
  const int fd;
};

// PROC_PIDNOTEEXIT (21), PROC_PIDEXITREASONINFO (24) and _BASICINFO (25), for a parent.
Sys exit_info(int flavor, const proc::ExitRecord& er, int32_t caller, uint64_t arg, uint64_t buf, uint64_t cap) {
  if (er.ppid != caller) return Sys::fail(d::EACCES_);
  if (flavor == 21) {
    uint32_t data = 0;
    if (arg & 0x04000000) data |= static_cast<uint32_t>(er.status) & 0x000fffff;  // NOTE_EXITSTATUS
    if ((arg & 0x02000000) && er.jetsam) data |= 0x00020000 | 0x80000000;  // NOTE_EXIT_MEMORY, _VMPAGESHORTAGE
    return copy_out(buf, cap, &data, sizeof data);
  }
  uint8_t b[32] = {};
  // struct proc_exitreasoninfo, packed: namespace, code, flags, reason_buf_size, kcd_buf.
  if (flavor == 24 && !idroid::trap::copy_in(b, buf, sizeof b)) return Sys::fail(d::EFAULT_);
  if (!er.reason.space) return Sys::fail(d::ENOENT_);
  memcpy(b, &er.reason.space, 4);
  memcpy(b + 4, &er.reason.code, 8);
  memcpy(b + 12, &er.reason.flags, 8);
  if (flavor == 24) {
    uint64_t kcd;
    memcpy(&kcd, b + 24, 8);
    if (!kcd) return Sys::fail(d::ENOMEM_);
  }
  // shortcut: a payload and reason string given with the end are only logged, so the kcdata is
  // empty; keep them in shared memory if launchd's or ReportCrash's use of them is missed.
  memset(b + 20, 0, 4);
  return copy_out(buf, cap, b, flavor == 24 ? 32 : 24);
}

// proc_pidinfo about the kernel's own process (pid 0).
// shortcut: root gets ESRCH for its lists and task, which nothing here stands for.
Sys kernel_pidinfo(int flavor, uint64_t buf, uint64_t cap) {
  switch (flavor) {
    case 12: return Sys::fail(d::EINVAL_);
    case 7: case 8: case 22: case 23: case 31: return Sys::fail(d::EPERM_);
    case 11: return Sys::fail(d::ESRCH_);  // no executable
    case 13: {
      uint8_t b[64] = {};
      const uint32_t status = 2 /*SRUN*/, flags = 0x10 /*LP64*/ | 0x1 /*SYSTEM*/;
      memcpy(b + 12, &status, 4);
      memcpy(b + 16, "kernel_task", 11);
      memcpy(b + 32, &flags, 4);
      return copy_out(buf, cap, b, sizeof b);
    }
    case 17: { const uint8_t b[56] = {}; return copy_out(buf, cap, b, sizeof b); }
    case 20: { const uint64_t b[5] = {1, 2}; return copy_out(buf, cap, b, sizeof b); }
    case 30: { const uint32_t platform = 0; return copy_out(buf, cap, &platform, sizeof platform); }
    default: return Sys::fail(proc::cred().euid ? d::EPERM_ : d::ESRCH_);
  }
}

// psignal_by_audit_token. `end`: terminate the target as proc_terminate does.
Sys signal_token(const int32_t* instigator, const int32_t (&target)[8], int sig, bool end, Ctx& c) {
  if (sig <= 0 || sig >= 32) return Sys::fail(d::EINVAL_);
  auto live = [](const int32_t* t) { return t[5] > 0 && t[7] == 1 && proc::host_pid_of(t[5]) > 0; };
  if ((instigator && !live(instigator)) || !live(target)) return Sys::fail(d::ESRCH_);
  const int32_t pid = target[5], caller = proc::self_pid();
  if (!proc::may_signal(pid, sig)) return Sys::fail(d::EPERM_);
  if (!end) {
    const uint64_t k[3] = {static_cast<uint64_t>(pid), static_cast<uint64_t>(sig), 0};
    return proc::kill(c, k);
  }
  if (pid == caller) return Sys::fail(d::EPERM_);
  if (int e = proc::terminate_process(pid)) return Sys::fail(e);
  return Sys::ok(SIGKILL);
}

// Whether the leader of a process's jetsam coalition is an app in front, as
// proc_can_use_foreground_hw decides, with its PROC_FGHW_* reason.
Sys can_use_foreground_hw(int32_t pid, int32_t caller, uint64_t buf, uint64_t cap) {
  auto done = [&](uint32_t reason, Sys r) {
    if (buf && static_cast<uint32_t>(cap) >= 4) (void)idroid::trap::copy_out(buf, &reason, 4);
    return r;
  };
  uint64_t ids[2];
  if (pid <= 0) return done(99, Sys::fail(d::EINVAL_));  // PROC_FGHW_ERROR
  if (!proc::coalition_of_pid(pid, ids)) return done(99, Sys::fail(d::ESRCH_));
  if (pid != caller && proc::cred().euid != 0) return done(99, Sys::fail(d::EPERM_));
  // shortcut: a coalition does not record its leader; its oldest process is taken for it.
  int32_t pids[proc::kMaxProcs], leader = pid, role = 0;
  const int n = std::min(proc::coalition_pids(ids[1], false, 0, pids, proc::kMaxProcs), proc::kMaxProcs);
  for (int i = 0; i < n; ++i) leader = std::min(leader, pids[i]);
  proc::task_role_of_pid(leader, &role);
  if (role == 1 || role == 2) return done(0, Sys::ok(1));  // TASK_FOREGROUND_, TASK_BACKGROUND_APPLICATION
  if (leader == caller && proc::spawned_as_app()) return done(11, Sys::ok());  // PROC_FGHW_LEADER_NONUI
  if (pid != caller) return done(10, Sys::fail(d::EINVAL_));  // PROC_FGHW_DAEMON_LEADER
  // shortcut: a thread's voucher is not followed to an app it works for: "no voucher".
  return done(13, Sys::ok());  // PROC_FGHW_DAEMON_NO_VOUCHER
}

// proc_pidoriginatorinfo: about the process a thread's voucher came from.
Sys originator_info(int32_t pid, int32_t caller, int flavor, uint64_t buf, uint64_t cap) {
  static constexpr uint32_t kSizes[] = {0, 16, 4, 48};  // UUID, BGSTATE, PID_UUID
  if (flavor < 1 || flavor > 3) return Sys::fail(d::EINVAL_);
  if (static_cast<uint32_t>(cap) < kSizes[flavor]) return Sys::fail(d::ENOMEM_);
  if (pid != 0 && pid != caller) return Sys::fail(d::EINVAL_);
  if (flavor == 2 && proc::spawned_as_app()) {
    const uint32_t background = 0;
    return copy_out(buf, cap, &background, sizeof background);
  }
  return Sys::fail(d::EINVAL_);  // no voucher, as above
}

// PROC_INFO_CALL_SETCONTROL (XNU proc_setcontrol), about the caller only.
Sys set_control(int flavor, uint64_t arg, uint64_t buf, uint64_t cap) {
  switch (flavor) {
    case 1: {  // PROC_SELFSET_PCONTROL
      const int e = proc::set_pcontrol(static_cast<uint32_t>(arg));
      return e ? Sys::fail(e) : Sys::ok();
    }
    case 2: {  // PROC_SELFSET_THREADNAME: pthread_setname_np
      char name[64] = {};
      const uint32_t len = static_cast<uint32_t>(cap);
      if (len > sizeof name - 1) return Sys::fail(d::ENAMETOOLONG_);
      if (len && !idroid::trap::copy_in(name, buf, len)) return Sys::fail(d::EFAULT_);
      set_thread_name(name);
      return Sys::ok();
    }
    case 3: return proc::cred().euid ? Sys::fail(d::EPERM_) : Sys::ok();  // PROC_SELFSET_VMRSRCOWNER
    case 4:  // PROC_SELFSET_DELAYIDLESLEEP: only macOS has CONFIG_DELAY_IDLE_SLEEP
      return loader::is_macos() ? Sys::ok() : Sys::fail(d::ENOTSUP_);
    default: return Sys::fail(d::ENOTSUP_);
  }
}

// PROC_INFO_CALL_UDATA_INFO: eight bytes a process keeps about itself, over exec. Only macOS
// has it (CONFIG_PROC_UDATA_STORAGE).
Sys udata_info(int32_t pid, int32_t caller, int flavor, uint64_t buf, uint64_t cap) {
  static std::atomic<uint64_t> value;
  static std::atomic<int32_t> owner;  // a forked child starts with none
  if (!loader::is_macos()) return Sys::fail(d::EINVAL_);
  if (proc::host_pid_of(pid) <= 0) return Sys::fail(d::ESRCH_);
  if (pid != caller) return Sys::fail(d::EACCES_);
  if (static_cast<uint32_t>(cap) != 8) return Sys::fail(d::EINVAL_);
  uint64_t v = owner.load() == caller ? value.load() : 0;
  if (flavor == 1) return idroid::trap::copy_out(buf, &v, 8) ? Sys::ok() : Sys::fail(d::EFAULT_);
  if (flavor != 2) return Sys::fail(d::ENOTSUP_);
  if (!idroid::trap::copy_in(&v, buf, 8)) return Sys::fail(d::EFAULT_);
  value.store(v);
  owner.store(caller);
  return Sys::ok();
}

// PROC_INFO_CALL_KERNMSGBUF (log_dmesg): the end of the message buffer, a newline and a NUL.
// shortcut: it holds the version line XNU starts with and nothing after it.
Sys kernel_messages(uint64_t buf, uint64_t cap) {
  if (proc::cred().euid) return Sys::fail(d::EPERM_);
  std::string text = std::string(kernel_version()) + "\n";
  const size_t len = text.size() + 1, n = std::min<size_t>(len, static_cast<uint32_t>(cap));
  if (n && !idroid::trap::copy_out(buf, text.c_str() + len - n, n)) return Sys::fail(d::EFAULT_);
  return Sys::ok(n);
}

}  // namespace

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
Sys proc_info(Ctx& c, const uint64_t* a) {
  int call = static_cast<int>(a[0]);
  int pid = static_cast<int>(a[1]);
  int flavor = static_cast<int>(a[2]);
  uint64_t buf = a[4], cap = a[5];
  const int32_t caller = proc::self_pid();
  int self = caller;
  int32_t target_ppid = 0;
  char target_path[path::kMax] = {};
  proc::ExitRecord record{};
  proc::ExecImage image;
  if (call == 2) {
    const int size = pidinfo_size(flavor, !buf);
    if (size < 0) return Sys::fail(d::EINVAL_);
    if (pid == 0 && (flavor == 7 || flavor == 12)) return kernel_pidinfo(flavor, buf, cap);
    if (static_cast<uint32_t>(cap) < static_cast<uint32_t>(size)) return Sys::fail(d::ENOMEM_);
    if (flavor == 11 && static_cast<uint32_t>(cap) > 4096) return Sys::fail(d::EOVERFLOW_);
    if (pid == 0) return kernel_pidinfo(flavor, buf, cap);
    // Any process in the table: answers are about it (`self` below means the target).
    if (!proc::exit_record(pid, &record) || (record.exited && !finds_zombies(flavor, a[3])) ||
        !(flavor == 17 || flavor == 18 ? proc::image_of(pid, target_path, sizeof target_path, &image)
                                       : proc::path_of(pid, target_path, sizeof target_path)))
      return Sys::fail(d::ESRCH_);
    target_ppid = record.ppid;
    self = pid;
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
      const uint32_t status = record.exited ? 5 /*SZOMB*/ : 2 /*SRUN*/;
      proc::Cred cr{};
      proc::cred_of_pid(pid, &cr);  // the target's ids
      // struct proc_bsdinfo (136 bytes) and struct proc_taskinfo (96 bytes), as XNU lays them
      // out; PROC_PIDTASKALLINFO is the one followed by the other.
      auto bsdinfo = [&](uint8_t* b) {
        uint32_t v[12] = {0x10 /*LP64*/ | proc::pcontrol_flags(pid), status, 0, static_cast<uint32_t>(self),
                          static_cast<uint32_t>(target_ppid), cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid,
                          cr.svgid};
        memcpy(b, v, 48);
        copy_comm(b + 48, 16, exe_name(target_path));
        copy_comm(b + 64, 32, exe_name(target_path));
        if (d::g_macos_ssv) {
          uint32_t nfiles = visible_fd_count(pid, caller);
          memcpy(b + 96, &nfiles, 4);
        }
        int32_t target_pgid = proc::pgid_of(self);
        uint32_t pgid = static_cast<uint32_t>(target_pgid > 0 ? target_pgid : self);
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
                           static_cast<uint32_t>(self), status};
          memcpy(b, v, 16);
          copy_comm(b + 16, 16, exe_name(target_path));
          uint32_t tail[7] = {0x10 /*LP64*/ | proc::pcontrol_flags(pid), cr.euid, cr.egid, cr.ruid, cr.rgid, cr.svuid, cr.svgid};
          memcpy(b + 32, tail, sizeof tail);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 11: {  // PROC_PIDPATHINFO: copies the NUL-terminated path and returns 0
          path::to_process_name(target_path);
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
          memcpy(b + 136, image.uuid, sizeof image.uuid);
          memcpy(b + 136 + 16, &uniq, 8);
          memcpy(b + 136 + 24, &parent, 8);
          memcpy(b + 136 + 32, &version, 4);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 17: {  // PROC_PIDUNIQIDENTIFIERINFO: uuid, uniqueid, puniqueid, idversion
          uint8_t b[56] = {};
          uint64_t uniq = static_cast<uint64_t>(self);
          uint64_t puniq = target_ppid > 0 ? static_cast<uint64_t>(target_ppid) : 0;
          memcpy(b, image.uuid, sizeof image.uuid);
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
        case 7: case 8: case 22: case 23: case 31: {  // PROC_PIDREGIONPATHINFO[2|3]: proc_regioninfo (96) + vnode_info_path (1176)
          // Flavor 7 (PROC_PIDREGIONINFO) is the proc_regioninfo alone.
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
          // The target can have a different __PAGEZERO. Unused reservation pages are PROT_NONE.
          const uint64_t glo = vm::reserved_lo(), ghi = vm::guest_hi();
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
          if (flavor == 7) return copy_out(buf, cap, b, 96);
          return copy_out(buf, cap, b, sizeof b);
        }
        case 9: {  // PROC_PIDVNODEPATHINFO: pvi_cdir (1176) + pvi_rdir (1176)
          int hp = proc::host_pid_of(pid);
          if (hp <= 0) return Sys::fail(d::ESRCH_);
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          uint8_t b[1176 * 2] = {};
          char gcwd[512] = "/";
          if (pid == caller) {
            snprintf(gcwd, sizeof gcwd, "%s", path::process_cwd());
          } else {
            proc::cwd_of(pid, gcwd, sizeof gcwd);
          }
          fill_vnode_path(b, gcwd);
          // The root record describes the target's effective root, inherited across fork
          // and changed by chroot(2).
          char groot[path::kMax] = "/";
          if (!proc::root_of(pid, groot, sizeof groot)) strcpy(groot, "/");
          fill_vnode_path(b + 1176, groot);
          snprintf(reinterpret_cast<char*>(b + 1176 + 152), 1024, "/");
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
        case 21: case 24: case 25:
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          return exit_info(flavor, record, caller, a[3], buf, cap);
        case 19: {  // PROC_PIDARCHINFO: CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E
          // shortcut: an app of the plain arm64 slice reads as arm64e too; keep the slice if one asks.
          if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
          const uint32_t arch[2] = {0x0100000c, 2};
          return copy_out(buf, cap, arch, sizeof arch);
        }
      }
      // The rest look into the running process.
      const int hp = proc::host_pid_of(pid);
      if (hp <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
      switch (flavor) {
        case 6: case 28: {  // PROC_PIDLISTTHREADS (handles), PROC_PIDLISTTHREADIDS (ids)
          std::vector<uint64_t> list;
          for (const LiveThread& t : threads_of(pid, caller, hp))
            list.push_back(flavor == 6 ? t.handle : static_cast<uint64_t>(t.tid));
          const size_t n = std::min<size_t>(list.size(), static_cast<uint32_t>(cap) / 8) * 8;
          if (n && !idroid::trap::copy_out(buf, list.data(), n)) return Sys::fail(d::EFAULT_);
          return Sys::ok(n);
        }
        case 5: case 15: case 10: {  // PROC_PIDTHREADINFO (a handle), THREADID64INFO (an id), THREADPATHINFO
          alignas(8) uint8_t b[112 + 1176] = {};
          uint8_t info[112] = {};
          const int32_t tid = thread_info(pid, caller, hp, a[3], flavor == 15, info);
          if (!tid) return Sys::fail(d::ESRCH_);
          memcpy(b, info, sizeof info);
          if (flavor != 10) return copy_out(buf, cap, b, sizeof info);
          // shortcut: a thread's own directory (__pthread_chdir) is seen only by itself.
          if (tid == gettid() && path::cwd() != path::process_cwd()) fill_vnode_path(b + 112, path::cwd());
          return copy_out(buf, cap, b, sizeof b);
        }
        case 34: {  // PROC_PIDTHREADCOUNTS: a proc_threadcounts_data for each performance level
          uint8_t info[112] = {};
          if (!thread_info(pid, caller, hp, a[3], true, info)) return Sys::fail(d::ESRCH_);
          uint64_t ns[2];
          memcpy(ns, info, sizeof ns);
          const size_t levels = cpu_topo::info().heterogeneous ? 2 : 1;  // hw.nperflevels
          uint64_t out[1 + 2 * 5] = {levels};  // ptc_len, then instructions, cycles, user, system, energy
          // shortcut: the host does not say which cores a thread ran on, nor count its
          // instructions: its time is all the first level's. perf_event_open could tell more.
          for (int i = 0; i < 2; ++i)
            out[3 + i] = static_cast<uint64_t>(static_cast<__uint128_t>(ns[i]) * commpage::frequency() / 1000000000);
          const size_t n = std::min<size_t>((1 + levels * 5) * 8, static_cast<uint32_t>(cap));
          if (!idroid::trap::copy_out(buf, out, n)) return Sys::fail(d::EFAULT_);
          return Sys::ok(n);
        }
        case 33: {  // PROC_PIDTHREADSCHEDINFO: time in interrupts, of the calling thread only
          if (pid != caller || a[3] != static_cast<uint64_t>(gettid())) return Sys::fail(d::EINVAL_);
          const uint64_t interrupt_ns = 0;
          return copy_out(buf, cap, &interrupt_ns, sizeof interrupt_ns);
        }
        case 12: {  // PROC_PIDWORKQUEUEINFO: pwq_nthreads, runthreads, blockedthreads, state
          // shortcut: another process's workqueue cannot be seen, so it reads as having none.
          if (pid != caller) return Sys::fail(d::ESRCH_);
          uint32_t info[4] = {};
          threads::workqueue_info(info);
          return copy_out(buf, cap, info, sizeof info);
        }
        case 14: {  // PROC_PIDLISTFILEPORTS: { uint32_t proc_fileport; uint32_t proc_fdtype; }
          std::vector<std::pair<uint32_t, uint64_t>> ports;
          if (!ipc::fileport_names(proc::task_of_pid(pid), ports)) return Sys::fail(d::ESRCH_);
          if (!buf) return Sys::ok(ports.empty() ? 0 : (ports.size() + 20) * 8);
          std::vector<uint32_t> list;
          for (const auto& [name, key] : ports) {
            if (list.size() / 2 >= static_cast<uint32_t>(cap) / 8) break;
            PortFile file(key);
            struct stat st{};
            list.push_back(name);
            list.push_back(file.fd >= 0 && fstat(file.fd, &st) == 0 ? fd_type_of(st) : 1);
          }
          const size_t n = list.size() * 4;
          if (n && !idroid::trap::copy_out(buf, list.data(), n)) return Sys::fail(d::EFAULT_);
          return Sys::ok(n);
        }
        case 26: case 27: {  // PROC_PIDLISTUPTRS, PROC_PIDLISTDYNKQUEUES: answer how many there are
          const uint32_t bytes = static_cast<uint32_t>(cap);
          if (flavor == 27 && !buf && bytes) return Sys::fail(d::EINVAL_);
          if (pid != caller) return Sys::ok();  // shortcut: as fd_info, only this process's
          std::vector<uint64_t> list(buf ? std::min<uint32_t>(bytes / 8, flavor == 26 ? 16392 : 128 * 1024) : 0);
          const int fit = static_cast<int>(list.size());
          const int n = flavor == 26 ? kevent::user_pointers(list.data(), fit) : kevent::workloop_ids(list.data(), fit);
          const size_t out = static_cast<size_t>(std::min(n, fit)) * 8;
          if (out && !idroid::trap::copy_out(buf, list.data(), out)) return Sys::fail(d::EFAULT_);
          return Sys::ok(static_cast<uint64_t>(n));
        }
        case 29:  // PROC_PIDVMRTFAULTINFO: faults of real-time threads, of which there are none
          return pid == caller ? Sys::ok() : Sys::fail(d::EINVAL_);
        case 32: {  // PROC_PIDIPCTABLEINFO: table_size, table_free
          uint32_t size = 0, used = 0;
          if (!ipc::port_space_basic_info(proc::task_of_pid(pid), size, used)) return Sys::fail(d::EINVAL_);
          const uint32_t info[2] = {size, size - 1 - std::min(used, size - 1)};  // entry 0 is no name
          return copy_out(buf, cap, info, sizeof info);
        }
        default: return Sys::fail(d::ENOTSUP_);
      }
    }
    case 3: {  // PROC_INFO_CALL_PIDFDINFO(pid, flavor, fd, buffer, buffersize)
      const int size = fdinfo_size(flavor, !buf);
      if (size < 0) return Sys::fail(d::EINVAL_);
      if (static_cast<uint32_t>(cap) < static_cast<uint32_t>(size)) return Sys::fail(d::ENOMEM_);
      if (pid == 0) return Sys::fail(proc::cred().euid ? d::EPERM_ : d::EBADF_);  // the kernel has none
      const int32_t t = pid;
      int hp = proc::host_pid_of(t);
      if (hp <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(t, caller)) return Sys::fail(d::EPERM_);
      int fd = static_cast<int>(a[3]);
      if (fd == -1 && t == caller && (flavor == 7 || flavor == 9)) {  // the workqueue's kqueue
        if (flavor == 9) return queue_events(false, UINT32_MAX, buf, cap, 0);
        kevent::QueueInfo q{};
        if (!kevent::queue_info(false, UINT32_MAX, &q)) return Sys::ok();  // made when first used
        uint8_t b[24 + 144] = {};
        fill_kqueue(b + 24, q);
        return copy_out(buf, cap, b, sizeof b);
      }
      if (is_hidden_fd(t, caller, fd))
        return Sys::fail(d::EBADF_);
      return fd_info(t, caller, hp, fd, flavor, buf, cap, false);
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
      // signal, and returns it as proc_info's result. Here it is SIGKILL for every process,
      // as launchd expects for the prelogin jobs (proc::terminate_process).
      if (pid <= 0) return Sys::fail(d::EINVAL_);
      if (pid == caller) return Sys::fail(d::EPERM_);
      // XNU finds the process before checking whether the caller may signal it.
      if (proc::host_pid_of(pid) <= 0) return Sys::fail(d::ESRCH_);
      if (!proc::may_signal(pid, 9 /*SIGKILL*/)) return Sys::fail(d::EPERM_);
      int error = proc::terminate_process(pid);
      if (error) return Sys::fail(error);
      return Sys::ok(SIGKILL);
    }
    case 5:  // SETCONTROL: only for the caller itself
      return pid == caller ? set_control(flavor, a[3], buf, cap) : Sys::fail(d::EINVAL_);
    case 8:  // DIRTYCONTROL
      return proc::dirty_control(pid, flavor, static_cast<uint32_t>(a[3]));
    case 4: return kernel_messages(buf, cap);
    case 6: {  // PIDFILEPORTINFO: proc_pidfdinfo's flavors 2, 3, 5 and 6 of a file port's file
      if (flavor != 2 && flavor != 3 && flavor != 5 && flavor != 6) return Sys::fail(d::EINVAL_);
      if (static_cast<uint32_t>(cap) < static_cast<uint32_t>(fdinfo_size(flavor, false))) return Sys::fail(d::ENOMEM_);
      if (proc::host_pid_of(pid) <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
      std::vector<std::pair<uint32_t, uint64_t>> ports;
      ipc::fileport_names(proc::task_of_pid(pid), ports);
      for (const auto& [name, key] : ports) {
        if (name != static_cast<uint32_t>(a[3])) continue;
        PortFile file(key);
        if (file.fd < 0) break;
        return fd_info(caller, caller, getpid(), file.fd, flavor, buf, cap, true);
      }
      return Sys::fail(d::EINVAL_);
    }
    case 0xa: return originator_info(pid, caller, flavor, buf, cap);
    case 0xc: return can_use_foreground_hw(pid, caller, buf, cap);
    case 0xd: {  // PIDDYNKQUEUEINFO: the workloop of an id
      if (!buf) return Sys::fail(d::EFAULT_);
      if (proc::host_pid_of(pid) <= 0) return Sys::fail(d::ESRCH_);
      if (!can_inspect(pid, caller)) return Sys::fail(d::EPERM_);
      if (flavor != 0 && flavor != 1) return Sys::fail(d::ENOTSUP_);
      if (flavor == 0 && static_cast<uint32_t>(cap) < 144) return Sys::fail(d::ENOBUFS_);
      if (pid != caller) return Sys::fail(d::ESRCH_);  // shortcut: as fd_info, only this process's
      if (flavor == 1) return queue_events(true, a[3], buf, cap, d::ESRCH_);
      kevent::QueueInfo q{};
      if (!kevent::queue_info(true, a[3], &q)) return Sys::fail(d::ESRCH_);
      uint8_t b[208] = {};  // struct kqueue_dyninfo, or its kqueue_info alone
      fill_kqueue(b, q);
      for (const LiveThread& t : threads_of(caller, caller, getpid())) {
        const uint64_t tid = static_cast<uint64_t>(t.tid);
        if (t.port == q.servicer) memcpy(b + 144, &tid, 8);
        if (t.port == q.owner) memcpy(b + 152, &tid, 8);
      }
      b[165] = static_cast<uint8_t>(__builtin_ffs((q.qos >> 8) & 0x3f));  // kqdi_async_qos
      const uint16_t state = q.servicer ? 5 /*BOUND*/ : q.requested ? 2 /*QUEUED*/ : 0;  // WORKQ_TR_STATE_*
      memcpy(b + 166, &state, 2);
      return copy_out(buf, cap, b, static_cast<uint32_t>(cap) >= sizeof b ? sizeof b : 144);
    }
    case 0xe: return udata_info(pid, caller, flavor, buf, cap);
    case 0x10:  // TERMINATE_RSR: ends the processes running from a Rapid Security Response; none do
      if (a[3] != 9 && a[3] != 15) return Sys::fail(d::EINVAL_);
      return Sys::ok(a[3]);
    case 0x11: case 0x12: case 0x13: case 0x14: {
      // SIGNAL_, TERMINATE_AUDITTOKEN: {target}. DELEGATE_SIGNAL, _TERMINATE: {instigator, target}.
      const bool delegate = call >= 0x13, end = !(call & 1);
      char value[8];
      if (delegate && !(entitlement(g_exe_path, "com.apple.private.delegate-signals", value, sizeof value) &&
                        !strcmp(value, "true")))
        return Sys::fail(d::EPERM_);
      int32_t tokens[2][8] = {};
      const size_t size = delegate ? sizeof tokens : sizeof tokens[0];
      if (!buf || static_cast<uint32_t>(cap) != size) return Sys::fail(d::EINVAL_);
      if (!idroid::trap::copy_in(tokens, buf, size)) return Sys::fail(d::EFAULT_);
      return signal_token(delegate ? tokens[0] : nullptr, tokens[delegate], end ? 15 : flavor, end, c);
    }
    case 0xf:  // PROC_INFO_CALL_SET_DYLD_IMAGES (XNU bsd/kern/proc_info.c)
      // Record the caller's address as an opaque value, including NULL. No copyin.
      if (pid != self || !proc::update_dyld_info(buf, static_cast<uint32_t>(cap)))
        return Sys::fail(d::EINVAL_);
      return Sys::ok();
    default:
      ILOG(kMissing, "proc_info call %d flavor %d", call, flavor);
      return Sys::fail(d::EINVAL_);
  }
}

}  // namespace idroid::trap

namespace idroid::systm {
void sweep() { trap::systm_sweep(); }
}  // namespace idroid::systm
