// SPDX-License-Identifier: GPL-3.0-or-later

// A device's descriptor is a named socket (named_socket.h) with one byte waiting in it while a read
// has something to give, for select, poll and kevent. The packets are in the shared arena, in the two
// buffers XNU has: one being filled and one to be read. The numbers and layouts are of XNU
// bsd/net/bpf.h and bsd/net/bpf_private.h.
#include "bpf.h"

#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/time.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <vector>

#include "darwin.h"
#include "identity.h"
#include "if_settings.h"
#include "named_socket.h"
#include "network_route.h"
#include "proc.h"
#include "shm.h"
#include "signals.h"
#include "threads.h"

namespace idroid {
extern char g_exe_path[1024];
}
namespace idroid::trap {
bool net_en0_ipv4(uint32_t* addr, uint32_t* mask);
}

namespace idroid::bpf {
namespace {
namespace d = darwin;
using trap::Sys;

constexpr char kPrefix[] = "idroid.bpf.";
constexpr int kMost = 256;                                    // BPF_MAX_DEVICES
constexpr uint32_t kMaxInsns = 512, kMaxBuffer = 0x80000;     // BPF_MAXINSNS, BPF_MAXBUFSIZE
constexpr uint32_t kLargest = 32u << 20, kMaxWrite = 1 << 24;  // BPF_BUFSIZE_CAP, BPF_WRITE_MAX
enum { kIn = 1, kOut = 2 };                                   // BPF_D_*

struct Insn {
  uint16_t code;
  uint8_t jt, jf;
  uint32_t k;
};

struct Buffer {
  uint8_t* at;
  uint32_t size, count;  // bytes, packets
};

struct Device {
  uint32_t id;  // 0: closed
  int32_t opener;
  uint8_t uuid[16];
  bool attached, lo;
  // BIOCSWANTPKTAP, SEXTHDR, STRUNCATE, SPKTHDRV2, SHDRCOMP, SBATCHWRITE, SDVRTIN, IMMEDIATE, SHDRCMPLT,
  // SHEADDROP, SNOTSTAMP
  bool pktap, extended, truncate, v2, compress, batch, divert, immediate, complete, headdrop, stampless;
  bool told;  // the byte is in the socket
  uint32_t size, signal, direction, traffic, ticks, most;  // ticks of 10 ms
  uint32_t seen, dropped;                                  // struct bpf_stat
  Buffer store, hold;
  uint8_t* spare;
  uint8_t before[256];  // BIOCSHDRCOMP: how the packet before this one began
  uint32_t before_size;
  uint64_t stats[7];  // struct bpf_comp_stats
  Insn* filter;
  uint32_t filter_size;
};
struct Shared {
  shm::Lock lock;
  uint32_t kernel, last;
  std::atomic<uint32_t> open, listening;
  int nodes;  // there is one more than was ever opened
  Device of[kMost];
  std::atomic<uint32_t> filled[kMost];  // a read may go on
};
Shared* g_shared;

int64_t clock_now() {
  timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000ll + t.tv_nsec;
}

constexpr uint32_t aligned(uint32_t n) { return (n + 3) & ~3u; }

void drop_buffers(Device& v) {
  for (uint8_t* p : {v.store.at, v.hold.at, v.spare})
    if (p) shm::free(p);
  v.store = v.hold = {};
  v.spare = nullptr;
}

void detach(Device& v) {
  if (v.attached) --g_shared->listening;
  v.attached = false;
}

// bpfclose
void forget(Device& v) {
  detach(v);
  drop_buffers(v);
  if (v.filter) shm::free(v.filter);
  v = {};
  --g_shared->open;
}

bool closed(const Device& v) {
  sockaddr_un name;
  const socklen_t len = named_socket::name_of(kPrefix, g_shared->kernel, v.id, name);
  const int probe = named_socket::sender();
  if (probe < 0) return false;
  const bool gone = named_socket::gone(probe, name, len);
  close(probe);
  return gone;
}

// bpfselect. shortcut: with a time limit the first packet ends the wait, not the limit after it
// (BPF_TIMED_OUT); a timer of its own would gather more into one read.
// Without an interface everything is ready, to fail.
bool ready(const Device& v) { return !v.attached || v.hold.at || (v.store.size && (v.immediate || v.ticks)); }

// Has the socket say so. False when nobody has the device any more.
bool tell(Device& v) {
  if (v.told || !ready(v)) return true;
  sockaddr_un name;
  const socklen_t len = named_socket::name_of(kPrefix, g_shared->kernel, v.id, name);
  const int from = named_socket::sender();
  if (from < 0) return true;
  v.told = named_socket::send(from, name, len, "", 1);
  const bool there = v.told || errno != ECONNREFUSED;
  close(from);
  return there;
}
void untell(Device& v, int fd) {
  char byte;
  if (v.told && !ready(v) && recv(fd, &byte, 1, MSG_DONTWAIT) == 1) v.told = false;
}

void rotate(Device& v) {  // ROTATE_BUFFERS
  v.hold = v.store;
  v.store = {v.spare, 0, 0};
  v.spare = nullptr;
  if (v.headdrop) v.before_size = 0;
}

void reset(Device& v) {  // reset_d
  if (v.hold.at) v.spare = v.hold.at;
  v.hold = {};
  v.store.size = v.store.count = 0;
  v.seen = v.dropped = 0;
  v.before_size = 0;
}

bool make_buffers(Device& v) {  // bpf_allocbufs
  drop_buffers(v);
  v.store.at = static_cast<uint8_t*>(shm::alloc(v.size));
  v.spare = static_cast<uint8_t*>(shm::alloc(v.size));
  v.before_size = 0;
  return v.store.at && v.spare;
}

void attach(Device& v, bool lo) {
  if (!v.attached) ++g_shared->listening;
  v.attached = true;
  v.lo = lo;
}

// bpf_validate
bool valid(const std::vector<Insn>& f) {
  const uint32_t size = static_cast<uint32_t>(f.size());
  if (!size) return false;
  for (uint32_t i = 0; i < size; ++i) {
    const Insn& p = f[i];
    const uint32_t left = size - i - 1;  // there are to jump to
    switch (p.code & 7) {
      case 0: case 1:  // BPF_LD, BPF_LDX
        switch (p.code & 0xe0) {
          case 0x00: case 0x80: break;                                       // BPF_IMM, BPF_LEN
          case 0x20: case 0x40: case 0xa0: if (p.k >= kMaxBuffer) return false; break;  // BPF_ABS, _IND, _MSH
          case 0x60: if (p.k >= 16) return false; break;                     // BPF_MEM
          default: return false;
        }
        break;
      case 2: case 3: if (p.k >= 16) return false; break;  // BPF_ST, BPF_STX
      case 4:                                              // BPF_ALU: up to BPF_NEG
        if ((p.code & 0xf0) > 0x80 || (((p.code & 0xf8) == 0x30) && !p.k)) return false;
        break;
      case 5:  // BPF_JMP: BPF_JA to BPF_JSET
        if ((p.code & 0xf0) > 0x40) return false;
        if ((p.code & 0xf0) ? p.jt >= left || p.jf >= left : p.k >= left) return false;
        break;
      default: break;  // BPF_RET, BPF_MISC
    }
  }
  return (f.back().code & 7) == 6;
}

// bpf_filter: how much of the packet to take
uint32_t run(const Insn* f, uint32_t count, const uint8_t* p, uint32_t size) {
  if (!f) return UINT32_MAX;
  uint32_t a = 0, x = 0, mem[16] = {};
  for (uint32_t pc = 0; pc < count; ++pc) {
    const Insn& i = f[pc];
    if (i.code > 0xff) return 0;
    const uint32_t other = (i.code & 8) ? x : i.k;  // BPF_X or BPF_K
    switch (i.code & 7) {
      case 0: {  // BPF_LD
        const uint32_t mode = i.code & 0xe0, width = i.code & 0x18;
        if (mode == 0x00 && !width) a = i.k;
        else if (mode == 0x60 && !width && i.k < 16) a = mem[i.k];
        else if (mode == 0x80 && !width) a = size;
        else if ((mode == 0x20 || mode == 0x40) && width != 0x18) {
          const uint64_t at = mode == 0x40 ? x + i.k : i.k;
          const uint32_t bytes = width == 0 ? 4 : width == 8 ? 2 : 1;
          if (at + bytes > size) return 0;
          a = 0;
          for (uint32_t n = 0; n < bytes; ++n) a = a << 8 | p[at + n];
        } else return 0;
        break;
      }
      case 1:  // BPF_LDX
        if (i.code == 0x01) x = i.k;
        else if (i.code == 0x61 && i.k < 16) x = mem[i.k];
        else if (i.code == 0x81) x = size;
        else if (i.code == 0xb1 && i.k < size) x = (p[i.k] & 15) << 2;
        else return 0;
        break;
      case 2: if (i.code != 2 || i.k >= 16) return 0; mem[i.k] = a; break;
      case 3: if (i.code != 3 || i.k >= 16) return 0; mem[i.k] = x; break;
      case 4:  // BPF_ALU
        switch (i.code & 0xf0) {
          case 0x00: a += other; break;
          case 0x10: a -= other; break;
          case 0x20: a *= other; break;
          case 0x30: if (!other) return 0; a /= other; break;
          case 0x40: a |= other; break;
          case 0x50: a &= other; break;
          case 0x60: a <<= other & 31; break;
          case 0x70: a >>= other & 31; break;
          case 0x80: if (i.code != 0x84) return 0; a = -a; break;
          default: return 0;
        }
        break;
      case 5: {  // BPF_JMP
        bool yes;
        switch (i.code & 0xf0) {
          case 0x00: if (i.code != 5) return 0; pc += i.k; continue;
          case 0x10: yes = a == other; break;
          case 0x20: yes = a > other; break;
          case 0x30: yes = a >= other; break;
          case 0x40: yes = a & other; break;
          default: return 0;
        }
        pc += yes ? i.jt : i.jf;
        break;
      }
      case 6: return i.code == 0x06 ? i.k : i.code == 0x16 ? a : 0;  // BPF_RET
      case 7:                                                       // BPF_MISC
        if (i.code == 0x07) x = a;
        else if (i.code == 0x87) a = x;
        else return 0;
    }
  }
  return 0;
}

// catchpacket. False when nobody has the device any more.
bool take(int minor, Device& v, const Packet& p, uint32_t snap) {
  const uint32_t link = link_size(p.lo);
  // struct bpf_hdr_ext, bpf_comp_hdr or bpf_hdr, and what puts the network's header on four bytes
  const uint32_t header = aligned(link + (v.extended ? 64 : v.compress ? 20 : 18)) - link;
  const uint32_t total = std::min(header + std::min(snap, p.size), v.size);
  if (header > total) return true;
  uint32_t at = aligned(v.store.size);
  bool wake = v.immediate;
  if (at + total > v.size) {
    if (!v.spare && !v.headdrop) {
      ++v.dropped;
      return !closed(v);
    }
    if (!v.spare) {
      v.dropped += v.hold.count;
      v.spare = v.hold.at;
      v.hold = {};
    }
    rotate(v);
    wake = true;
    at = 0;
  }
  uint8_t* h = v.store.at + at;
  memset(h, 0, header);
  timeval now{};
  if (!v.stampless) gettimeofday(&now, nullptr);
  const int32_t stamp[2] = {static_cast<int32_t>(now.tv_sec), static_cast<int32_t>(now.tv_usec)};
  uint32_t taken = total - header, same = 0;
  memcpy(h, stamp, 8);
  memcpy(h + 12, &p.size, 4);
  const uint16_t said = static_cast<uint16_t>(header);
  memcpy(h + 16, &said, 2);
  if (v.extended) {
    h[19] = p.out;  // BPF_HDR_EXT_FLAGS_DIR_OUT
    if (p.owned) {
      const int32_t pid = proc::self_pid();
      const char* slash = strrchr(g_exe_path, '/');
      memcpy(h + 20, &pid, 4);
      snprintf(reinterpret_cast<char*>(h + 24), 17, "%s", slash ? slash + 1 : g_exe_path);
    }
  }
  v.stats[1] += taken;
  v.stats[2] += p.lo ? link : 0;
  if (v.compress) {
    const uint32_t head = taken & 0xff;  // of a length cut to a byte, as there
    while (same + 4 <= std::min(head, v.before_size) && !memcmp(p.bytes + same, v.before + same, 4)) same += 4;
    memcpy(v.before, p.bytes, head);
    v.before_size = head;
    h[18] = static_cast<uint8_t>(same);
    if (same) {
      v.stats[5] += same;
      v.stats[6] = std::max<uint64_t>(v.stats[6], same);
    }
    ++v.stats[same ? 4 : 3];
  }
  taken -= same;
  memcpy(h + 8, &taken, 4);
  memcpy(h + header, p.bytes + same, taken);
  v.store.size = at + header + taken;
  ++v.store.count;
  if (wake) {
    ++g_shared->filled[minor];
    shm::wake_all(&g_shared->filled[minor]);
  }
  return tell(v);
}

// The device of a descriptor's minor, or null: it was closed meanwhile
Device* of(int minor) {
  Device& v = g_shared->of[minor];
  return v.id ? &v : nullptr;
}

enum : uint32_t { kNone = 0x20000000, kGet = 0x40000000, kSet = 0x80000000, kBoth = 0xc0000000 };
constexpr uint32_t request_of(uint32_t way, uint32_t number, uint32_t size) {
  return way | size << 16 | 'B' << 8 | number;
}
}  // namespace

void init() {
  g_shared = new (shm::alloc(sizeof(Shared))) Shared();
  g_shared->kernel = static_cast<uint32_t>(getpid());
  g_shared->nodes = 4;  // NBPFILTER
}

Sys open(unsigned minor, int flags) {
  // configd's IPConfiguration sends DHCP through one. The guest has Android's address, which no server
  // would confirm to it, and would lose it: it finds none, as before there were any.
  if (!strcmp(g_exe_path, "/usr/libexec/configd")) return Sys::fail(d::ENOENT_);
  if (proc::cred().euid) return Sys::fail(d::EACCES_);  // crw------- root wheel
  shm::Hold hold(g_shared->lock);
  if (minor >= static_cast<unsigned>(g_shared->nodes)) return Sys::fail(d::ENOENT_);
  if (static_cast<int>(minor) == g_shared->nodes - 1 && g_shared->nodes < kMost) ++g_shared->nodes;
  Device& v = g_shared->of[minor];
  if (v.id) {
    if (!closed(v)) return Sys::fail(d::EBUSY_);
    forget(v);
  }
  const int fd = socket(AF_UNIX, SOCK_DGRAM | (flags & (O_NONBLOCK | O_CLOEXEC)), 0);
  if (fd < 0) return Sys::fail(d::err(errno));
  sockaddr_un name;
  socklen_t len = named_socket::name_of(kPrefix, g_shared->kernel, ++g_shared->last, name);
  if (bind(fd, reinterpret_cast<sockaddr*>(&name), len)) {
    const int error = errno;
    close(fd);
    return Sys::fail(d::err(error));
  }
  v = {};
  v.id = g_shared->last;
  v.opener = proc::self_pid();
  v.size = 4096;     // BPF_BUFSIZE
  v.signal = 23;     // SIGIO
  v.direction = kIn | kOut;
  v.pktap = !identity::mac();  // bpf_wantpktap
  (void)!getrandom(v.uuid, sizeof v.uuid, 0);
  v.uuid[6] = (v.uuid[6] & 15) | 0x40;
  v.uuid[8] = (v.uuid[8] & 63) | 0x80;
  ++g_shared->open;
  tell(v);
  return Sys::ok(static_cast<uint64_t>(fd));
}

int minor_of(int fd) {
  sockaddr_un name;
  socklen_t len;
  if (!g_shared || !g_shared->open.load(std::memory_order_relaxed) || !named_socket::own_name(fd, kPrefix, name, len))
    return -1;
  uint32_t kernel = 0, id = 0;
  named_socket::parse(kPrefix, name, len, kernel, id);
  for (int i = 0; id && kernel == g_shared->kernel && i < g_shared->nodes; ++i)
    if (g_shared->of[i].id == id) return i;
  return -1;
}

int readable(int minor) {
  shm::Hold hold(g_shared->lock);
  const Device& v = g_shared->of[minor];
  if (!v.attached) return -1;
  return static_cast<int>(v.hold.at ? v.hold.size : v.store.size);
}

bool listening() { return g_shared && g_shared->listening.load(std::memory_order_relaxed); }

void tap(const Packet& p) {
  shm::Hold hold(g_shared->lock);
  for (int i = 0; i < g_shared->nodes; ++i) {
    Device& v = g_shared->of[i];
    if (!v.attached || v.lo != p.lo || !(v.direction & (p.out ? kOut : kIn))) continue;
    ++v.seen;
    const uint32_t snap = run(v.filter, v.filter_size, p.bytes, p.size);
    if (snap ? !take(i, v, p, snap) : !(v.seen % 256) && closed(v)) forget(v);
  }
}

// bpfread
Sys read(int fd, int minor, const iovec* parts, int count, ThreadHost* th) {
  uint64_t room = 0;
  for (int i = 0; i < count; ++i) room += parts[i].iov_len;
  std::vector<uint8_t> got;
  bool first = true;
  for (int64_t until = -1;;) {
    uint32_t seen, ticks;
    {
      shm::Hold hold(g_shared->lock);
      Device* v = of(minor);
      if (!v) return Sys::fail(d::ENXIO_);
      if (room != v->size) return Sys::fail(d::EINVAL_);
      const bool now = fcntl(fd, F_GETFL) & O_NONBLOCK;
      // Those there already are what a select was told of.
      const bool late = until >= 0 && clock_now() >= until;
      if (!v->hold.at && v->store.size && (v->immediate || now || late || (first && v->ticks))) rotate(*v);
      if (v->hold.at) {
        got.assign(v->hold.at, v->hold.at + v->hold.size);
        v->stats[0] += v->hold.count;
        v->spare = v->hold.at;
        v->hold = {};
        untell(*v, fd);
        break;
      }
      if (!v->attached) return Sys::fail(d::ENXIO_);
      if (now) return Sys::fail(d::EAGAIN_);
      if (late) return Sys::ok(0);
      seen = g_shared->filled[minor];
      ticks = v->ticks;
    }
    const int64_t at = clock_now();
    if (first && ticks) until = at + ticks * 10000000ll;
    first = false;
    if (th) __atomic_store_n(&th->location_wait, &g_shared->filled[minor], __ATOMIC_RELEASE);
    bool interrupted = thread_ending() || (th && guest_signal_has_pending(th));
    if (!interrupted) {
      threads::BlockingGuard blocking;
      shm::wait(&g_shared->filled[minor], seen, until < 0 ? -1 : std::max<int64_t>(until - at, 0), &interrupted);
    }
    if (th) __atomic_store_n(&th->location_wait, nullptr, __ATOMIC_RELEASE);
    if (interrupted || (th && guest_signal_has_pending(th))) {
      shm::Hold hold(g_shared->lock);
      Device* v = of(minor);
      if (!v || (!v->hold.at && !v->store.size)) return Sys::fail(v ? d::EINTR_ : d::ENXIO_);
      if (!v->hold.at) rotate(*v);  // and read at the next turn
    }
  }
  for (size_t i = 0, at = 0; at < got.size(); ++i) {
    const size_t n = std::min(parts[i].iov_len, got.size() - at);
    if (!trap::copy_out(reinterpret_cast<uint64_t>(parts[i].iov_base), got.data() + at, n)) return Sys::fail(d::EFAULT_);
    at += n;
  }
  return Sys::ok(got.size());
}

// bpfwrite's checks. shortcut: Android takes no frame made by an app, so none is sent: ENETDOWN, what
// XNU says of an interface that is down or not the caller's to use.
Sys write(int minor, const iovec* parts, int count) {
  uint64_t size = 0;
  for (int i = 0; i < count; ++i) size += parts[i].iov_len;
  shm::Hold hold(g_shared->lock);
  const Device* v = of(minor);
  if (!v || !v->attached) return Sys::fail(d::ENXIO_);
  if (!size) return Sys::ok(0);
  const uint32_t link = v->lo || v->complete ? 0 : 14;
  if (!v->batch && (size < link || size > kMaxWrite ||
                    (!v->most && size - link > static_cast<uint64_t>(netif::mtu(v->lo)) + 18)))  // BPF_WRITE_LEEWAY
    return Sys::fail(d::err(EMSGSIZE));
  return Sys::fail(d::err(ENETDOWN));
}

// bpfioctl
bool ioctl(int fd, int minor, uint32_t request, uint64_t arg, Sys* out) {
  if (request == 0x8004667eu || request == 0x20006601u || request == 0x20006602u) return false;
  const uint32_t size = (request >> 16) & 0x1fff;
  alignas(8) uint8_t b[64] = {};
  if (size > sizeof b) {
    *out = Sys::fail(d::EINVAL_);
    return true;
  }
  if ((request & kSet) && size && !trap::copy_in(b, arg, size)) {
    *out = Sys::fail(d::EFAULT_);
    return true;
  }
  uint32_t given = 0;
  memcpy(&given, b, 4);
  std::vector<Insn> program;
  uint64_t from = 0;  // struct bpf_program64 and bpf_program32: bf_insns
  memcpy(&from, b + (size == 16 ? 8 : 4), size == 16 ? 8 : 4);
  const uint32_t number = request & 0xff;
  const bool filter = (number == 103 || number == 126) && (size == 16 || size == 8) && (request & kBoth) == kSet;
  int error = 0;
  if (filter && from && given <= kMaxInsns) {
    program.resize(given);
    if (!given || !trap::copy_in(program.data(), from, given * sizeof(Insn)) || !valid(program)) error = d::EINVAL_;
  } else if (filter && given) {
    error = d::EINVAL_;
  }

  shm::Hold hold(g_shared->lock);
  Device* v = of(minor);
  if (!v) {
    *out = Sys::fail(d::ENXIO_);
    return true;
  }
  auto give = [&](uint32_t value) { memcpy(b, &value, 4); };
  auto named = [&](const uint8_t* at) {  // the interface: 1 lo0, 0 en0, or -1
    const std::string_view name(reinterpret_cast<const char*>(at), strnlen(reinterpret_cast<const char*>(at), 15));
    return name == "lo0" ? 1 : name == "en0" ? 0 : -1;
  };
  auto number_of = [](uint32_t way, uint32_t n, uint32_t length = 4) { return request_of(way, n, length); };
  if (filter && !error) {
    Insn* made = nullptr;
    if (!program.empty()) {
      made = static_cast<Insn*>(shm::alloc(program.size() * sizeof(Insn)));
      memcpy(made, program.data(), program.size() * sizeof(Insn));
    }
    if (v->filter) shm::free(v->filter);
    v->filter = made;
    v->filter_size = static_cast<uint32_t>(program.size());
    if (number == 103 || !made) reset(*v);  // BIOCSETFNR keeps what there is
  } else if (!filter) {
    switch (request) {
      case 0x4004667fu: give(v->store.size); break;  // FIONREAD
      case 0x8004667du: break;                       // FIOASYNC: nobody is ever named to be told (bd_sigio)
      case 0xc0206921u: {                            // SIOCGIFADDR
        uint32_t ip = htonl(INADDR_LOOPBACK), mask;
        if (!v->attached) error = d::EINVAL_;
        else if (!v->lo && !trap::net_en0_ipv4(&ip, &mask)) error = d::EADDRNOTAVAIL_;
        const uint8_t in[4] = {16, 2, 0, 0};
        memset(b + 16, 0, 16);
        memcpy(b + 16, in, 4);
        memcpy(b + 20, &ip, 4);
        break;
      }
      case number_of(kGet, 102): give(v->size); break;  // BIOCGBLEN
      case number_of(kBoth, 102):                       // BIOCSBLEN
        if (v->attached) error = d::EINVAL_;
        else give(v->size = std::clamp(given, 32u, kLargest));
        break;
      case number_of(kNone, 104, 0): reset(*v); break;                          // BIOCFLUSH
      case number_of(kNone, 105, 0): error = v->attached ? 0 : d::EINVAL_; break;  // BIOCPROMISC
      case number_of(kGet, 106):                                                // BIOCGDLT: DLT_NULL, DLT_EN10MB
        if (v->attached) give(!v->lo);
        else error = d::EINVAL_;
        break;
      case number_of(kBoth, 121, 12): {  // BIOCGDLTLIST
        uint64_t list;
        memcpy(&list, b + 4, 8);
        const uint32_t type = !v->lo;
        if (!v->attached) error = d::EINVAL_;
        else if (list && !given) error = d::ENOMEM_;
        else if (list && !trap::copy_out(list, &type, sizeof type)) error = d::EFAULT_;
        give(1);
        break;
      }
      case number_of(kSet, 120):  // BIOCSDLT
        if (!v->attached || given != uint32_t{!v->lo}) error = d::EINVAL_;
        break;
      case number_of(kGet, 107, 32):  // BIOCGETIF
        if (v->attached) memcpy(b, v->lo ? "lo0" : "en0", 4);
        else error = d::EINVAL_;
        break;
      case number_of(kSet, 108, 32):  // BIOCSETIF
        if (const int lo = named(b); lo < 0) error = d::ENXIO_;
        else if (!make_buffers(*v)) error = d::ENOMEM_;
        else {
          attach(*v, lo);
          reset(*v);
        }
        break;
      case number_of(kSet, 109, 16): case number_of(kSet, 109, 8): {  // BIOCSRTIMEOUT
        int64_t seconds;
        int32_t micros;
        memcpy(&seconds, b, 8);
        memcpy(&micros, b + (size == 16 ? 8 : 4), 4);
        if (size == 8) seconds = static_cast<int32_t>(given);
        if (seconds < 0 || seconds > 100000000 || micros < 0 || micros >= 1000000) error = d::EINVAL_;  // itimerfix
        else v->ticks = static_cast<uint32_t>(std::min<int64_t>((seconds * 1000000 + micros + 9999) / 10000, INT_MAX - 1));
        break;
      }
      case number_of(kGet, 110, 16): case number_of(kGet, 110, 8): {  // BIOCGRTIMEOUT
        const uint32_t micros = v->ticks % 100 * 10000;
        give(v->ticks / 100);
        memcpy(b + (size == 16 ? 8 : 4), &micros, 4);
        break;
      }
      case number_of(kGet, 111, 8):  // BIOCGSTATS
        give(v->seen);
        memcpy(b + 4, &v->dropped, 4);
        break;
      case number_of(kSet, 112): v->immediate = b[0]; break;  // BIOCIMMEDIATE, of whose number a byte is looked at
      case number_of(kGet, 113): give(0x10001); break;        // BIOCVERSION: 1.1
      case number_of(kGet, 114): give(v->signal); break;      // BIOCGRSIG
      case number_of(kSet, 115):                              // BIOCSRSIG
        if (given >= 32) error = d::EINVAL_;
        else v->signal = given;
        break;
      case number_of(kGet, 116): give(v->complete); break;  // BIOCGHDRCMPLT
      case number_of(kSet, 117):                            // BIOCSHDRCMPLT
        if (!given && v->batch) error = d::EINVAL_;
        else v->complete = given;
        break;
      case number_of(kGet, 118): give((v->direction & kOut) != 0); break;            // BIOCGSEESENT
      case number_of(kSet, 119): v->direction = given ? kIn | kOut : kIn; break;     // BIOCSSEESENT
      case number_of(kGet, 122): give(v->traffic); break;                            // BIOCGETTC
      case number_of(kSet, 123):                                                     // BIOCSETTC: SO_VALID_TC
        if ((given && v->batch) || given > 900 || given % 100) error = d::EINVAL_;
        else v->traffic = given;
        break;
      case number_of(kSet, 124): v->extended = given; break;  // BIOCSEXTHDR
      case number_of(kBoth, 125, 32): {                       // BIOCGIFATTACHCOUNT
        const int lo = named(b);
        uint32_t count = 0;
        for (int i = 0; i < g_shared->nodes; ++i) {
          const Device& o = g_shared->of[i];
          count += o.attached && o.lo == (lo == 1) && !closed(o);
        }
        if (lo < 0) error = d::ENXIO_;
        memcpy(b + 16, &count, 4);
        break;
      }
      case number_of(kGet, 127): give(v->pktap); break;       // BIOCGWANTPKTAP
      case number_of(kBoth, 127): v->pktap = given; break;    // BIOCSWANTPKTAP
      case number_of(kSet, 128): v->headdrop = given; break;  // BIOCSHEADDROP
      case number_of(kGet, 128): give(v->headdrop); break;    // BIOCGHEADDROP
      case number_of(kSet, 129): v->truncate = given; break;  // BIOCSTRUNCATE
      case number_of(kGet, 130, 16): memcpy(b, v->uuid, 16); break;  // BIOCGETUUID
      case number_of(kSet, 131, 32): {                               // BIOCSETUP
        Device* o = nullptr;
        for (int i = 0; i < g_shared->nodes && !o; ++i)
          if (g_shared->of[i].id && !memcmp(g_shared->of[i].uuid, b, 16)) o = &g_shared->of[i];
        const int lo = named(b + 16);
        if (lo < 0) error = d::ENXIO_;
        else if (!o) error = d::ENOENT_;
        else if (o->opener != v->opener) error = d::EACCES_;
        else if (!o->store.at) error = d::ENOENT_;
        else if (o->size != v->size) error = d::EINVAL_;
        else if (o != v && !make_buffers(*v)) error = d::ENOMEM_;
        else if (o != v) {
          v->extended = o->extended;
          v->pktap = o->pktap;
          v->truncate = o->truncate;
          v->v2 = o->v2;
          v->compress = o->compress;
          v->headdrop = o->headdrop;
          v->batch = v->divert = false;
          memcpy(v->store.at, o->store.at, o->store.size);
          v->store.size = o->store.size;
          v->store.count = o->store.count;
          if (o->hold.at) {
            v->hold = {v->spare, o->hold.size, o->hold.count};
            v->spare = nullptr;
            memcpy(v->hold.at, o->hold.at, o->hold.size);
          }
          memcpy(v->before, o->before, sizeof v->before);
          v->before_size = o->before_size;
          memcpy(v->stats, o->stats, sizeof v->stats);
          attach(*v, lo);
        } else attach(*v, lo);
        break;
      }
      case number_of(kSet, 132): v->v2 = given; break;  // BIOCSPKTHDRV2
      case number_of(kSet, 133): break;                 // BIOCGPKTHDRV2, which says _IOW, so gives nothing
      case number_of(kGet, 134): case number_of(kGet, 137): give(v->compress); break;  // BIOCGHDRCOMP, _HDRCOMPON
      case number_of(kSet, 135):                                                       // BIOCSHDRCOMP
        if (given > 1 || v->attached) error = d::EINVAL_;
        else v->compress = given;
        break;
      case number_of(kGet, 136, 56): memcpy(b, v->stats, 56); break;  // BIOCGHDRCOMPSTATS
      case number_of(kGet, 138): give(v->direction); break;           // BIOCGDIRECTION
      case number_of(kSet, 139):                                      // BIOCSDIRECTION
        if (given > 3) error = d::EINVAL_;
        else v->direction = given;
        break;
      case number_of(kSet, 140):  // BIOCSWRITEMAX
        if (given > kMaxWrite) error = d::EINVAL_;
        else v->most = given;
        break;
      case number_of(kGet, 141): give(v->most); break;   // BIOCGWRITEMAX
      case number_of(kGet, 142): give(v->batch); break;  // BIOCGBATCHWRITE
      case number_of(kSet, 143):                         // BIOCSBATCHWRITE
        if (given && (!v->complete || v->traffic)) error = d::EINVAL_;
        else v->batch = given;
        break;
      case number_of(kGet, 144): give(v->stampless); break;    // BIOCGNOTSTAMP
      case number_of(kSet, 145): v->stampless = given; break;  // BIOCSNOTSTAMP
      case number_of(kGet, 146): give(v->divert); break;       // BIOCGDVRTIN
      case number_of(kSet, 146): {  // BIOCSDVRTIN. shortcut: kept, but the host's traffic is not taken away
        bool taken = false;
        for (const Device& o : g_shared->of) taken |= o.attached && o.divert && o.lo == v->lo;
        if (!v->attached) error = d::ENXIO_;
        else if (given ? taken : !v->divert) error = given ? d::err(EALREADY) : d::EINVAL_;
        else v->divert = given;
        break;
      }
      default: error = d::EINVAL_;
    }
  }
  if (!error && (request & kGet) && size && !trap::copy_out(arg, b, size)) error = d::EFAULT_;
  tell(*v);
  untell(*v, fd);
  *out = error ? Sys::fail(error) : Sys::ok();
  return true;
}

}  // namespace idroid::bpf
