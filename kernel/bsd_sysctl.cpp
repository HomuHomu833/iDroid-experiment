// SPDX-License-Identifier: GPL-3.0-or-later

// sysctl: the values an iPhone 14 (iPhone14,7, D27AP, A15) on iOS 27.2.1 (24B156) reports,
// with host counts for CPUs and memory, and the device and system of the root (identity.h).
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/sysinfo.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/auxv.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <unistd.h>

#include <pthread.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include "amfi.h"
#include "bluetooth.h"
#include "cellular.h"
#include "commpage.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "hostlink.h"
#include "identity.h"
#include "iokit.h"
#include "ipc.h"
#include "mig.h"
#include "panel_clients.h"
#include "loader.h"
#include "log.h"
#include "motion_socket.h"
#include "path.h"
#include "proc.h"
#include "sensors.h"
#include "signals.h"
#include "sysctl_reply.h"
#include "sysv_ipc.h"
#include "threads.h"
#include "trap.h"
#include "vm.h"

namespace idroid { extern char g_exe_path[1024]; }
namespace idroid::trap {

// kern.version and host_kernel_version: XNU's version string.
const char* kernel_version() {
  return loader::is_macos()
      ? "Darwin Kernel Version 27.2.0: Tue Oct 13 21:26:30 PDT 2026; root:xnu-13432.42.3~28/RELEASE_ARM64_T8103"
      : identity::get().kern_version;
}
Sys resolve4(const uint64_t* a);
Sys dns4(const uint64_t* a);
Sys net_mib(const int* name, unsigned n, uint64_t oldp, uint64_t oldlenp);
namespace {

namespace d = idroid::darwin;

enum class T { kStr, kI32, kI64, kOpaque };

struct Value {
  T type;
  const char* s = nullptr;
  int64_t i = 0;
  const void* p = nullptr;
  size_t len = 0;
};

using Getter = Value (*)();

// Which kernels have a name: a release iPhone's and a release Mac's are built from different
// configurations (XNU config/MASTER.arm64.iPhoneOS and MASTER.arm64.MacOSX).
enum class On { kBoth, kIos, kMac };

// Who may write (CTLFLAG_WR, CTLFLAG_ANYBODY). kAny: a write is accepted and ignored, as every
// name was answered before num() came; move a name off it with the errors XNU gives.
enum Who { kAny, kRead, kRoot, kAnybody };

struct Entry {
  const char* name;
  int oid[4];  // the numbers of its parts, or {0}: those of kNumbers, or any (places())
  Getter get;
  // Names whose handler reads the new value (XNU SYSCTL_PROC): the call's arguments, oldp at a[2].
  Sys (*rw)(const uint64_t* a) = nullptr;
  On on = On::kBoth;
  // A number of num() below: who may write it, its first value (when `get` gives none), what a
  // new one must be within, and the error when it is not (0: it is moved to the nearest limit).
  Who who = kAny;
  T type = T::kI32;
  int64_t first = 0, low = INT64_MIN, high = INT64_MAX;
  int error = d::EINVAL_;
  const char* entitlement = nullptr;  // that a writer must have

  constexpr Entry limit(int64_t lo, int64_t hi, int e = d::EINVAL_) const {
    Entry r = *this;
    r.low = lo, r.high = hi, r.error = e;
    return r;
  }
  constexpr Entry writer(const char* key) const {
    Entry r = *this;
    r.entitlement = key;
    return r;
  }
};

// A variable XNU declares with SYSCTL_INT and the like: one value for the whole system, which
// `who` may write. shortcut: a tunable of the network stack or of memory is kept and answered,
// while Android's kernel does that work its own way.
constexpr Entry num(const char* name, int64_t first, Who who = kRead, T type = T::kI32, On on = On::kBoth) {
  return {name, {0}, nullptr, nullptr, on, who, type, first};
}
constexpr Entry num(const char* name, Who who, Getter get) { return {name, {0}, get, nullptr, On::kBoth, who}; }

int ncpu() { return static_cast<int>(sysconf(_SC_NPROCESSORS_CONF)); }
int64_t memsize() {
  struct sysinfo si;
  sysinfo(&si);
  return static_cast<int64_t>(si.totalram) * si.mem_unit;
}

// The CPU features XNU reports (hw.optional.arm.*, arm.caps), as a bitmap of CAP_BIT_* bits
// (xnu osfmk/arm/cpu_capabilities_public.h, 92 bits in 12 bytes). Guest code runs on the host
// CPU, so each bit comes from the host: its HWCAPs (Linux uapi asm/hwcap.h bit numbers, as
// old NDK headers lack the newer names), or the ID registers Linux lets user space read.
// Never set: SME and MTE (Apple's ABI for them is not the host's, as the commpage says),
// SPECRES (Linux does not enable its instructions at EL0), FP_SyncExceptions (no FP traps).
struct ArmCaps { uint8_t bytes[12]; };
const ArmCaps& arm_caps() {
  static const ArmCaps caps = [] {
    ArmCaps c{};
    const uint64_t hw = getauxval(AT_HWCAP), hw2 = getauxval(AT_HWCAP2);
    auto set = [&](int bit, bool on) { if (on) c.bytes[bit >> 3] |= uint8_t(1u << (bit & 7)); };
    auto h1 = [&](int b) { return ((hw >> b) & 1) != 0; };
    auto h2 = [&](int b) { return ((hw2 >> b) & 1) != 0; };
    // The ID registers trap to the kernel, which answers its sanitized copy: only with
    // HWCAP_CPUID (Linux 4.11), else the read is SIGILL (Android 8 kernels may be 4.4).
    uint64_t isar1 = 0, pfr0 = 0;
    if (h1(11)) {
      __asm__ volatile("mrs %0, ID_AA64ISAR1_EL1" : "=r"(isar1));
      __asm__ volatile("mrs %0, ID_AA64PFR0_EL1" : "=r"(pfr0));
    }
    // Pointer authentication level: the larger of the IMPDEF (API) and QARMA (APA) fields;
    // XNU reads API alone, as Apple's CPUs use their own algorithm.
    const unsigned pac = std::max((isar1 >> 8) & 0xf, (isar1 >> 4) & 0xf);
    set(0, h1(27));                 // FlagM
    set(1, h2(7));                  // FlagM2
    set(2, h1(23));                 // FHM (ASIMDFHM)
    set(3, h1(20));                 // DotProd (ASIMDDP)
    set(4, h1(17));                 // SHA3
    set(5, h1(12));                 // RDM (ASIMDRDM)
    set(6, h1(8));                  // LSE (ATOMICS)
    set(7, h1(6));                  // SHA256 (SHA2)
    set(8, h1(21));                 // SHA512
    set(9, h1(5));                  // SHA1
    set(10, h1(3));                 // AES
    set(11, h1(4));                 // PMULL
    set(13, h1(29));                // SB
    set(14, h2(8));                 // FRINTTS (FRINT)
    set(15, h1(15));                // LRCPC
    set(16, h1(26));                // LRCPC2 (ILRCPC)
    set(17, h1(14));                // FCMA
    set(18, h1(13));                // JSCVT
    set(19, h1(30));                // PAuth (PACA)
    set(20, h1(30) && pac >= 3);    // PAuth2
    set(21, h1(30) && pac >= 4);    // FPAC
    set(22, h1(16));                // DPB (DCPOP)
    set(23, h2(0));                 // DPB2 (DCPODP)
    set(24, h2(14));                // BF16
    set(25, h2(13));                // I8MM
    set(26, h2(31));                // WFxT
    set(27, h2(21));                // RPRES
    set(28, h2(19));                // ECV
    set(29, h2(20));                // AFP
    set(30, h1(25));                // LSE2 (USCAT)
    set(31, ((pfr0 >> 56) & 0xf) >= 1);  // CSV2
    set(32, ((pfr0 >> 60) & 0xf) >= 1);  // CSV3
    set(33, h1(24));                // DIT
    set(34, h1(9));                 // FP16 (FPHP)
    set(35, h1(28));                // SSBS
    set(36, h2(17));                // BTI
    set(49, h1(1));                 // AdvSIMD (ASIMD)
    set(50, h1(1));                 // AdvSIMD_HPFPCvt: half-precision conversion is base AdvSIMD
    set(51, h1(7));                 // CRC32
    set(58, ((isar1 >> 28) & 0xf) >= 1);  // PACIMP (GPI)
    set(64, h2(44));                // HBC
    set(65, h2(32));                // EBF16
    set(67, h2(34));                // CSSC
    set(68, h1(30) && pac >= 5);    // FPACCOMBINE
    return c;
  }();
  return caps;
}
int arm_cap(int bit) { return (arm_caps().bytes[bit >> 3] >> (bit & 7)) & 1; }

Value str(const char* s) { return {T::kStr, s}; }

Sys read_value(const Entry& e, uint64_t oldp, uint64_t oldlenp);

// The sysctls XNU answers from IODeviceTree:/chosen (bsd/kern/kern_sysctl.c, with
// IOGetBootUUID, IOGetApfsPrebootUUID, IOGetAssociatedApfsVolgroupUUID, IOGetBootObjectsPath and
// IOGetBootManifestHash of iokit/bsddev/IOKitBSDInit.cpp).
enum class Chosen { kBootUuid, kPrebootUuid, kVolGroupUuid, kBootObjects };

// A UUID string property: at most a uuid_string_t (37 bytes), read up to its NUL, and a UUID.
bool chosen_uuid(const char* key, std::string* out) {
  std::string v;
  if (!iokit::chosen_data(key, &v) || v.size() > 37) return false;
  v = v.c_str();
  if (v.size() != 36) return false;
  for (size_t i = 0; i < 36; ++i)
    if ((i == 8 || i == 13 || i == 18 || i == 23) ? v[i] != '-' : !isxdigit(static_cast<unsigned char>(v[i])))
      return false;
  *out = v;
  return true;
}

bool chosen_value(Chosen which, std::string* out) {
  switch (which) {
    case Chosen::kBootUuid: return chosen_uuid("boot-uuid", out);
    case Chosen::kPrebootUuid: return chosen_uuid("apfs-preboot-uuid", out);
    case Chosen::kVolGroupUuid:  // the preboot volume group, or the one a special boot names
      return chosen_uuid("apfs-preboot-uuid", out) || chosen_uuid("associated-volume-group", out);
    case Chosen::kBootObjects: {
      // An Apple Silicon Mac's boot-objects-path, else an iPhone's boot manifest hash in
      // upper-case hex (the boot objects are in the Preboot volume under that name).
      std::string v;
      if (iokit::chosen_data("boot-objects-path", &v) && v.size() <= 1024) {
        *out = v.c_str();
        return true;
      }
      if (!iokit::chosen_data("boot-manifest-hash", &v) || v.size() > 48) return false;
      static const char kHex[] = "0123456789ABCDEF";
      out->clear();
      for (unsigned char c : v) *out += kHex[c >> 4], *out += kHex[c & 15];
      return true;
    }
  }
  return false;
}

thread_local std::string g_chosen_reply;

Sys chosen_sysctl(const uint64_t* a, Chosen which) {
  std::string v;
  if (!chosen_value(which, &v)) return Sys::fail(d::ENOENT_);
  if (a[4]) return Sys::fail(d::EPERM_);  // CTLFLAG_RD
  g_chosen_reply = v;
  const Entry reply{"", {0}, [] { return str(g_chosen_reply.c_str()); }};
  return read_value(reply, a[2], a[3]);
}

Value i32(int64_t v) { return {T::kI32, nullptr, v}; }
Value i64(int64_t v) { return {T::kI64, nullptr, v}; }

struct timeval32x { int64_t sec; int32_t usec; int32_t pad; };
const timeval32x kZeroTimeval{};

char g_boot_session_uuid[37];

const char* boot_session_uuid() {
  return g_boot_session_uuid;
}

// An int answer, as XNU's SYSCTL_OUT gives it: ENOMEM when oldp has no room.
Sys out_int(int32_t v, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return Sys::ok();
  uint64_t cap, len = sizeof v;
  if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
  if (oldp && cap < len) return Sys::fail(d::ENOMEM_);
  if (oldp && !copy_out(oldp, &v, sizeof v)) return Sys::fail(d::EFAULT_);
  return copy_out(oldlenp, &len, sizeof len) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

// kern.grade_cputype: newp = {cputype, cpusubtype} -> how much exec prefers that slice, 0 =
// not at all (XNU bsd/kern/kern_sysctl.c sysctl_grade_cputype, bsd/dev/arm/kern_machdep.c
// ml_grade_binary on an arm64e host). dyld ranks a fat file's slices by it.
Sys grade_cputype(const uint64_t* a) {
  int32_t t[2] = {};  // no new value: XNU grades {0, 0}
  if (a[4]) {
    if (a[5] < sizeof t) return Sys::fail(d::EINVAL_);
    if (!copy_in(t, a[4], sizeof t)) return Sys::fail(d::EFAULT_);
  }
  constexpr int32_t kArm64 = 0x0100000c;
  constexpr uint32_t kFeatureMask = 0xff000000, kPtrAuthAbi = 0x80000000;
  const uint32_t sub = static_cast<uint32_t>(t[1]) & ~kFeatureMask, features = static_cast<uint32_t>(t[1]) & kFeatureMask;
  int32_t grade = 0;
  if (t[0] == kArm64) {
    if (sub == 2) {  // CPU_SUBTYPE_ARM64E
      // iOS refuses unversioned (iOS 13) arm64e; the preferred ptrauth ABI is v0 on iOS, v1 on macOS.
      const bool mac = loader::is_macos();
      if (mac || (features & kPtrAuthAbi)) grade = ((features >> 24) & 0xf) <= (mac ? 1u : 0u) ? 12 : 11;
    } else if (sub == 1) {
      grade = 10;  // CPU_SUBTYPE_ARM64_V8
    } else if (sub == 0) {
      grade = 9;  // CPU_SUBTYPE_ARM64_ALL
    }
  }
  return out_int(grade, a[2], a[3]);
}

// kern.wq_limit_cooperative_threads (write-only; XNU bsd/pthread/pthread_workqueue.c):
// libdispatch's strict cooperative pool asks for -1 before its workqueue has any thread.
Sys wq_limit_cooperative_threads(const uint64_t* a) {
  int32_t v = 0;
  if (!a[4]) return out_int(0, a[2], a[3]);
  if (a[5] != sizeof v) return Sys::fail(d::EINVAL_);
  if (!copy_in(&v, a[4], sizeof v)) return Sys::fail(d::EFAULT_);
  if (v != 0 && v != -1) return Sys::fail(d::EINVAL_);
  // shortcut: the strict per-QoS limit is accepted but not applied to the cooperative pool,
  // and a process with no workqueue yet is not told ENOTSUP; upgrade if dispatch shows it.
  if (threads::worker_count() > 0) return Sys::fail(d::ENOTSUP_);
  return Sys::ok();
}

// vm.self_region_footprint (XNU bsd/vm/vm_unix.c): this task's flag, read, then set from
// the new value. shortcut: vm_region does not switch to footprint dispositions when it is
// set; upgrade if footprint(1) or libmalloc's reports need them.
int g_self_region_footprint;
Sys self_region_footprint(const uint64_t* a) {
  const Sys r = out_int(g_self_region_footprint, a[2], a[3]);
  if (r.err || !a[4]) return r;
  int32_t v = 0;
  if (a[5] < sizeof v) return Sys::fail(d::EINVAL_);
  if (!copy_in(&v, a[4], sizeof v)) return Sys::fail(d::EFAULT_);
  g_self_region_footprint = v != 0;
  return Sys::ok();
}

// A statistics structure nothing counts into (XNU's ip_getstat and the like): Android shows an app
// none of the host's counters. shortcut: count here if a program ever needs one of them.
template <uint32_t kSize>
Sys no_stats(const uint64_t* a) {
  static const uint8_t none[kSize] = {};
  return stats_out(a, none, kSize);
}
// The same declared with SYSCTL_STRUCT, for which a buffer too small is ENOMEM.
template <uint32_t kSize>
Value no_struct() {
  static const uint8_t none[kSize] = {};
  return {T::kOpaque, nullptr, 0, none, kSize};
}

// The ports a sleeping interface was asked to keep (XNU bsd/net/if_ports_used.c): struct xnpigen and
// no struct net_port_info (140 bytes), as no interface sleeps here.
// shortcut: PRIV_NET_PRIVILEGED_NETWORK_STATISTICS is root alone; an entitlement gives it too.
Sys ports_used(const uint64_t* a) {
  if (proc::cred().euid != 0 || a[4]) return Sys::fail(d::EPERM_);
  static const uint32_t none[8] = {sizeof none, 0, 0, 140};
  return read_value({"", {0}, [] { return Value{T::kOpaque, nullptr, 0, none, sizeof none}; }}, a[2], a[3]);
}

// kern.ipc.mbstat and mb_stat (XNU bsd/sys/mbuf.h; bsd/kern/uipc_mbuf.c mbinit): the sizes of XNU's
// network buffers. The host keeps its own, so there are none of any class.
Value mbstat() {
  static const auto stat = [] {
    std::array<uint32_t, 584 / 4> s{};  // struct mbstat: m_mtypes[256] of 16 bits is words 7 to 134
    s[137] = 512;                       // m_msize: _MSIZE
    s[138] = 2048;                      // m_mclbytes
    s[139] = 576;                       // m_minclsize: MLEN + MHLEN
    s[140] = s[141] = 288;              // m_mlen, m_mhlen: less struct m_hdr_common, 224 bytes
    s[144] = 4096;                      // m_bigmclbytes
    return s;
  }();
  return {T::kOpaque, nullptr, 0, stat.data(), sizeof stat};
}
Value mb_stat() {
  struct Class { char name[16]; uint32_t size, counts[29]; };  // mb_class_stat_t
  static_assert(sizeof(Class) == 136);
  static const struct { uint32_t count, pad; Class classes[7]; } stat = [] {
    auto of = [](const char* name, uint32_t size) {
      Class c{};
      strncpy(c.name, name, sizeof c.name - 1);
      c.size = size;
      c.counts[17] = 1;  // mbcl_mc_state: MCS_ONLINE
      return c;
    };
    return decltype(stat){7, 0, {of("mbuf", 512), of("cl", 2048), of("bigcl", 4096), of("16kcl", 16384),
                                 of("mbuf_cl", 2560), of("mbuf_bigcl", 4608), of("mbuf_16kcl", 16896)}};
  }();
  return {T::kOpaque, nullptr, 0, &stat, sizeof stat};
}

// A read-write int: the old value out, then the new one in, which only root may write (a
// sysctl without CTLFLAG_ANYBODY), and `ok` must accept.
// shortcut: kept per process, where XNU has one value for the system; move to the shared
// arena if one process's write must be seen by another.
Sys rw_int(int32_t& value, const uint64_t* a, bool (*ok)(int32_t), bool anybody = false) {
  const Sys r = out_int(value, a[2], a[3]);
  if (r.err || !a[4]) return r;
  if (!anybody && proc::cred().euid != 0) return Sys::fail(d::EPERM_);
  int32_t v = 0;
  if (a[5] != sizeof v) return Sys::fail(d::EINVAL_);
  if (!copy_in(&v, a[4], sizeof v)) return Sys::fail(d::EFAULT_);
  if (!ok(v)) return Sys::fail(d::EINVAL_);
  value = v;
  return Sys::ok();
}

// kern.msgbuf (XNU bsd/kern/subr_log.c): the kernel message buffer's size, CONFIG_MSG_BSIZE:
// 16384 on iPhone kernels (msgb_small), 131072 on the Mac's (msgb_large). log_setsize takes
// 1 byte to MAX_MSG_BSIZE (1 MiB).
int32_t g_msgbuf_size = -1;
Sys msgbuf(const uint64_t* a) {
  if (g_msgbuf_size < 0) g_msgbuf_size = loader::is_macos() ? 131072 : 16384;
  return rw_int(g_msgbuf_size, a, [](int32_t v) { return v > 0 && v <= (1 << 20); });
}

// kern.coredump, kern.sugid_coredump and kern.ucoredump (XNU bsd/kern/kern_core.c's defaults):
// 0 or 1. shortcut: a crash here writes no core file whatever they say.
int32_t g_coredump = 1, g_sugid_coredump, g_ucoredump;
bool zero_or_one(int32_t v) { return v == 0 || v == 1; }

// kern.system_version_compat (XNU bsd/kern/kern_sysctl.c): this task's flag, which any user sets.
// shortcut: not passed on by fork, and nothing else reads it (Libsystem picks the plist).
int32_t g_version_compat;
Sys version_compat(const uint64_t* a) {
  const Sys r = out_int(g_version_compat, a[2], a[3]);
  if (r.err || !a[4]) return r;
  int32_t v = 0;
  if (a[5] != sizeof v) return Sys::fail(d::EINVAL_);
  if (!copy_in(&v, a[4], sizeof v)) return Sys::fail(d::EFAULT_);
  g_version_compat = v != 0;
  return Sys::ok();
}

// kern.memorystatus_do_fastwake_warmup_all (XNU bsd/kern/kern_memorystatus_freeze.c): write
// only, root or the memorystatus entitlement. Nothing is swapped out here, so nothing to do.
Sys fastwake_warmup(const uint64_t* a) {
  char value[8];
  if (!a[4]) return Sys::fail(d::EINVAL_);
  if (proc::cred().euid != 0 &&
      !entitlement(g_exe_path, "com.apple.private.memorystatus", value, sizeof value))
    return Sys::fail(d::EPERM_);
  return Sys::ok();
}

// Pages free or easily freed (memorystatus_available_pages), from the level, their percentage.
int64_t available_pages() { return memsize() / 16384 * proc::memorystatus_level() / 100; }

// vm.get_owned_vmobjects (XNU bsd/kern/kern_sysctl.c, kern/task.c): a task port name in,
// {u64 entries; vm_object_query_data_t[entries] (56 bytes each)} out, of the objects the task
// owns (purgeable and ledger-tagged memory). A probe gives 0 bytes when it owns none.
// shortcut: no object is owned by a task here (nothing is purgeable, nothing is tagged), so
// the list is always empty; list them if footprint(1) is brought up.
Sys owned_vmobjects(const uint64_t* a) {
  uint64_t oldlen = 0;
  if (a[2] && (!a[3] || !copy_in(&oldlen, a[3], sizeof oldlen))) return Sys::fail(d::EFAULT_);
  if (a[5] != 4 || !a[4] || (a[2] && oldlen == 0)) return Sys::fail(d::EINVAL_);
  uint32_t name = 0;
  if (!copy_in(&name, a[4], sizeof name)) return Sys::fail(d::EFAULT_);
  uint64_t data = 0;
  const mig::Kobj k = ipc::kobject_of(name, &data);
  if (k != mig::Kobj::kTask && k != mig::Kobj::kTaskInfo) return Sys::fail(d::ESRCH_);
  uint64_t out_len = 0;
  if (a[2]) {
    if (oldlen < 8 + 56) return Sys::fail(d::ENOMEM_);
    const uint64_t entries = 0;
    if (!copy_out(a[2], &entries, sizeof entries)) return Sys::fail(d::EFAULT_);
    out_len = sizeof entries;
  }
  if (a[3] && !copy_out(a[3], &out_len, sizeof out_len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

// vm.darkwake_mode (XNU bsd/kern/kern_sysctl.c): 0 or 1.
int32_t g_darkwake_mode;
Sys darkwake_mode(const uint64_t* a) {
  return rw_int(g_darkwake_mode, a, [](int32_t v) { return v == 0 || v == 1; });
}

// A number once written, in memory every process shares.
struct Written {
  std::atomic<int64_t> value;
  std::atomic<bool> set;
};

// net.necp.drop_dest_level (bsd/net/necp.h struct necp_drop_dest_policy).
struct NecpDropDest {
  uint32_t count;
  struct Entry {
    uint32_t level, order;
    uint8_t prefix;
    uint8_t address[28];  // a sockaddr_in or a sockaddr_in6, not aligned
  } entries[8];
};
static_assert(sizeof(NecpDropDest) == 324);

// What one process writes and another reads, mapped before the first fork.
struct Shared {
  Written numbers[2048];  // by the index in kEntries
  Written aio[3];
  char ios_support[48], treatment[37], experiment[37];
  int64_t reboot_time, roots_installed;
  int32_t reboot_purpose;
  char mempath[1025];
  std::atomic<bool> mempath_set, workload_set, preoslog_read;
  uint8_t progress_options[44];  // osfmk/console/video_console.h struct vc_progress_user_options
  NecpDropDest necp_drop_dest;
  uint8_t cga[32 + 2 + 2048];  // struct in6_cga_prepare, then the public key and its length
  uint32_t cga_len;
};
Shared* g_shared = [] {
  void* p = mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? new Shared{} : static_cast<Shared*>(p);
}();
Shared* shared() { return g_shared; }

// XNU bsd/kern/kern_newsysctl.c, kern_sysctl.c: who may write the experiment names, and read
// what a userspace reboot was for.
constexpr char kExperimentWriter[] = "com.apple.private.write-kr-experiment-factors";
constexpr char kRebootReader[] = "com.apple.private.kernel.userspacereboot-info-read-only";
bool entitled(const char* key) {
  char value[8];
  return entitlement(g_exe_path, key, value, sizeof value);
}

Sys read_value(const Value& v, uint64_t oldp, uint64_t oldlenp);

// Reads and writes a num(), in XNU's order (sysctl_root, sysctl_handle_int): who may, the old
// value, the new one.
Sys number(const Entry& e, const uint64_t* a, Written& w) {
  if (a[4]) {
    if (e.who == kRead || (e.who == kRoot && proc::cred().euid != 0) || (e.entitlement && !entitled(e.entitlement)))
      return Sys::fail(d::EPERM_);
  }
  const Value now = w.set ? Value{e.type, nullptr, w.value} : e.get ? e.get() : Value{e.type, nullptr, e.first};
  const Sys r = read_value(now, a[2], a[3]);
  if (r.err || !a[4]) return r;
  int64_t v = 0;
  const size_t size = now.type == T::kI64 ? 8 : 4;
  if (a[5] < size) return Sys::fail(d::EINVAL_);
  if (!copy_in(&v, a[4], size)) return Sys::fail(d::EFAULT_);
  if (size == 4) v = static_cast<int32_t>(v);
  if (v < e.low || v > e.high) {
    if (e.error) return Sys::fail(e.error);
    v = v < e.low ? e.low : e.high;
  }
  w.value = v;
  w.set = true;
  return Sys::ok();
}

// A string in shared memory (XNU sysctl_handle_string).
template <size_t N>
Sys shared_string(char (&s)[N], const uint64_t* a, bool may_write) {
  if (a[4] && !may_write) return Sys::fail(d::EPERM_);
  const Sys r = read_value({T::kStr, s}, a[2], a[3]);
  if (r.err || !a[4]) return r;
  char v[N] = {};
  if (a[5] >= N) return Sys::fail(d::EINVAL_);
  if (a[5] && !copy_in(v, a[4], a[5])) return Sys::fail(d::EFAULT_);
  memcpy(s, v, N);
  return Sys::ok();
}

// A shared number that some may read and others write.
template <typename V>
Sys guarded(V& value, const uint64_t* a, bool may_write, bool may_read) {
  if (a[4] ? !may_write : !may_read) return Sys::fail(d::EPERM_);
  if (!a[4]) return read_value({sizeof(V) == 8 ? T::kI64 : T::kI32, nullptr, value}, a[2], a[3]);
  if (a[5] < sizeof(V)) return Sys::fail(d::EINVAL_);
  return copy_in(&value, a[4], sizeof(V)) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

// kern.rage_vnode (XNU kern_sysctl.c): 1 and 3 set and clear it for the process, 2 and 4 for the
// thread, which is told of first.
int32_t g_rage;
thread_local int32_t t_rage;
Sys rage_vnode(const uint64_t* a) {
  int32_t v = t_rage ? 2 : g_rage;
  const Sys r = rw_int(v, a, [](int32_t) { return true; }, true);
  if (r.err || !a[4]) return r;
  if (v == 1 || v == 3) g_rage = v == 1;
  if (v == 2 || v == 4) t_rage = v == 2;
  return r;
}

// kern.check_openevt: 1 sets it, 2 clears it.
int32_t g_openevt;
Sys check_openevt(const uint64_t* a) {
  int32_t v = g_openevt;
  const Sys r = rw_int(v, a, [](int32_t n) { return n == 1 || n == 2; }, true);
  if (!r.err && a[4]) g_openevt = v == 1;
  return r;
}

// vfs.nspace.* (XNU bsd/vfs/vfs_syscalls.c): whether opening a file whose data is elsewhere
// fails, not fetched, for this process (it does unless an I/O policy says to fetch it), and whether
// the process is the one that fetches.
int32_t g_materialize, g_resolver;
Sys prevent_materialization(const uint64_t* a) {
  int32_t v = !g_materialize || g_resolver;
  const Sys r = rw_int(v, a, [](int32_t) { return true; }, true);
  if (r.err || !a[4]) return r;
  if (g_resolver) return v ? r : Sys::fail(d::EBUSY_);
  g_materialize = !v;
  return r;
}
Sys nspace_resolver(const uint64_t* a) {
  int32_t v = g_resolver;
  const Sys r = rw_int(v, a, [](int32_t) { return true; }, true);
  if (r.err || !a[4]) return r;
  if (proc::cred().euid != 0 || !entitled("com.apple.private.vfs.dataless-resolver")) return Sys::fail(d::EPERM_);
  g_resolver = v != 0;
  return r;
}

// vm.self_region_* (XNU bsd/vm/vm_unix.c): how this thread and this task are told of memory
// regions. shortcut: regions are always told in 16 KB pages; act on 4096 when a 4 KB task runs.
thread_local int32_t t_region_page_size = 16384;
int32_t g_region_flags;
Sys self_region_page_size(const uint64_t* a) {
  int32_t v = t_region_page_size;
  const Sys r = rw_int(v, a, [](int32_t n) { return n == 0 || n == 4096 || n == 16384; }, true);
  if (!r.err && a[4]) t_region_page_size = v ? v : 16384;
  return r;
}
Sys self_region_info_flags(const uint64_t* a) {
  return rw_int(g_region_flags, a, [](int32_t v) { return v == 0 || v == 1; }, true);
}

// kern.sysv's (sysv_ipc.h).
template <int which>
Value shm_limit() { return i64(sysv_ipc::shm_limit(which)); }
template <int which>
Sys shm_limit_rw(const uint64_t* a) { return sysv_ipc::shm_limit_rw(which, a); }
template <sysv_ipc::Kind kind>
Sys ipcs(const uint64_t* a) { return sysv_ipc::ipcs(kind, a); }

Sys if_count(const uint64_t* a) {
  constexpr int kOid[] = {4, 18, 0, 1, 1};  // IFMIB_IFCOUNT (bsd/net/if_mib.h)
  return net_mib(kOid, 5, a[2], a[3]);
}

// A struct read and written whole (XNU sysctl_io_opaque); `ok` may refuse or change the new one.
template <typename V, typename Ok>
Sys whole(V& value, const uint64_t* a, Ok ok) {
  const Sys r = read_value({T::kOpaque, nullptr, 0, &value, sizeof value}, a[2], a[3]);
  if (r.err || !a[4]) return r;
  if (a[5] < sizeof value) return Sys::fail(d::EINVAL_);
  V v;
  if (!copy_in(&v, a[4], sizeof v)) return Sys::fail(d::EFAULT_);
  if (const int e = ok(v)) return Sys::fail(e);
  memcpy(&value, &v, sizeof v);
  return Sys::ok();
}
Sys nothing(const uint64_t* a) { return read_value({T::kOpaque}, a[2], a[3]); }
bool root() { return proc::cred().euid == 0; }

// hw.mempath (bsd/kern/kern_mib.c): launchd's to write, and to read for who is entitled to it.
Sys mempath(const uint64_t* a) {
  Shared* const s = shared();
  if (!a[4]) {
    if (!entitled("com.apple.private.kernel.mempath-read-only")) return Sys::fail(d::EPERM_);
    return s->mempath_set ? read_value({T::kStr, s->mempath}, a[2], a[3]) : Sys::fail(d::EIO_);
  }
  if (proc::self_pid() != 1) return Sys::fail(d::EPERM_);
  char v[sizeof s->mempath] = {};
  if (a[5] >= sizeof v) return Sys::fail(d::EOVERFLOW_);
  if (a[5] && !copy_in(v, a[4], a[5])) return Sys::fail(d::EFAULT_);
  memcpy(s->mempath, v, sizeof v);
  s->mempath_set = true;
  return Sys::ok();
}

// kern.workload_config (bsd/kern/kern_sysctl.c): launchd loads the table of workloads, once; a
// release kernel gives nothing back. shortcut: not looked into, so any is taken; parse it when
// work intervals are scheduled by it.
Sys workload_config(const uint64_t* a) {
  if (!a[4]) return nothing(a);
  if (!root()) return Sys::fail(d::EPERM_);
  if (a[5] >= 128 << 20 || proc::self_pid() != 1 || shared()->workload_set.exchange(true)) return Sys::fail(d::EINVAL_);
  return Sys::ok();
}

// kern.preoslog (bsd/kern/sys_generic.c): what the boot loader logged, nothing here. A new value
// that is not 0 asks to be the only reader.
Sys preoslog(const uint64_t* a) {
  if (a[4]) {
    uint8_t once;
    if (!root()) return Sys::fail(d::EPERM_);
    if (a[5] < sizeof once) return Sys::fail(d::EINVAL_);
    if (!copy_in(&once, a[4], sizeof once)) return Sys::fail(d::EFAULT_);
    if (once && shared()->preoslog_read.exchange(true)) return Sys::fail(d::EPERM_);
  }
  return nothing(a);
}

// kern.memorypressure_manual_trigger (bsd/kern/kern_memorystatus_notify.c), of memory_pressure(1):
// whom to tell in the upper half, the level in the lower; normal gives the level back to the
// host's. shortcut: everybody is told, where XNU's first kind tells one process.
Sys pressure_trigger(const uint64_t* a) {
  if (a[4] && !root()) return Sys::fail(d::EPERM_);
  const Sys r = out_int(0, a[2], a[3]);
  if (r.err || !a[4]) return r;
  uint32_t v;
  if (a[5] < sizeof v) return Sys::fail(d::EINVAL_);
  if (!copy_in(&v, a[4], sizeof v)) return Sys::fail(d::EFAULT_);
  const uint32_t whom = v >> 16, level = v & 0xffff;
  if (whom < 1 || whom > 6 || (level != 1 && level != 2 && level != 4)) return Sys::fail(d::EINVAL_);
  proc::set_memorystatus_pressure(level);
  return Sys::ok();
}

// This process's own. shortcut: kept and answered, and nothing here acts on them.
int32_t g_no_address_reuse, g_arch_affinity;
Sys toggle_address_reuse(const uint64_t* a) {
  int32_t v = g_no_address_reuse;
  const Sys r = rw_int(v, a, [](int32_t) { return true; }, true);
  if (r.err || !a[4]) return r;
  if (v != 0 && v != 1) return Sys::fail(4);  // KERN_INVALID_ARGUMENT, which XNU returns as the errno
  g_no_address_reuse = v;
  return r;
}

// net.link.generic.system.port_used.wake_pkt_event_* (bsd/net/if_ports_used.c): which kinds of
// interface tell of a wake later, and that it may be told now; no packet wakes this kernel.
constexpr char kWakePacketWriter[] = "com.apple.private.network.wake_pkt.control";
Sys wake_event_notify(const uint64_t* a) {
  int64_t v = 0;
  const Sys r = read_value(i64(0), a[2], a[3]);
  if (r.err || !a[4]) return r;
  if (a[5] != 4 && a[5] != 8) return Sys::fail(d::EINVAL_);
  if (!copy_in(&v, a[4], a[5])) return Sys::fail(d::EFAULT_);
  if (a[5] == 4) v = static_cast<int32_t>(v);
  if (!v) return r;
  if (v < 0 || v > UINT32_MAX) return Sys::fail(d::EINVAL_);
  return entitled(kWakePacketWriter) ? r : Sys::fail(d::EPERM_);
}

// net.link.generic.system.enable_netagent (bsd/net/dlil_sysctl.c): this kernel's interfaces have
// no flowswitch, so its agent cannot be turned on.
Sys enable_netagent(const uint64_t* a) {
  if (a[4] && !root()) return Sys::fail(d::EPERM_);
  int32_t v = 0;
  const Sys r = rw_int(v, a, [](int32_t n) { return n == 0 || n == 1; });
  return r.err || !v ? r : Sys::fail(d::ENOTSUP_);
}

// net.necp.drop_dest_level (bsd/net/necp.c sysctl_handle_necp_drop_dest_level): addresses to drop
// at a level. shortcut: checked and kept; as with NECP's other policies, nothing is dropped.
Sys necp_drop_dest(const uint64_t* a) {
  if (a[4] && !root() && !entitled("com.apple.private.necp.policies")) return Sys::fail(d::EPERM_);
  if (a[4] && a[5] != sizeof(NecpDropDest)) return Sys::fail(d::EINVAL_);
  return whole(shared()->necp_drop_dest, a, [](NecpDropDest& v) -> int {
    if (v.count >= 8) return d::EINVAL_;
    for (uint32_t i = 0; i < 8; ++i) {
      NecpDropDest::Entry& e = v.entries[i];
      if (i >= v.count) {
        e = {};
        continue;
      }
      // NECP_SESSION_PRIORITY_CONTROL to _LOW; a sockaddr with no port, flow or scope.
      const bool v4 = e.address[1] == 2, v6 = e.address[1] == 30;
      if (!e.level || e.level > 11 || (!v4 && !v6) || e.prefix > (v4 ? 32 : 128) || e.address[0] != (v4 ? 16 : 28))
        return d::EINVAL_;
      for (int at : {2, 3, 4, 5, 6, 7, 24, 25, 26, 27})
        if ((at < 4 || v6) && e.address[at]) return d::EINVAL_;
      e.order = (e.level - 1) * 1000 + 1;
    }
    return 0;
  });
}

// net.inet6.send.cga_parameters (bsd/netinet6/nd6_send.c): the keys of IPv6's cryptographic
// addresses, which IPConfiguration sets: a modifier and a level (32 bytes), then the private and
// the public key, each after its length. The public one is given back; no value forgets them.
// shortcut: no such address is made, and the level's hash is not checked.
Sys cga_parameters(const uint64_t* a) {
  constexpr size_t kPrepare = 32, kKey = 2048, kMax = kPrepare + 2 * (2 + kKey);
  if (a[4] && a[5] > kMax) return Sys::fail(d::EINVAL_);
  Shared* const s = shared();
  if (a[2]) {
    const Sys r = read_value({T::kOpaque, nullptr, 0, s->cga, s->cga_len}, a[2], a[3]);
    if (r.err) return r;
  } else if (a[3]) {
    const Sys r = nothing(a);
    if (r.err) return r;
  }
  if (!a[4]) return Sys::ok();
  if (!root()) return Sys::fail(d::EPERM_);
  if (!a[5]) {
    s->cga_len = 0;
    return Sys::ok();
  }
  std::vector<uint8_t> v(a[5]);
  if (!copy_in(v.data(), a[4], v.size())) return Sys::fail(d::EFAULT_);
  size_t at = kPrepare, public_at = 0, public_len = 0;
  for (int key = 0; key < 2; ++key) {
    uint16_t len = 0;
    if (at + 2 > v.size()) return Sys::fail(d::ENOMEM_);
    memcpy(&len, &v[at], 2);
    if (!len || len >= kKey) return Sys::fail(d::EINVAL_);
    if (at + 2 + len > v.size()) return Sys::fail(d::ENOMEM_);
    public_at = at, public_len = 2 + len, at += public_len;
  }
  if (v[16] > 7) return Sys::fail(d::EINVAL_);  // cga_security_level
  memcpy(s->cga, v.data(), kPrepare);
  memcpy(s->cga + kPrepare, &v[public_at], public_len);
  s->cga_len = static_cast<uint32_t>(kPrepare + public_len);
  return Sys::ok();
}

// Of vfs.generic (trap.h).
template <VfsNode node>
Sys vfs_node(const uint64_t* a) { return vfs_generic(node, nullptr, 0, a); }
constexpr int vfs_number(VfsNode node) { return static_cast<int>(node); }

const Entry kEntries[] = {
    {"kern.ostype", {1, 1}, [] { return str("Darwin"); }},
    {"kern.osrelease", {1, 2}, [] { return str("27.2.0"); }},
    {"kern.osrevision", {1, 3}, [] { return i32(199506); }},
    {"kern.version", {1, 4}, [] { return str(kernel_version()); }},
    {"kern.maxvnodes", {1, 5}, [] { return i32(150000); }},
    {"kern.maxproc", {1, 6}, [] { return i32(2000); }},
    {"kern.maxfiles", {1, 7}, [] { return i32(150000); }},
    {"kern.ipc.maxsockbuf", {0}, [] { return i32(d::kSbMax); }},
    {"kern.argmax", {1, 8}, [] { return i32(1048576); }},
    {"kern.securelevel", {1, 9}, [] { return i32(0); }},
    {"kern.hostname", {1, 10}, [] { return str(loader::is_macos() ? "Mac" : identity::get().hostname); }},
    {"kern.hostid", {1, 11}, [] { return i32(0); }},
    {"vm.loadavg", {2, 2}, [] {  // XNU kern_sysctl.c struct user64_loadavg: in 1/2048, then that scale
      static thread_local struct { uint32_t average[3], pad; int64_t scale; } load;
      load.scale = 2048;  // FSCALE
      struct sysinfo si = {};
      sysinfo(&si);
      for (int i = 0; i < 3; ++i) load.average[i] = static_cast<uint32_t>(si.loads[i] >> (SI_LOAD_SHIFT - 11));
      return Value{T::kOpaque, nullptr, 0, &load, sizeof load};
    }},
    // XNU bsd/kern/kern_clock.c: hz, tick, tickadj, stathz, profhz
    {"kern.clockrate", {1, 12}, [] {
      static const int32_t info[] = {100, 10000, 0, 100, 100};
      return Value{T::kOpaque, nullptr, 0, info, sizeof info};
    }},
    {"kern.ipc.njclbytes", {0}, [] { return i32(16384); }},    // M16KCLBYTES (uipc_mbuf.c)
    {"hw.use_kernelmanagerd", {0}, [] { return i32(loader::is_macos()); }},  // kern_mib.c
    {"sysctl.proc_translated", {0}, [] { return i32(0); }, nullptr, On::kMac},  // CONFIG_ROSETTA; never translated here
    {"vm.swapfileprefix", {0}, [] {  // osfmk/vm/vm_compressor_backing_store_internal.h
      return str(loader::is_macos() ? "/System/Volumes/VM/swapfile" : "/private/var/vm/swapfile");
    }},
    // No access point asks for Fastlane marking (netinet/in_tclass.c).
    {"net.qos.policy.restricted", {0}, [] { return i32(0); }},
    {"net.qos.policy.restrict_avapps", {0}, [] { return i32(0); }},
    {"net.qos.policy.wifi_enabled", {0}, [] { return i32(0); }},
    {"net.qos.policy.capable_enabled", {0}, [] { return i32(0); }},
    {"kern.boottime", {1, 21}, [] {
       static thread_local timeval32x boot;
       const int64_t us = commpage::boot_us();
       boot = {us / 1000000, static_cast<int32_t>(us % 1000000), 0};
       return Value{T::kOpaque, nullptr, 0, &boot, sizeof boot};
     }},
    {"kern.waketime", {0}, [] { return Value{T::kOpaque, nullptr, 0, &kZeroTimeval, 16}; }},
    {"kern.sleeptime", {0}, [] { return Value{T::kOpaque, nullptr, 0, &kZeroTimeval, 16}; }},
    // XNU iokit/Kernel/IOPMrootDomain.cpp: mach_absolute_time of the last sleep, wake and
    // user (in)activity; 0 until it happens. shortcut: the system never sleeps or goes idle
    // here (as kern.waketime says); feed them from the host's screen state if PowerManagement
    // needs them.
    {"kern.wake_abs_time", {0}, [] { return i64(0); }},
    {"kern.sleep_abs_time", {0}, [] { return i64(0); }},
    {"kern.useractive_abs_time", {0}, [] { return i64(0); }},
    {"kern.userinactive_abs_time", {0}, [] { return i64(0); }},
    {"kern.msgbuf", {0}, [] { return i32(g_msgbuf_size < 0 ? (loader::is_macos() ? 131072 : 16384) : g_msgbuf_size); }, msgbuf},
    {"kern.maxfilesperproc", {1, 29}, [] { return i32(10240); }},
    {"kern.maxprocperuid", {1, 30}, [] { return i32(1000); }},
    {"kern.usrstack64", {1, 59}, [] { return i64(0x170000000); }},
    {"kern.osversion", {1, 65}, [] { return str(loader::is_macos() ? "26B131" : identity::get().os_build); }},
    {"kern.safeboot", {1, 66}, [] { return i32(0); }},
    {"kern.osproductversion", {0}, [] { return str(identity::get().os_version); }},
    {"kern.osproductversioncompat", {0}, [] { return str(identity::get().os_version); }, nullptr, On::kMac},
    {"kern.osreleasetype", {0}, [] { return str("User"); }},
    {"kern.secure_kernel", {0}, [] { return i32(1); }},
    // Without a controller bluetoothd would exit on chip boot failure and
    // launchd would restart it forever. In a VM it stays up, idle (#1128).
    {"kern.hv_vmm_present", {0}, [] {
      // N301AP uses the simulated headset in the shell. The display server
      // and launchd must retain the framebuffer-backed compositor path.
      if (identity::vision())
        return i32(strcmp(g_exe_path, "/sbin/launchd") && strcmp(g_exe_path, "/usr/libexec/backboardd"));
      return i32(identity::ios() && bluetooth::daemon(g_exe_path) && !bluetooth::socket_path);
    }},
    {"kern.willshutdown", {0}, [] { return i32(0); }},
    {"kern.development", {0}, [] { return i32(0); }},
    {"kern.num_tasks", {0}, [] { return i32(4096); }},
    {"kern.num_threads", {0}, [] { return i32(20480); }},
    {"kern.wq_max_threads", {0}, [] { return i32(512); }},
    // WORKQUEUE_MAXTHREADS / 8; ncpu * 5 is never more on these devices.
    {"kern.wq_max_constrained_threads", {0}, [] { return i32(64); }},
    {"kern.wq_limit_cooperative_threads", {0}, [] { return i32(0); }, wq_limit_cooperative_threads},
    {"kern.grade_cputype", {0}, [] { return Value{T::kOpaque}; }, grade_cputype},
    // XNU bsd/kern/kern_codesigning.c: a release kernel with its monitor (TXM on an A15 iPhone,
    // PPL on an M1 Mac) and no lockdown mode keeps every feature code_signing_configuration
    // starts with. shortcut: CS_CONFIG_REM_SUPPORTED comes from TXM's policy, unknown here.
    // XNU bsd/dev/arm64/sysctl.c: 64 - T0SZ_BOOT. An iPhone's 16K pages with a sub-page L1
    // table have T0SZ 25; every Mac kernel is built ARM_LARGE_MEMORY, T0SZ 17.
    {"machdep.virtual_address_size", {0}, [] { return i32(loader::is_macos() ? 47 : 39); }},
    // XNU bsd/crypto/entropy/entropy_sysctl.c: the startup health tests are done. shortcut:
    // no interrupt timing is sampled here, so every count is 0.
    {"kern.entropy.health.startup_done", {0}, [] { return i32(1); }},
    {"kern.entropy.health.repetition_count_test.reset_count", {0}, [] { return i32(0); }},
    {"kern.entropy.health.repetition_count_test.failure_count", {0}, [] { return i32(0); }},
    {"kern.entropy.health.repetition_count_test.max_observation_count", {0}, [] { return i32(0); }},
    {"kern.entropy.health.adaptive_proportion_test.reset_count", {0}, [] { return i32(0); }},
    {"kern.entropy.health.adaptive_proportion_test.failure_count", {0}, [] { return i32(0); }},
    {"kern.entropy.health.adaptive_proportion_test.max_observation_count", {0}, [] { return i32(0); }},
    {"kern.entropy.filter.total_sample_count", {0}, [] { return i64(0); }},
    {"kern.entropy.filter.accepted_sample_count", {0}, [] { return i64(0); }},
    {"kern.entropy.filter.rejected_sample_count", {0}, [] { return i64(0); }},
    // CONFIG_COREDUMP and CONFIG_UCOREDUMP: on macOS only (an iPhone has them on DEVELOPMENT and
    // DEBUG kernels). XNU bsd/kern/kern_proc.c corefilename.
    {"kern.corefile", {1, 50}, [] { return str("/cores/core.%P"); }, nullptr, On::kMac},
    {"kern.drivercorefile", {0}, [] { return str("/private/var/dextcores/%N.core"); }, nullptr, On::kMac},
    {"kern.coredump", {1, 51}, [] { return i32(g_coredump); },
     [](const uint64_t* a) { return rw_int(g_coredump, a, zero_or_one); }, On::kMac},
    {"kern.sugid_coredump", {1, 52}, [] { return i32(g_sugid_coredump); },
     [](const uint64_t* a) { return rw_int(g_sugid_coredump, a, zero_or_one); }, On::kMac},
    {"kern.ucoredump", {0}, [] { return i32(g_ucoredump); },
     [](const uint64_t* a) { return rw_int(g_ucoredump, a, zero_or_one); }, On::kMac},
    // CONFIG_KDP_INTERACTIVE_DEBUGGING. XNU iokit/bsddev/IOKitBSDInit.cpp kIOCoreDumpPath.
    {"kern.kdp_corefile", {0}, [] { return str("/System/Volumes/VM/kernelcore"); }, nullptr, On::kMac},
    // The rest of macOS's own, each at its default (XNU bsd/kern/{kern_sysctl,kern_credential,
    // kern_cs,kern_exec}.c, bsd/vm/vm_unix.c, iokit/Kernel/IOPMrootDomain.cpp).
    {"kern.system_version_compat", {0}, [] { return i32(g_version_compat); }, version_compat, On::kMac},
    {"kern.netboot", {1, 40}, [] { return i32(0); }, nullptr, On::kMac},
    {"kern.ds_supgroups_supported", {0}, [] { return i32(1); }, nullptr, On::kMac},
    {"kern.progressmeter", {0}, [] { return i32(0); }, nullptr, On::kMac},
    {"kern.progressmeterenable", {0}, [] { return i32(0); }, nullptr, On::kMac},
    {"vm.cs_system_enforcement", {0}, [] { return i32(1); }, nullptr, On::kMac},
    {"vm.cs_process_enforcement", {0}, [] { return i32(0); }, nullptr, On::kMac},
    {"vm.cs_enforcement_panic", {0}, [] { return i32(0); }, nullptr, On::kMac},
    {"vm.cs_library_validation", {0}, [] { return i32(0); }, nullptr, On::kMac},
    {"vm.enforce_shared_cache_dir", {0}, [] { return i32(0); }, nullptr, On::kMac},
    {"vm.shared_region_control", {0}, [] { return i32(0); }, nullptr, On::kMac},
    // System V IPC limits (XNU bsd/sys/sem_internal.h: 1 MiB of 12-byte semaphores;
    // the rest: sysv_ipc.cpp).
    {"kern.sysv.semmni", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semmns", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semmnu", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semmsl", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semume", {0}, [] { return i32(10); }, nullptr, On::kMac},
    {"kern.sysv.shmmax", {0}, shm_limit<0>, shm_limit_rw<0>, On::kMac, kRoot},
    {"kern.sysv.shmmin", {0}, shm_limit<1>, shm_limit_rw<1>, On::kMac, kRoot},
    {"kern.sysv.shmmni", {0}, shm_limit<2>, shm_limit_rw<2>, On::kMac, kRoot},
    {"kern.sysv.shmseg", {0}, shm_limit<3>, shm_limit_rw<3>, On::kMac, kRoot},
    {"kern.sysv.shmall", {0}, shm_limit<4>, shm_limit_rw<4>, On::kMac, kRoot},
    {"kern.sysv.ipcs.shm", {0}, [] { return Value{T::kOpaque}; }, ipcs<sysv_ipc::Kind::kShm>, On::kMac, kAnybody},
    {"kern.sysv.ipcs.sem", {0}, [] { return Value{T::kOpaque}; }, ipcs<sysv_ipc::Kind::kSem>, On::kMac, kAnybody},
    {"kern.sysv.ipcs.msg", {0}, [] { return Value{T::kOpaque}; }, ipcs<sysv_ipc::Kind::kMsg>, On::kMac, kAnybody},
    // CONFIG_JETSAM and CONFIG_FREEZE: an iPhone's only (XNU bsd/kern/kern_memorystatus.c and
    // kern_memorystatus_freeze.c). Nothing is frozen here: every count is 0, and the share of
    // frozen processes used again is 100 with none frozen (calculate_thaw_percentage).
    {"kern.memorystatus_available_pages", {0}, [] { return i32(available_pages()); }, nullptr, On::kIos},
    // memorystatus_swap_trigger_pages: twice the available pages at any level above 13.
    {"kern.memorystatus_swap_trigger_pages", {0}, [] { return i64(available_pages() * 2); }, nullptr, On::kIos},
    {"kern.memorystatus_swap_all_apps", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus_do_fastwake_warmup_all", {0}, [] { return i32(0); }, fastwake_warmup, On::kIos},
    {"kern.memorystatus_freeze_dynamic_thread_delay_enabled", {0}, [] { return i32(1); }, nullptr, On::kIos},
    {"kern.memorystatus_freeze_apps_idle_delay_multiplier", {0}, [] { return i32(1); }, nullptr, On::kIos},
    {"kern.memorystatus_freeze_count", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freeze_count_webcontent", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freeze_count_xpc_service", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus_thaw_count", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freeze_interval", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus.ballast_drained", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus.reaper_stats_sweep_count", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus.reaper_stats_total_kills", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus.reaper_stats_total_freed_mb", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"kern.memorystatus_thaw_count_since_boot", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freeze_pageouts", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freeze_budget_pages_remaining", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_excess_shared_memory_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_low_private_shared_ratio_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_no_compressor_space_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_no_swap_space_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_below_min_pages_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_low_probability_of_use_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_elevated_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_error_other_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_process_considered_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_below_threshold_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_skipped_full_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_skipped_shared_mb_high_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_shared_pages_skipped", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_bytes_refrozen", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_refreeze_count", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_freeze_pid_mismatches", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_demote_pid_mismatches", {0}, [] { return i64(0); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_thaw_percentage", {0}, [] { return i32(100); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_thaw_percentage_fg", {0}, [] { return i32(100); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_thaw_percentage_webcontent", {0}, [] { return i32(100); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_thaw_percentage_bg", {0}, [] { return i32(100); }, nullptr, On::kIos},
    {"kern.memorystatus_freezer_thaw_percentage_fg_non_xpc_service", {0}, [] { return i32(100); }, nullptr, On::kIos},
    // CONFIG_PHANTOM_CACHE, CONFIG_SECLUDED_MEMORY (XNU osfmk/vm/{vm_phantom_cache,vm_resident}.c)
    // and the hotspot fallback (bsd/netinet/in_pcb.c). shortcut: no memory is set aside for the
    // camera here, so the secluded counts are all 0.
    {"vm.phantom_cache_eval_period_in_msecs", {0}, [] { return i32(250); }, nullptr, On::kIos},
    {"vm.phantom_cache_thrashing_threshold", {0}, [] { return i32(500); }, nullptr, On::kIos},
    {"vm.phantom_cache_thrashing_threshold_ssd", {0}, [] { return i32(1000); }, nullptr, On::kIos},
    {"vm.swapout_sleep_threshold", {0}, [] { return i32(90); }, nullptr, On::kIos},
    {"vm.num_tasks_can_use_secluded_mem", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_eligible", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_target", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_count", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_count_free", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_count_inuse", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_count_over_target", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_success_free", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_success_other", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_failure_locked", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_failure_state", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_failure_realtime", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_failure_dirty", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_for_iokit", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.page_secluded_grab_for_iokit_success", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"net.inet.apn_fallback.enable", {0}, [] { return i32(1); }, nullptr, On::kIos},
    // bsd/net/bpf.c. shortcut: read alone, though root sets all but the cap and the device count; keep them
    // where bpf.cpp opens a device once a program does
    {"debug.bpf_bufsize", {0}, [] { return i32(4096); }},
    {"debug.bpf_maxbufsize", {0}, [] { return i32(0x80000); }},
    {"debug.bpf_bufsize_cap", {0}, [] { return i32(32 << 20); }},
    {"debug.bpf_maxdevices", {0}, [] { return i32(256); }},
    {"debug.bpf_wantpktap", {0}, [] { return i32(!loader::is_macos()); }},
    {"debug.bpf_debug", {0}, [] { return i32(0); }},
    {"debug.bpf_hdr_comp_enable", {0}, [] { return i32(1); }},
    {"net.inet.apn_fallback.debug", {0}, [] { return i32(0); }, nullptr, On::kIos},
    {"vm.self_region_footprint", {0}, [] { return i32(g_self_region_footprint); }, self_region_footprint},
    {"vm.darkwake_mode", {0}, [] { return i32(g_darkwake_mode); }, darkwake_mode},
    {"vm.get_owned_vmobjects", {0}, [] { return i32(0); }, owned_vmobjects},
    // netstat's socket lists (XNU bsd/netinet/{tcp_subr,udp_usrreq,raw_ip}.c; bsd_proc.cpp).
    {"net.inet.tcp.pcblist_n", {0}, [] { return i32(0); }, [](const uint64_t* a) { return pcblist_n(IPPROTO_TCP, a); }},
    {"net.inet.udp.pcblist_n", {0}, [] { return i32(0); }, [](const uint64_t* a) { return pcblist_n(IPPROTO_UDP, a); }},
    {"net.inet.raw.pcblist_n", {0}, [] { return i32(0); }, [](const uint64_t* a) { return pcblist_n(IPPROTO_RAW, a); }},
    {"net.inet.tcp.pcbcount", {0}, [] { return i32(pcbcount(IPPROTO_TCP)); }},
    {"net.inet.udp.pcbcount", {0}, [] { return i32(pcbcount(IPPROTO_UDP)); }},
    {"net.inet.raw.pcbcount", {0}, [] { return i32(pcbcount(IPPROTO_RAW)); }},
    // netstat -s and -m (network_cmds netstat.tproj), with the sizes of XNU's structures.
    {"net.inet.ip.stats", {4, 2, 0, 12}, [] { return i32(0); }, no_stats<196>},
    {"net.inet.icmp.stats", {4, 2, 1, 2}, no_struct<368>},
    {"net.inet.igmp.stats", {4, 2, 2, 1}, no_struct<36>},
    {"net.inet.igmp.v3stats", {0}, no_struct<168>},
    {"net.inet.tcp.stats", {4, 2, 6, 4}, [] { return i32(0); }, no_stats<912>},
    {"net.inet.udp.stats", {4, 2, 17, 2}, [] { return i32(0); }, no_stats<104>},
    {"net.inet.ipsec.stats", {0}, no_struct<12432>},
    {"net.inet6.ip6.stats", {4, 30, 41, 6}, [] { return i32(0); }, no_stats<3592>},
    {"net.inet6.ip6.rip6stats", {4, 30, 41, 36}, no_struct<56>},
    {"net.inet6.icmp6.stats", {4, 30, 58, 1}, no_struct<4344>},
    {"net.inet6.ipsec6.stats", {0}, no_struct<12432>},
    {"net.link.ether.inet.stats", {0}, [] { return i32(0); }, no_stats<64>},
    {"net.link.generic.system.port_used.stats", {0}, [] { return i32(0); }, no_stats<368>},
    {"net.link.generic.system.port_used.current_wakeuuid", {0}, no_struct<16>},
    {"net.link.generic.system.port_used.list", {0}, [] { return i32(0); }, ports_used},
    {"net.key.pfkeystat", {0}, [] { return i32(0); }, no_stats<4240>},
    {"net.key.pcbcount", {0}, [] { return i32(0); }},  // no PF_KEY sockets
    {"net.key.pcblist", {0}, [] { return i32(0); }, [](const uint64_t* a) { return no_sockets(a); }},
    {"net.stats.stats", {0}, no_struct<64>},
    {"net.stats.global_counts", {0}, no_struct<432>},
    {"net.api_stats", {0}, no_struct<416>},
    {"net.cfil.stats", {0}, no_struct<320>},
    {"kern.ipc.mbstat", {0}, mbstat},
    {"kern.ipc.mb_stat", {0}, mb_stat},
    // SO_EXTENDED_BK_IDLE's limits (uipc_socket.c SO_IDLE_BK_IDLE_*), then its counters
    {"kern.ipc.extbkidlestat", {0}, [] {
      static const uint32_t stat[15] = {1, 600, 131072};
      return Value{T::kOpaque, nullptr, 0, stat, sizeof stat};
    }},
    {"net.local.pcbcount", {0}, [] { return i32(local_pcbcount()); }},
    {"net.local.stream.pcblist_n", {0}, [] { return i32(0); }, [](const uint64_t* a) { return local_pcblist_n(true, a); }},
    {"net.local.dgram.pcblist_n", {0}, [] { return i32(0); }, [](const uint64_t* a) { return local_pcblist_n(false, a); }},
    {"net.route.pcblist", {0}, [] { return i32(0); }, route_pcblist},
    {"net.vsock.pcbcount", {0}, [] { return i32(0); }},  // no virtual machine, no vsock
    {"net.vsock.pcblist", {0}, [] { return i32(0); }, [](const uint64_t* a) { return no_sockets(a); }},
    {"net.vsock_private.pcbcount", {0}, [] { return i32(0); }},
    {"net.vsock_private.pcblist", {0}, [] { return i32(0); }, [](const uint64_t* a) { return no_sockets(a); }},
    {"net.systm.kctl.reg_list", {0}, [] { return i32(0); }, [](const uint64_t* a) { return kctl_reg_list(a); }},
    {"net.systm.kctl.pcblist", {0}, [] { return i32(0); }, [](const uint64_t* a) { return systm_pcblist(true, a); }},
    {"net.systm.kctl.stats", {0}, [] { return i32(0); }, [](const uint64_t* a) { return systm_stats(true, a); }},
    {"net.systm.kctl.pcbcount", {0}, [] { return i32(systm_pcbcount(true)); }},
    {"net.systm.kevt.pcblist", {0}, [] { return i32(0); }, [](const uint64_t* a) { return systm_pcblist(false, a); }},
    {"net.systm.kevt.stats", {0}, [] { return i32(0); }, [](const uint64_t* a) { return systm_stats(false, a); }},
    {"net.systm.kevt.pcbcount", {0}, [] { return i32(systm_pcbcount(false)); }},
    {"kern.uuid", {0}, [] { return str("2E2AB47B-9C29-3D5B-9F11-2F6E6C2C1A27"); }},
    {"kern.bootsessionuuid", {0}, [] { return str(boot_session_uuid()); }},
    // APFS's answer on a Mac started from a sealed, read-only System volume beside a Data volume
    // (measured on one). mds keeps its index under /System/Volumes/Data only where it is set, and
    // elsewhere writes one its own path check refuses, so it began a new index at every start.
    {"vfs.generic.apfs.rosp", {0}, [] { return i32(2); }, nullptr, On::kMac},
    {"kern.osvariant_status", {0}, [] { return i64(0); }},
    {"kern.dyld_system_flags", {0}, [] { return i64(0); }},
    {"kern.monotonicclock", {0}, [] { return i32(1); }},
    // The RTC's clock, as CoreTime reads it: microseconds, and its resolution.
    {"kern.monotonicclock_usecs", {0}, [] {
       struct timespec ts;
       clock_gettime(CLOCK_REALTIME, &ts);
       return i64(int64_t{ts.tv_sec} * 1000000 + ts.tv_nsec / 1000);
     }},
    {"kern.monotonicclock_rate_usecs", {0}, [] { return i32(1); }},
    {"kern.tcsm_available", {0}, [] { return i32(0); }},
    {"kern.exclaves_status", {0}, [] { return i32(0xFF); }},  // EXCLAVES_STATUS_NOT_SUPPORTED
    {"kern.exclaves_relaxed_requirements", {0}, [] { return i32(1); }},
    {"kern.initproc_spawned", {0}, [] { return i32(1); }},
    {"kern.minimalboot", {0}, [] { return i32(0); }},
    {"kern.bootargs", {0}, [] { return str(identity::get().boot_args); }},
    {"kern.osbuildconfig", {0}, [] { return str("user"); }},
    {"kern.dyld_flags", {0}, [] { return i64(0); }},
    {"hw.osenvironment", {0}, [] { return str(""); }},
    {"hw.target", {0}, [] { return str(loader::is_macos() ? "J313AP" : identity::get().board); }},
    {"hw.jetsam_properties_product_type", {0}, [] { return str(loader::is_macos() ? "J313" : identity::get().target_type); }},
    {"hw.ephemeral_storage", {0}, [] { return i32(0); }},
    {"hw.features.allows_security_research", {0}, [] { return i32(0); }},
    {"security.mac.lockdown_mode_state", {0}, [] { return i32(0); }},
    {"security.mac.lockdown_mode_state_public", {0}, [] { return i32(0); }},
    {"kern.prng.user_reseed_count", {0}, [] { return i64(0); }},
    {"vm.ecc.enabled", {0}, [] { return i32(0); }},
    // XNU kern_sysctl.c: what iBoot left in IODeviceTree:/chosen, ENOENT where it left nothing.
    // The booted volume's UUID (/chosen boot-uuid): apfs_boot_util finds the boot device by
    // it, and AppSSODaemon aborts where it is missing (+[NSString stringWithUTF8String:]).
    {"kern.bootuuid", {0}, [] { return str(""); }, [](const uint64_t* a) { return chosen_sysctl(a, Chosen::kBootUuid); }},
    {"kern.apfsprebootuuid", {0}, [] { return str(""); },
     [](const uint64_t* a) { return chosen_sysctl(a, Chosen::kPrebootUuid); }},
    {"kern.targetsystemvolgroupuuid", {0}, [] { return str(""); },
     [](const uint64_t* a) { return chosen_sysctl(a, Chosen::kVolGroupUuid); }},
    {"kern.bootobjectspath", {0}, [] { return str(""); },
     [](const uint64_t* a) { return chosen_sysctl(a, Chosen::kBootObjects); }},
    {"kern.memorystatus_level", {0}, [] { return i32(proc::memorystatus_level()); }},
    // An iOS program on a Mac is told of an iPad (XNU kern_mib.c, HW_MACHINE).
    {"hw.machine", {6, 1}, [] {
      return str(!loader::is_macos() ? identity::get().machine : loader::g_platform == 2 ? "iPad8,6" : "arm64");
    }},
    {"hw.model", {6, 2}, [] { return str(loader::is_macos() ? "MacBookAir10,1" : identity::get().board); }},
    {"hw.ncpu", {6, 3}, [] { return i32(ncpu()); }},
    {"hw.byteorder", {6, 4}, [] { return i32(1234); }},
    {"hw.physmem", {6, 5}, [] { return i32(memsize() > 0x7fffffff ? 0x7fffffff : memsize()); }},
    {"hw.usermem", {6, 6}, [] { return i32(memsize() > 0x7fffffff ? 0x7fffffff : memsize()); }},
    {"hw.pagesize", {6, 7}, [] { return i64(16384); }},
    {"hw.memsize", {6, 24}, [] { return i64(memsize()); }},
    // The other of a pair (XNU bsd/kern/kern_mib.c max_mem, max_mem_actual): hw.memsize is what is
    // left after carveouts on an iPhone and all there is on a Mac. The host shows only the first.
    {"hw.memsize_physical", {0}, [] { return i64(memsize()); }, nullptr, On::kIos},
    {"hw.memsize_usable", {0}, [] { return i64(memsize()); }, nullptr, On::kMac},
    {"hw.availcpu", {6, 25}, [] { return i32(ncpu()); }},
    {"hw.activecpu", {0}, [] { return i32(ncpu()); }},
    {"hw.physicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.physicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.logicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.logicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.cputype", {0}, [] { return i32(0x0100000C); }},
    {"hw.cpusubtype", {0}, [] { return i32(static_cast<int32_t>(identity::get().cpu_subtype)); }},
    {"hw.cpu64bit_capable", {0}, [] { return i32(1); }},
    {"hw.cpufamily", {0}, [] { return i32(static_cast<int32_t>(loader::is_macos() ? 0x1b588bb3u : 0xda33d83du)); }},
    {"hw.cpusubfamily", {0}, [] { return i32(2); }},
    {"hw.cachelinesize", {0}, [] { return i64(128); }},
    {"hw.l1icachesize", {0}, [] { return i64(131072); }},
    {"hw.l1dcachesize", {0}, [] { return i64(65536); }},
    {"hw.l2cachesize", {0}, [] { return i64(4194304); }},
    {"hw.tbfrequency", {0}, [] { return i64(commpage::kFrequency); }},
    {"hw.pagesize32", {0}, [] { return i64(16384); }},
    {"hw.targettype", {0}, [] { return str(loader::is_macos() ? "J313" : identity::get().target_type); }},
    {"hw.product", {0}, [] { return str(loader::is_macos() ? "MacBookAir10,1" : identity::get().machine); }},
    {"hw.nperflevels", {0}, [] { return i32(cpu_topo::info().heterogeneous ? 2 : 1); }},
    {"hw.perflevel0.name", {0}, [] { return str("Performance"); }},
    {"hw.perflevel0.physicalcpu", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.logicalcpu", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.physicalcpu_max", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.logicalcpu_max", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.cpusperl2", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.l1icachesize", {0}, [] { return i32(131072); }},
    {"hw.perflevel0.l1dcachesize", {0}, [] { return i32(65536); }},
    {"hw.perflevel0.l2cachesize", {0}, [] { return i32(4194304); }},
    {"hw.perflevel1.name", {0}, [] { return str("Efficiency"); }},
    {"hw.perflevel1.physicalcpu", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.logicalcpu", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.physicalcpu_max", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.logicalcpu_max", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.cpusperl2", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.l1icachesize", {0}, [] { return i32(131072); }},
    {"hw.perflevel1.l1dcachesize", {0}, [] { return i32(65536); }},
    {"hw.perflevel1.l2cachesize", {0}, [] { return i32(4194304); }},
    {"hw.optional.arm64", {0}, [] { return i32(1); }},
    {"hw.optional.floatingpoint", {0}, [] { return i32(1); }},  // XNU kern_mib.c: always set
    // XNU bsd/kern/kern_mib.c: one hw.optional.arm.<name> per osfmk/arm/arm_features.inc entry,
    // the legacy names beside them, and arm.caps, their CAP_BIT_* bitmap. ARM_FEAT names
    // the bit (osfmk/arm/cpu_capabilities_public.h) the value is read from.
#define ARM_FEAT(name, bit) {"hw.optional.arm." name, {0}, [] { return i32(arm_cap(bit)); }}
    ARM_FEAT("FEAT_FlagM", 0),
    ARM_FEAT("FEAT_FlagM2", 1),
    ARM_FEAT("FEAT_FHM", 2),
    ARM_FEAT("FEAT_DotProd", 3),
    ARM_FEAT("FEAT_SHA3", 4),
    ARM_FEAT("FEAT_RDM", 5),
    ARM_FEAT("FEAT_LSE", 6),
    ARM_FEAT("FEAT_SHA256", 7),
    ARM_FEAT("FEAT_SHA512", 8),
    ARM_FEAT("FEAT_SHA1", 9),
    ARM_FEAT("FEAT_AES", 10),
    ARM_FEAT("FEAT_PMULL", 11),
    ARM_FEAT("FEAT_SPECRES", 12),
    ARM_FEAT("FEAT_SB", 13),
    ARM_FEAT("FEAT_FRINTTS", 14),
    ARM_FEAT("FEAT_LRCPC", 15),
    ARM_FEAT("FEAT_LRCPC2", 16),
    ARM_FEAT("FEAT_FCMA", 17),
    ARM_FEAT("FEAT_JSCVT", 18),
    ARM_FEAT("FEAT_PAuth", 19),
    ARM_FEAT("FEAT_PAuth2", 20),
    ARM_FEAT("FEAT_FPAC", 21),
    ARM_FEAT("FEAT_DPB", 22),
    ARM_FEAT("FEAT_DPB2", 23),
    ARM_FEAT("FEAT_BF16", 24),
    ARM_FEAT("FEAT_I8MM", 25),
    ARM_FEAT("FEAT_WFxT", 26),
    ARM_FEAT("FEAT_RPRES", 27),
    ARM_FEAT("FEAT_ECV", 28),
    ARM_FEAT("FEAT_AFP", 29),
    ARM_FEAT("FEAT_LSE2", 30),
    ARM_FEAT("FEAT_CSV2", 31),
    ARM_FEAT("FEAT_CSV3", 32),
    ARM_FEAT("FEAT_DIT", 33),
    ARM_FEAT("FEAT_FP16", 34),
    ARM_FEAT("FEAT_SSBS", 35),
    ARM_FEAT("FEAT_BTI", 36),
    ARM_FEAT("FEAT_SME", 40),
    ARM_FEAT("FEAT_SME2", 41),
    ARM_FEAT("FEAT_SME_F64F64", 42),
    ARM_FEAT("FEAT_SME_I16I64", 43),
    ARM_FEAT("FEAT_SME2p1", 44),
    ARM_FEAT("FEAT_SME_F16F16", 45),
    ARM_FEAT("FEAT_SME_B16B16", 46),
    ARM_FEAT("FEAT_CRC32", 51),
    ARM_FEAT("FEAT_PACIMP", 58),
    ARM_FEAT("FEAT_MTE", 60),
    ARM_FEAT("FEAT_MTE2", 61),
    ARM_FEAT("FEAT_MTE3", 62),
    ARM_FEAT("FEAT_MTE4", 63),
    ARM_FEAT("FEAT_HBC", 64),
    ARM_FEAT("FEAT_EBF16", 65),
    ARM_FEAT("FEAT_SPECRES2", 66),
    ARM_FEAT("FEAT_CSSC", 67),
    ARM_FEAT("FEAT_FPACCOMBINE", 68),
    ARM_FEAT("FEAT_MTE_ASYNC", 69),
    ARM_FEAT("FEAT_MTE_CANONICAL_TAGS", 70),
    ARM_FEAT("FEAT_MTE_STORE_ONLY", 71),
    ARM_FEAT("FEAT_MTE_NO_ADDRESS_TAGS", 72),
    ARM_FEAT("FEAT_SVE_B16B16", 91),
    ARM_FEAT("AdvSIMD", 49),
    ARM_FEAT("AdvSIMD_HPFPCvt", 50),
    ARM_FEAT("SME_F32F32", 52),
    ARM_FEAT("SME_BI32I32", 53),
    ARM_FEAT("SME_B16F32", 54),
    ARM_FEAT("SME_F16F32", 55),
    ARM_FEAT("SME_I8I32", 56),
    ARM_FEAT("SME_I16I32", 57),
    ARM_FEAT("FP_SyncExceptions", 73),
#undef ARM_FEAT
    {"hw.optional.AdvSIMD", {0}, [] { return i32(arm_cap(49)); }},
    {"hw.optional.AdvSIMD_HPFPCvt", {0}, [] { return i32(arm_cap(50)); }},
    {"hw.optional.neon", {0}, [] { return i32(arm_cap(49)); }},
    {"hw.optional.neon_hpfp", {0}, [] { return i32(arm_cap(50)); }},
    {"hw.optional.neon_fp16", {0}, [] { return i32(arm_cap(34)); }},
    {"hw.optional.armv8_crc32", {0}, [] { return i32(arm_cap(51)); }},
    {"hw.optional.armv8_gpi", {0}, [] { return i32(arm_cap(58)); }},
    {"hw.optional.armv8_1_atomics", {0}, [] { return i32(arm_cap(6)); }},
    {"hw.optional.armv8_2_fhm", {0}, [] { return i32(arm_cap(2)); }},
    {"hw.optional.armv8_2_sha512", {0}, [] { return i32(arm_cap(8)); }},
    {"hw.optional.armv8_2_sha3", {0}, [] { return i32(arm_cap(4)); }},
    {"hw.optional.armv8_3_compnum", {0}, [] { return i32(arm_cap(17)); }},
    {"hw.optional.arm.caps", {0}, [] {
      return Value{T::kOpaque, nullptr, 0, arm_caps().bytes, sizeof arm_caps().bytes};
    }},
    {"hw.optional.arm.sme_max_svl_b", {0}, [] { return i32(0); }},  // no SME (see arm_caps)
    // Hardware breakpoints and watchpoints a debugger may set: none here. ucnormal_mem: 0
    // where the CPU has no uncached normal memory mode user space may map.
    {"hw.optional.watchpoint", {0}, [] { return i32(0); }},
    {"hw.optional.breakpoint", {0}, [] { return i32(0); }},
    {"hw.optional.ucnormal_mem", {0}, [] { return i32(0); }},
    {"hw.optional.amx_version", {0}, [] { return i32(0); }},
    {"vm.memory_pressure", {0}, [] { return i32(proc::memorystatus_level() < 25 ? 1 : 0); }},
    {"kern.memorystatus_vm_pressure_level", {0}, [] { return i32(proc::memorystatus_pressure()); }},
    {"vm.swapusage", {2, 5}, [] {
      struct SwapUsage { uint64_t total, avail, used; uint32_t page_size, encrypted; };
      static thread_local SwapUsage swap;
      swap = {};
      struct sysinfo si{};
      if (sysinfo(&si) == 0) {
        swap.total = static_cast<uint64_t>(si.totalswap) * si.mem_unit;
        swap.avail = static_cast<uint64_t>(si.freeswap) * si.mem_unit;
        swap.used = swap.total >= swap.avail ? swap.total - swap.avail : 0;
      }
      swap.page_size = 16384;
      return Value{T::kOpaque, nullptr, 0, &swap, sizeof swap};
    }},
    {"vm.page_free_count", {0}, [] { return i32(100000); }},
    {"vm.vm_page_free_target", {0}, [] { return i32(4000); }},
    {"vm.shared_region_pager_reclaimed", {0}, [] { return i32(0); }},
    {"vm.malloc_ranges", {0}, [] { return str("0x400000000:0x500000000 0x780000000:0xfc0000000"); }, nullptr, On::kIos},  // CONFIG_MAP_RANGES
    {"machdep.cpu.brand_string", {0}, [] { return str(loader::is_macos() ? "Apple M1" : "Apple Silicon"); }},
    {"machdep.cpu.features", {0}, [] { return str(""); }},
    {"machdep.cpu.leaf7_features", {0}, [] { return str(""); }},
    {"machdep.wake_abstime", {0}, [] { return i64(0); }},
    {"machdep.wake_conttime", {0}, [] { return i64(0); }},
    {"security.mac.amfi.developer_mode_status", {0}, [] { return i32(1); }},
    {"security.codesigning.monitor", {0}, [] { return i32(loader::is_macos() ? 1 : 2); }},
    {"security.codesigning.config", {0}, [] { return i32(static_cast<int32_t>(0xFC000000u)); }},
    {"security.codesigning.security_boot_mode_complete", {0}, [] { return i32(amfi::boot_mode_complete() ? 1 : 0); }},
    // The package tree survives turning the package manager off. Only the boot option authorizes its service.
    {"kern.idroid.packages", {0}, [] { return i32(proc::g_packages_enabled); }},
    {"kern.idroid.tweaks", {0}, [] { return i32(proc::g_tweaks_enabled && !proc::safe_mode_active()); }},
    {"kern.idroid.bluetooth", {0}, [] { return i32(bluetooth::socket_path != nullptr); }},
    {"security.mac.sandbox.sentinel", {0}, [] { return str(".sb-00000000"); }},
    // Numbers that Apple's programs ask for, each with the value XNU's source gives it
    // (bsd/netinet/tcp_*.c, bsd/net, bsd/kern/uipc_*.c, bsd/nfs/nfs_syscalls.c, bsd/vm/vm_unix.c). Memory
    // is compressed and swapped by Android here, so the compressor's counts stay 0.
    num("kern.ipc.maxrecvmsgx", 256, kRoot),
    num("kern.ipc.maxsendmsgx", 256, kRoot),
    num("kern.ipc.sorestrictrecv", 1, kRoot),
    num("kern.skywalk.verbose", 0, kRoot, T::kI64),
    num("net.classq.fq_codel.enable_l4s", 1, kRoot),
    num("net.classq.fq_codel.enable_pacing", 1, kRoot),
    num("net.inet.ip.dummynet.red_avg_pkt_size", 512),
    num("net.inet.ip.dummynet.red_lookup_depth", 256),
    num("net.inet.ip.forwarding", 0, kRoot),
    num("net.inet.ipsec.esp_port", 0, kRoot),
    num("net.inet.log_restricted", 0, kRoot),
    num("net.inet.mptcp.allow_aggregate", 0, kRoot),
    num("net.inet.tcp.acc_iaj_react_limit", 200, kRoot),
    num("net.inet.tcp.accurate_ecn", 0, kRoot),
    num("net.inet.tcp.ack_compression_rate", 5, kRoot),
    num("net.inet.tcp.allow_syn_prio", 0, kRoot),
    num("net.inet.tcp.always_keepalive", 0, kRoot),
    num("net.inet.tcp.autosndbufinc", 8192, kRoot),
    num("net.inet.tcp.autotunereorder", 1, kRoot),
    num("net.inet.tcp.awdl_rtobase", 100, kRoot),
    num("net.inet.tcp.bg_allowed_increase", 8, kRoot),
    num("net.inet.tcp.bg_ss_fltsz", 2, kRoot),
    num("net.inet.tcp.bg_target_qdelay", 40, kRoot),
    num("net.inet.tcp.bg_tether_shift", 1, kRoot),
    num("net.inet.tcp.blackhole", 0, kRoot),
    num("net.inet.tcp.broken_peer_syn_rexmit_thres", 10, kRoot),
    num("net.inet.tcp.challengeack_limit", 10, kRoot),
    num("net.inet.tcp.cubic_fast_convergence", 0, kRoot),
    num("net.inet.tcp.cubic_minor_fixes", 1, kRoot),
    num("net.inet.tcp.cubic_rfc_compliant", 1, kRoot),
    num("net.inet.tcp.cubic_tcp_friendliness", 0, kRoot),
    num("net.inet.tcp.cubic_use_minrtt", 0, kRoot),
    num("net.inet.tcp.delayed_ack", 3, kRoot),
    num("net.inet.tcp.disable_access_to_stats", 1, kRoot),
    num("net.inet.tcp.do_ack_compression", 1, kRoot),
    num("net.inet.tcp.doautorcvbuf", 1, kRoot),
    num("net.inet.tcp.drop_synfin", 1, kRoot),
    num("net.inet.tcp.ecn", 1, kRoot),
    num("net.inet.tcp.ecn_setup_percentage", 100, kRoot),
    num("net.inet.tcp.enable_tlp", 1, kRoot),
    num("net.inet.tcp.fastopen", 3, kRoot),
    num("net.inet.tcp.fastopen_backlog", 10, kRoot),
    num("net.inet.tcp.icmp_may_rst", 1, kRoot),
    num("net.inet.tcp.init_rtt_from_cache", 1),
    num("net.inet.tcp.keepcnt", 8, kRoot),
    num("net.inet.tcp.l4s", 0, kRoot),
    num("net.inet.tcp.l4s_developer", 0, kRoot),
    num("net.inet.tcp.ledbat_plus_plus", 1, kRoot),
    num("net.inet.tcp.link_heuristics_rto_min", 3000, kRoot),
    num("net.inet.tcp.local_slowstart_flightsize", 8, kRoot),
    num("net.inet.tcp.log_in_vain", 0, kRoot),
    num("net.inet.tcp.maxseg_unacked", 8, kRoot),
    num("net.inet.tcp.min_iaj_win", 16, kRoot),
    num("net.inet.tcp.minmss", 216, kRoot),
    num("net.inet.tcp.mssdflt", 512, kRoot),
    num("net.inet.tcp.packetchain", 50, kRoot),
    num("net.inet.tcp.path_mtu_discovery", 1, kRoot),
    num("net.inet.tcp.pmtud_blackhole_detection", 1, kRoot),
    num("net.inet.tcp.pmtud_blackhole_mss", 1200, kRoot),
    num("net.inet.tcp.rack", 1, kRoot),
    num("net.inet.tcp.randomize_ports", 0, kRoot),
    num("net.inet.tcp.randomize_timestamps", 1, kRoot),
    num("net.inet.tcp.rcvsspktcnt", 512, kRoot),
    num("net.inet.tcp.recv_allowed_iaj", 5, kRoot),
    num("net.inet.tcp.recv_throttle_minwin", 16384, kRoot),
    num("net.inet.tcp.recvbg", 0, kRoot),
    num("net.inet.tcp.rexmt_slop", 200, kRoot),
    num("net.inet.tcp.rfc3465", 1, kRoot),
    num("net.inet.tcp.rfc3465_lim2", 1, kRoot),
    num("net.inet.tcp.rledbat", 1, kRoot),
    num("net.inet.tcp.rst_rlc_bucket_ms", 200, kRoot),
    num("net.inet.tcp.rst_rlc_enable", 1, kRoot),
    num("net.inet.tcp.rst_rlc_use_ts", 1, kRoot),
    num("net.inet.tcp.rst_rlc_verbose", 0, kRoot),
    num("net.inet.tcp.rto_deadline_sojourn_factor", 75, kRoot),
    num("net.inet.tcp.rtt_min", 100, kRoot),
    num("net.inet.tcp.rtt_recvbg", 1, kRoot),
    num("net.inet.tcp.sack", 1, kRoot),
    num("net.inet.tcp.sack_globalmaxholes", 65536, kRoot),
    num("net.inet.tcp.sack_maxholes", 128, kRoot),
    num("net.inet.tcp.slowlink_wsize", 8192, kRoot),
    num("net.inet.tcp.socket_unlocked_on_output", 1, kRoot),
    num("net.inet.tcp.timer_fastmode_idlemax", 10, kRoot),
    num("net.inet.tcp.tso", 1, kRoot),
    num("net.inet.tcp.use_ledbat", 0),
    num("net.inet.tcp.use_min_curr_rtt", 1, kRoot),
    num("net.inet.tcp.use_newreno", 0, kRoot),
    num("net.inet.tcp.use_rto_deadline", 0, kRoot),
    num("net.inet.tcp.v6mssdflt", 1024, kRoot),
    num("net.inet.tcp.win_scale_factor", 3, kRoot),
    num("net.inet.udp.blackhole", 0, kRoot),
    num("net.inet.udp.log_in_vain", 0, kRoot),
    num("net.inet6.ip6.select_srcaddr_debug", 0, kRoot),
    num("net.inet6.send.opmode", 1, kRoot),
    num("net.key.blockacq_count", 10, kRoot),
    num("net.key.natt_keepalive_interval", 20, kRoot),
    num("net.key.prefered_oldsa", 0, kRoot),
    num("net.link.fake.nxattach", 0, kRoot),
    num("net.link.generic.system.ultra_constrained_default_allowed", 0, kRoot),
    num("net.necp.drop_all_level", 0, kRoot),
    num("net.soflow.count", 0),
    num("net.soflow.high_water_mark", 0),
    num("security.mac.platform_exec_logging", 0, kRoot),
    num("vfs.generic.nfs.server.async", 0, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.export_hash_size", 64, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.fsevents", 1, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.nfsd_thread_count", 0, kRead, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.nfsd_thread_max", 0, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.reqcache_size", 64, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.request_queue_length", 128, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.require_resv_port", 0, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.user_stats", 1, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.wg_delay", 1000, kRoot, T::kI32, On::kMac),
    num("vfs.generic.nfs.server.wg_delay_v3", 0, kRoot, T::kI32, On::kMac),
    num("vm.compressor.compactor.major_compaction_bytes_freed", 0, kRead, T::kI64),
    num("vm.compressor.compactor.major_compaction_bytes_moved", 0, kRead, T::kI64),
    num("vm.compressor.compactor.major_compaction_segments_freed", 0, kRead, T::kI64),
    num("vm.compressor.compactor.major_compaction_slots_moved", 0, kRead, T::kI64),
    num("vm.compressor.compactor.major_compactions_bailed", 0, kRead, T::kI64),
    num("vm.compressor.compactor.major_compactions_completed", 0, kRead, T::kI64),
    num("vm.compressor.compactor.major_compactions_considered", 0, kRead, T::kI64),
    num("vm.compressor.config.scavenger_swap_enabled", 0),
    num("vm.compressor.pages_compressed", 0),
    num("vm.compressor.pages_compressed_incore", 0),
    num("vm.compressor.pages_swap", 0, kRead, T::kI64),
    num("vm.compressor.pages_swap_scavenger", 0, kRead, T::kI64),
    num("vm.compressor.pages_swapped", 0),
    num("vm.compressor.pages_swapped_scavenger", 0, kRead, T::kI64),
    num("vm.compressor.swapper.swapins_freezer", 0, kRead, T::kI64),
    num("vm.compressor.swapper.swapins_scavenger", 0, kRead, T::kI64),
    num("vm.compressor.swapper.swapouts_darkwake", 0, kRead, T::kI64),
    num("vm.compressor.swapper.swapouts_donate", 0, kRead, T::kI64),
    num("vm.compressor.swapper.swapouts_freezer", 0, kRead, T::kI64),
    num("vm.compressor.swapper.swapouts_pressure", 0, kRead, T::kI64),
    num("vm.compressor.swapper.swapouts_scavenger", 0, kRead, T::kI64),
    num("vm.compressor_swapouts_under_300s", 0, kRead, T::kI64),
    num("vm.compressor_swapouts_under_30s", 0, kRead, T::kI64),
    num("vm.compressor_swapouts_under_60s", 0, kRead, T::kI64),
    num("vm.compressor_swapper_defrag_swapins", 0, kRead, T::kI64),
    num("vm.compressor_swapper_reclaim_swapins", 0, kRead, T::kI64),
    num("vm.compressor_swapper_swapout_fileq_throttled", 0, kRead, T::kI64),
    num("vm.compressor_swapper_swapout_fragmentation_detected", 0, kRead, T::kI64),
    num("vm.compressor_swapper_swapout_free_count_low", 0, kRead, T::kI64),
    num("vm.compressor_swapper_swapout_thrashing_detected", 0, kRead, T::kI64),
    num("vm.compressor_swapper_swapout_threshold_exceeded", 0, kRead, T::kI64),
    num("vm.vm_debug_events", 0, kRoot),
    // Limits XNU's handlers put on a new value, and what they fail with.
    num("net.inet.tcp.keepidle", 7200000, kRoot).limit(1, INT32_MAX),  // sysctl_msec_to_ticks
    num("net.inet.tcp.keepinit", 75000, kRoot).limit(1, INT32_MAX),
    num("net.inet.tcp.keepintvl", 75000, kRoot).limit(1, INT32_MAX),
    num("net.inet.tcp.msl", 15000, kRoot).limit(1, INT32_MAX),
    num("net.inet.tcp.max_persist_timeout", 0, kRoot).limit(1, INT32_MAX),
    num("net.inet.tcp.fin_timeout", 60000, kRoot).limit(0, INT32_MAX),
    num("net.inet.tcp.sendspace", 131072, kRoot).limit(1, d::kSbMax, d::ERANGE_),  // sysctl_tcp_sospace
    num("net.inet.tcp.recvspace", 131072, kRoot).limit(1, d::kSbMax, d::ERANGE_),
    num("net.inet.udp.maxdgram", 9216, kRoot).limit(1, d::kSbMax, d::ERANGE_),
    num("net.inet.ip.portrange.hifirst", 49152, kRoot).limit(1024, 65535, 0),  // sysctl_net_ipport_check
    num("net.inet.ip.portrange.hilast", 65535, kRoot).limit(1024, 65535, 0),
    num("net.inet6.ip6.forwarding", 0, kRoot).limit(0, INT32_MAX),
    num("net.inet6.icmp6.nd6_debug", 0, kRoot).limit(0, INT32_MAX),
    num("net.route.verbose", 0, kRoot).limit(0, INT32_MAX),
    num("kern.skywalk.netif.default_drop", 0, kRoot).limit(0, 1),
    num("kern.darkboot", 0, kRoot).limit(0, 1),
    num("machdep.user_idle_level", 0, kRoot).limit(0, 128, d::ERANGE_),
    // tcp_init: 4 MB of socket buffer at most with 4 GB of memory, else 2.
    num("net.inet.tcp.autorcvbufmax", kRoot, [] { return i32(memsize() >= (4LL << 30) ? 4 << 20 : 2 << 20); }),
    num("net.inet.tcp.autosndbufmax", kRoot, [] { return i32(memsize() >= (4LL << 30) ? 4 << 20 : 2 << 20); }),
    // CONFIG_AIO_MAX, _PROCESS_MAX and _THREAD_COUNT (config/MASTER): medium on a Mac, xsmall on an
    // iPhone, and the limits sysctl_aiomax and its neighbours put on a new one.
    {"kern.aiomax", {1, 46}, [] { return i32(loader::is_macos() ? 90 : 20); }, [](const uint64_t* a) {
       static const Entry ios = num("", 20, kRoot).limit(8, 20), mac = num("", 90, kRoot).limit(16, 90);
       return number(loader::is_macos() ? mac : ios, a, shared()->aio[0]);
     }},
    {"kern.aioprocmax", {1, 47}, [] { return i32(loader::is_macos() ? 16 : 8); }, [](const uint64_t* a) {
       static const Entry ios = num("", 8, kRoot).limit(16, 20), mac = num("", 16, kRoot).limit(16, 90);
       return number(loader::is_macos() ? mac : ios, a, shared()->aio[1]);
     }},
    // Only ever raised. shortcut: the number is kept, while the requests' threads are bsd_aio.cpp's own.
    {"kern.aiothreads", {1, 48}, [] { return i32(loader::is_macos() ? 4 : 2); }, [](const uint64_t* a) {
       Written& w = shared()->aio[2];
       const int64_t first = loader::is_macos() ? 4 : 2;
       return number(num("", first, kRoot).limit((w.set ? w.value.load() : first) + 1, INT32_MAX), a, w);
     }},
    num("kern.willuserspacereboot", 0, kRoot),
    num("kern.proc_rsr_in_progress", 0, kRoot).writer("com.apple.private.cryptexd-rsr-write"),
    num("kern.trial_deployment_id", -1, kAnybody).writer(kExperimentWriter),
    {"kern.trial_treatment_id", {0}, [] { return str(shared()->treatment); }, [](const uint64_t* a) {
       return shared_string(shared()->treatment, a, entitled(kExperimentWriter));
     }},
    {"kern.trial_experiment_id", {0}, [] { return str(shared()->experiment); }, [](const uint64_t* a) {
       return shared_string(shared()->experiment, a, entitled(kExperimentWriter));
     }},
    // The iOS version a Mac's apps may ask for: launchd sets it, once.
    {"kern.iossupportversion", {0}, [] { return str(shared()->ios_support); }, [](const uint64_t* a) {
       return shared_string(shared()->ios_support, a, proc::self_pid() == 1 && !shared()->ios_support[0]);
     }},
    // Two that launchd alone writes, and one that is written once, by who is entitled to it.
    {"kern.userspacereboottime", {0}, [] { return i64(shared()->reboot_time); }, [](const uint64_t* a) {
       return guarded(shared()->reboot_time, a, proc::self_pid() == 1, entitled(kRebootReader));
     }},
    {"kern.userspacerebootpurpose", {0}, [] { return i32(shared()->reboot_purpose); }, [](const uint64_t* a) {
       return guarded(shared()->reboot_purpose, a, proc::self_pid() == 1, entitled(kRebootReader));
     }},
    {"kern.roots_installed", {0}, [] { return i64(shared()->roots_installed); }, [](const uint64_t* a) {
       const bool writer = entitled("com.apple.private.roots-installed-read-write");
       return guarded(shared()->roots_installed, a, writer && !shared()->roots_installed,
                      writer || entitled("com.apple.private.roots-installed-read-only"));
     }},
    // This process's own switches. shortcut: kept and answered, with nothing here to act on them
    // (no vnode aging, no file left in the cloud); a child starts with its parent's.
    {"kern.rage_vnode", {0}, [] { return i32(0); }, rage_vnode},
    {"kern.check_openevt", {0}, [] { return i32(0); }, check_openevt},
    {"kern.vfsnspace", {0}, [] { return i32(0); }, [](const uint64_t* a) {
       int32_t ignored = 0;
       return rw_int(ignored, a, [](int32_t) { return true; }, true);
     }},
    {"vfs.nspace.prevent_materialization", {0}, [] { return i32(1); }, prevent_materialization},
    {"vfs.nspace.resolver", {0}, [] { return i32(0); }, nspace_resolver},
    {"vm.self_region_page_size", {0}, [] { return i32(16384); }, self_region_page_size},
    {"vm.self_region_info_flags", {0}, [] { return i32(0); }, self_region_info_flags},
    // vfs.generic (bsd/vfs/vfs_subr.c). lsvfs, df -t and getvfsbyname ask conf for each number below
    // maxtypenum; umount and KernelEventAgent go by the fsid.
    {"vfs.generic.maxtypenum", {3, 0, 1}, [] { return i32(27); }, nullptr, On::kBoth, kRead},
    {"vfs.generic.conf", {3, 0, vfs_number(VfsNode::kConf)}, [] { return Value{T::kOpaque}; }, vfs_node<VfsNode::kConf>},
    {"vfs.generic.vfsidlist", {3, 0, vfs_number(VfsNode::kIdList)}, [] { return Value{T::kOpaque}; },
     vfs_node<VfsNode::kIdList>},
    {"vfs.generic.ctlbyfsid", {3, 0, vfs_number(VfsNode::kCtlByFsid)}, [] { return Value{T::kOpaque}; },
     vfs_node<VfsNode::kCtlByFsid>, On::kBoth, kRoot},
    {"vfs.generic.noremotehang", {3, 0, vfs_number(VfsNode::kNoRemoteHang)}, [] { return i32(0); },
     vfs_node<VfsNode::kNoRemoteHang>, On::kBoth, kAnybody},
    num("vfs.generic.sync_timeout", 5, kRoot),
    num("vfs.purge_vm_pagers", 1, kRoot),
    // Written by launchd at a userspace reboot, which this kernel has none of.
    {"vm.shared_region_pivot", {0}, [] { return i32(0); }, [](const uint64_t* a) {
       if (a[4] && proc::self_pid() != 1) return Sys::fail(d::EPERM_);
       int32_t ignored = 0;
       return rw_int(ignored, a, [](int32_t) { return true; });
     }},
    // XNU's own zone allocator is not here, so no zone memory waits to be collected.
    {"kern.zones_collectable_bytes", {0}, [] { return i64(0); }, [](const uint64_t* a) {
       if (a[4] || proc::cred().euid != 0) return Sys::fail(d::EPERM_);
       return read_value(i64(0), a[2], a[3]);
     }},
    // No disk image the system was started from (kern.imgsrcinfo's first root is missing).
    {"kern.imgsrcinfo", {0}, [] { return i32(0); }, [](const uint64_t*) { return Sys::fail(d::ENXIO_); }},
    num("vm.pages", kRead, [] { return i32(memsize() / 16384); }),
    num("vm.pagesize", 16384),
    num("vm.page_free_wanted", 0),
    num("vm.page_reusable_count", 0),
    num("hw.packages", 1),
    // 1 CPU for each L1 cache, a cluster's for each L2 (XNU sysctl_mib_init, sysctl_hw_cachesize).
    num("hw.cacheconfig", kRead, [] {
      static uint64_t v[10];
      const auto& t = cpu_topo::info();
      v[0] = ncpu(), v[1] = 1, v[2] = t.heterogeneous ? t.e_cpus : t.p_cpus;
      return Value{T::kOpaque, nullptr, 0, v, sizeof v};
    }),
    num("hw.cachesize", kRead, [] {
      static uint64_t v[10];
      v[0] = memsize(), v[1] = 65536, v[2] = 4194304;
      return Value{T::kOpaque, nullptr, 0, v, sizeof v};
    }),
    num("machdep.cpu.cores_per_package", kRead, [] { return i32(ncpu()); }),
    num("machdep.cpu.core_count", kRead, [] { return i32(ncpu()); }),
    num("machdep.cpu.logical_per_package", kRead, [] { return i32(ncpu()); }),
    num("machdep.cpu.thread_count", kRead, [] { return i32(ncpu()); }),
    num("kern.exclaves_boot_stage", -1),  // EXCLAVES_BOOT_STAGE_NONE
    // ml_page_protection_type: SPTM on an A15 iPhone, PPL on an M1 Mac.
    num("kern.page_protection_type", kRead, [] { return i32(loader::is_macos() ? 1 : 2); }),
    num("kern.precise_user_kernel_time", 0, kRoot),
    num("kern.singleuser", 0),
    num("kern.thread_groups_supported", 1),
    num("kern.link_time_optimized", 1),
    num("kern.static_if_abi", 1),
    num("kern.serverperfmode", 0),
    num("kern.microstackshot.buffer_size", 16384),
    num("kern.kdbg.oldest_time", 0, kRead, T::kI64),
    num("kern.hibernatecount", 0, kRead, T::kI32, On::kMac),
    num("kern.hibernategraphicsready", 0, kAnybody, T::kI32, On::kMac),
    num("kern.hibernatelockscreenready", 0, kAnybody, T::kI32, On::kMac),
    num("kern.hibernatewakenotification", 0, kAnybody, T::kI32, On::kMac),
    num("kern.hv_support", 0, kRead, T::kI32, On::kMac),  // no Hypervisor.framework here
    num("net.necp.pass_loopback", 1, kRoot),
    num("vm.shared_region_trace_level", 1, kRoot),
    // What Apple's programs write. Tunables first.
    num("net.inet.tcp.link_heuristics_flags", 0x3f, kRoot),
    num("net.link.generic.system.companion_sndbuf_limit", 0, kRoot).limit(0, INT32_MAX),
    num("net.link.generic.system.port_used.wake_pkt_event_delay_if_families", 0, kAnybody, T::kI64)
        .limit(0, UINT32_MAX).writer(kWakePacketWriter),
    num("kern.ipc.throttle_best_effort", 0, kRoot),
    num("kern.skywalk.ring_stat_enable", 0, kRoot),
    num("kern.suspend_cluster_powerdown", 0, kRoot).limit(0, 1, 0),
    num("kern.consoleoptions", 0, kRoot),
    num("kern.monotonic.supported", 0),  // no cycle and instruction counters
    {"kern.progressoptions", {0}, [] { return Value{T::kOpaque}; }, [](const uint64_t* a) {
       return whole(shared()->progress_options, a, [](auto&) { return 0; });
     }},
    {"hw.mempath", {0}, [] { return str(""); }, mempath},
    {"kern.workload_config", {0}, [] { return str(""); }, workload_config},
    {"kern.preoslog", {0}, [] { return Value{T::kOpaque}; }, preoslog},
    // The key a kernel's core dump is encrypted with: there is none to write here.
    {"kern.coredump_encryption_key", {0}, [] { return Value{T::kOpaque}; }, [](const uint64_t* a) {
       if (!root() && (a[4] || !entitled("com.apple.private.coredump-encryption-key"))) return Sys::fail(d::EPERM_);
       return a[4] && a[5] > UINT16_MAX ? Sys::fail(d::EINVAL_) : Sys::ok();
     }},
    {"kern.memorypressure_manual_trigger", {0}, [] { return i32(0); }, pressure_trigger},
    {"debug.toggle_address_reuse", {0}, [] { return i32(0); }, toggle_address_reuse},
    // Which slice this process's next exec prefers: arch(1) sets it and gives up if it cannot. Not
    // in Apple's published source; posix_spawn's own preference is what picks the slice.
    {"kern.curproc_arch_affinity", {0}, [] { return i32(0); }, [](const uint64_t* a) {
       return rw_int(g_arch_affinity, a, [](int32_t) { return true; }, true);
     }, On::kMac},
    {"net.link.generic.system.port_used.wake_pkt_event_notify", {0}, [] { return i64(0); }, wake_event_notify},
    {"net.link.generic.system.enable_netagent", {0}, [] { return i32(0); }, enable_netagent},
    {"net.necp.drop_dest_level", {0}, [] { return Value{T::kOpaque}; }, necp_drop_dest},
    {"net.inet6.send.cga_parameters", {0}, [] { return Value{T::kOpaque}; }, cga_parameters},
    // The answer of the process that fetches a file's data to a request; none is ever made here.
    {"vfs.nspace.complete", {0}, [] { return Value{T::kOpaque}; }, [](const uint64_t* a) {
       if (!g_resolver) return Sys::fail(d::EPERM_);
       uint8_t status[8] = {};
       return whole(status, a, [](auto&) { return 0; });
     }},
    // Profiling is not there; ktrace's background tool (tailspind) may check in all the same.
    {"ktrace.init_background", {0}, [] { return i32(0); }, [](const uint64_t* a) {
       return !root() ? Sys::fail(d::EPERM_) : a[4] ? Sys::ok() : Sys::fail(d::EINVAL_);
     }},
    {"net.link.generic.system.ifcount", {0}, [] { return i32(0); }, if_count},
    num("net.filter_state", kRead, [] { return str(""); }),  // no packet filter
};
constexpr int kCount = sizeof kEntries / sizeof kEntries[0];
static_assert(kCount <= sizeof(Shared::numbers) / sizeof(Written));

bool entry_visible(const Entry& e) {
  if (e.on != On::kBoth && (e.on == On::kMac) != loader::is_macos()) return false;
  return cpu_topo::info().heterogeneous || strncmp(e.name, "hw.perflevel1.", 14) != 0;
}

const Entry* by_name(const char* n, size_t len) {
  for (const auto& e : kEntries)
    if (strlen(e.name) == len && memcmp(e.name, n, len) == 0)
      return entry_visible(e) ? &e : nullptr;
  return nullptr;
}

// The names of variables that take an argument after their OID (a pid, a user, ...), which
// sysctl answers by number: they have no value of their own for kEntries. A caller looks the
// name up once and appends the argument, as Go's unix.SysctlKinfoProc("kern.proc.pid", pid)
// does. The names and numbers are those a Mac's sysctlnametomib gives (tests/abi/procnames.c).
struct ArgName {
  const char* name;
  int oid[3];
  unsigned count;
};
constexpr ArgName kArgNames[] = {
    {"kern.proc", {1, 14}, 2},
    {"kern.proc.all", {1, 14, 0}, 3},
    {"kern.proc.pid", {1, 14, 1}, 3},
    {"kern.proc.pgrp", {1, 14, 2}, 3},
    {"kern.proc.tty", {1, 14, 4}, 3},
    {"kern.proc.uid", {1, 14, 5}, 3},
    {"kern.proc.ruid", {1, 14, 6}, 3},
    {"kern.proc.lcid", {1, 14, 7}, 3},
    {"kern.procargs2", {1, 49}, 2},
};

const ArgName* arg_name(const char* n, size_t len) {
  for (const auto& e : kArgNames)
    if (strlen(e.name) == len && memcmp(e.name, n, len) == 0) return &e;
  return nullptr;
}

// The numbers XNU gives parts of its names, where kEntries has none: bsd/sys/sysctl.h (CTL_*,
// KERN_*, KIPC_*, HW_*), the protocol families and protocols of net, bsd/net/{if_mib,if_types,necp}.h,
// bsd/netinet*/*_var.h and {tcp,udp,icmp6}*.h, bsd/netkey/key_var.h, bsd/netinet6/ipsec.h.
constexpr struct { const char* name; int number; } kNumbers[] = {
    {"sysctl", 0}, {"kern", 1}, {"vm", 2}, {"vfs", 3}, {"net", 4}, {"debug", 5}, {"hw", 6}, {"machdep", 7},
    {"kern.ipc", 32}, {"kern.ipc.maxsockbuf", 1}, {"kern.ipc.mbstat", 8}, {"kern.sysv", 42},
    {"kern.rage_vnode", 68}, {"kern.check_openevt", 70}, {"hw.activecpu", 25}, {"hw.target", 26},
    {"hw.product", 27}, {"vfs.generic", 0}, {"net.local", 1}, {"net.local.stream", 1}, {"net.local.dgram", 2},
    {"net.inet", 2}, {"net.inet.ip", 0}, {"net.inet.ip.portrange", 0}, {"net.inet.ip.forwarding", 1},
    {"net.inet.icmp", 1}, {"net.inet.igmp", 2}, {"net.inet.tcp", 6}, {"net.inet.tcp.mssdflt", 3},
    {"net.inet.tcp.keepidle", 6}, {"net.inet.tcp.keepintvl", 7}, {"net.inet.tcp.sendspace", 8},
    {"net.inet.tcp.recvspace", 9}, {"net.inet.tcp.keepinit", 10}, {"net.inet.tcp.v6mssdflt", 13},
    {"net.inet.udp", 17}, {"net.inet.udp.maxdgram", 3}, {"net.inet.ipsec", 51}, {"net.inet.ipsec.stats", 1},
    {"net.inet.raw", 255}, {"net.link", 18}, {"net.link.generic", 0}, {"net.link.generic.system", 1},
    {"net.link.generic.system.ifcount", 1}, {"net.link.ether", 6}, {"net.link.ether.inet", 2}, {"net.key", 29},
    {"net.key.blockacq_count", 7}, {"net.key.prefered_oldsa", 12}, {"net.key.natt_keepalive_interval", 13},
    {"net.key.pfkeystat", 14}, {"net.inet6", 30}, {"net.inet6.ip6", 41}, {"net.inet6.ip6.forwarding", 1},
    {"net.inet6.ipsec6", 50}, {"net.inet6.ipsec6.stats", 1}, {"net.inet6.icmp6", 58},
    {"net.inet6.icmp6.nd6_debug", 18}, {"net.systm", 32}, {"net.necp.drop_all_level", 1},
    {"net.necp.pass_loopback", 3},
};

// Where an entry is in the tree of names: a number for each part of its own. A group (kern,
// vfs.generic) is what the entries under it have in common.
struct Place {
  int oid[8];
  unsigned n;
  const Entry* entry;
};
bool before(const Place& p, const int* oid, unsigned n) {
  return std::lexicographical_compare(p.oid, p.oid + p.n, oid, oid + n);
}
unsigned parts_of(std::string_view name) { return static_cast<unsigned>(std::count(name.begin(), name.end(), '.')) + 1; }

// Every entry's place, in the order of the numbers. A part with no number of its own gets one
// from 100 on (OID_AUTO_START), in the order of kEntries: not XNU's, which no program can know.
const std::vector<Place>& places() {
  static const std::vector<Place> all = [] {
    std::map<std::string_view, int> numbers;           // by the name up to a part
    std::set<std::pair<std::string_view, int>> taken;  // under a group
    auto group_of = [](std::string_view name) {
      const size_t dot = name.rfind('.');
      return name.substr(0, dot == name.npos ? 0 : dot);
    };
    auto give = [&](std::string_view name, int number) {
      if (numbers.emplace(name, number).second) taken.emplace(group_of(name), number);
    };
    auto each_part = [](const Entry& e, auto&& f) {
      const std::string_view name(e.name);
      size_t end = 0;
      for (unsigned i = 0; end != name.npos; ++i) {
        end = name.find('.', end ? end + 1 : 0);
        f(i, name.substr(0, end));
      }
    };
    for (const auto& k : kNumbers) give(k.name, k.number);
    for (const auto& e : kEntries)
      if (e.oid[0]) each_part(e, [&](unsigned i, std::string_view name) { give(name, e.oid[i]); });
    std::map<std::string_view, int> last;
    std::vector<Place> out;
    for (const auto& e : kEntries) {
      Place p{{}, 0, &e};
      each_part(e, [&](unsigned i, std::string_view name) {
        if (!numbers.count(name)) {
          int& next = last.emplace(group_of(name), 100).first->second;
          while (taken.count({group_of(name), next})) ++next;
          give(name, next);
        }
        p.oid[i] = numbers[name];
        p.n = i + 1;
      });
      out.push_back(p);
    }
    std::sort(out.begin(), out.end(), [](const Place& a, const Place& b) { return before(a, b.oid, b.n); });
    return out;
  }();
  return all;
}

// The first visible entry after `oid`, which may be a group's: those under it come after it.
const Place* place_after(const int* oid, unsigned n) {
  const auto& all = places();
  for (auto p = std::lower_bound(all.begin(), all.end(), n, [&](const Place& x, unsigned) { return before(x, oid, n); });
       p != all.end(); ++p)
    if (entry_visible(*p->entry) && !(p->n == n && std::equal(oid, oid + n, p->oid))) return &*p;
  return nullptr;
}

const Entry* by_oid(const int* oid, unsigned n) {
  const auto& all = places();
  auto p = std::lower_bound(all.begin(), all.end(), n, [&](const Place& x, unsigned) { return before(x, oid, n); });
  const bool found = p != all.end() && p->n == n && std::equal(oid, oid + n, p->oid);
  return found && entry_visible(*p->entry) ? p->entry : nullptr;
}

// An entry in the group `oid`, if that is a group this system has.
const Entry* in_group(const int* oid, unsigned n) {
  const Place* p = place_after(oid, n);
  return p && p->n > n && std::equal(oid, oid + n, p->oid) ? p->entry : nullptr;
}

// The place of the entry or the first entry of the group called `name`, if this system has one.
const Place* place_of(std::string_view name) {
  for (const Place& p : places()) {
    if (!strncmp(p.entry->name, name.data(), name.size()) && strchr(".", p.entry->name[name.size()]) &&
        entry_visible(*p.entry))
      return &p;
  }
  return nullptr;
}

Sys read_value(const Entry& e, uint64_t oldp, uint64_t oldlenp) { return read_value(e.get(), oldp, oldlenp); }

Sys read_value(const Value& v, uint64_t oldp, uint64_t oldlenp) {
  // A string with no value: the name is not there on this system (XNU answers ENOENT).
  if (v.type == T::kStr && !v.s) return Sys::fail(d::ENOENT_);
  int32_t i32v = static_cast<int32_t>(v.i);
  const void* src;
  size_t len;
  switch (v.type) {
    case T::kStr: src = v.s; len = strlen(v.s) + 1; break;
    case T::kI32: src = &i32v; len = 4; break;
    case T::kI64: src = &v.i; len = 8; break;
    default: src = v.p; len = v.len; break;
  }
  if (!oldlenp) return Sys::ok();
  uint64_t cap;
  if (!copy_in(&cap, oldlenp, 8)) return Sys::fail(d::EFAULT_);
  // XNU's sysctl_io_number: a 64-bit number read into an int when it fits in one
  // (getpagesize reads hw.pagesize that way).
  if (v.type == T::kI64 && oldp && cap == 4 && v.i == static_cast<int64_t>(i32v)) {
    src = &i32v;
    len = 4;
  }
  if (oldp) {
    if (cap < len && v.type != T::kStr) return Sys::fail(d::ENOMEM_);
    size_t n = cap < len ? cap : len;
    if (n && !copy_out(oldp, src, n)) return Sys::fail(d::EFAULT_);
    if (cap < len) {
      if (!copy_out(oldlenp, &n, 8)) return Sys::fail(d::EFAULT_);
      return Sys::fail(d::ENOMEM_);
    }
  }
  uint64_t l = len;
  if (!copy_out(oldlenp, &l, 8)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

constexpr int kLocationDemandOid = 0x1ff6;  // net.idroid.location.demand
constexpr int kCellularOid = 0x1ff8;      // net.idroid.cellular
constexpr int kLocationWaitOid = 0x1ff9;  // net.idroid.location.wait (futex wait)
constexpr int kLocationOid = 0x1ffd;      // net.idroid.location
constexpr int kResolve4Oid = 0x1fff;  // net.idroid.resolve4
constexpr int kProcCpuType = 0x1ffe;  // sysctl.proc_cputype, optionally followed by a guest PID
constexpr char kCellularName[] = "net.idroid.cellular";
constexpr char kProcCpuTypeName[] = "sysctl.proc_cputype";
constexpr int kProcNative = 0x1ff7;  // sysctl.proc_native: the same, and 1 when it is this CPU's
constexpr char kProcNativeName[] = "sysctl.proc_native";
constexpr char kResolve4Name[] = "net.idroid.resolve4";
constexpr char kGradeCpuTypeName[] = "kern.grade_cputype";
constexpr int kGradeCpuType = 0x1ffc;  // its OID (sysctl.name2oid), as libc's sysctlbyname asks

// kern.grade_cputype: newp is a {cpu_type_t, cpu_subtype_t} pair, oldp an int, the grade the
// kernel would give a Mach-O of that architecture when it picks a slice to exec (0: it does not
// run here; the higher, the better). libdyld asks it for each slice of /usr/lib/dyld to know the
// architectures a process can be launched as, and installd from those which apps are
// compatible: without an answer an arm64e_x1 firmware (an iPhone Duo's) has nothing runnable.
// Answered there only: the other firmwares ran without it, as they are.
bool grades_cputype() { return identity::get().cpu_subtype == 12; }

Sys grade_cputype(uint64_t oldp, uint64_t oldlenp, uint64_t newp, uint64_t newlen) {
  if (!newp || newlen < sizeof(int32_t) * 2) return Sys::fail(d::EINVAL_);
  int32_t pair[2];
  if (!copy_in(pair, newp, sizeof pair)) return Sys::fail(d::EFAULT_);
  const uint32_t subtype = static_cast<uint32_t>(pair[1]) & 0x00ffffffu;  // less CPU_SUBTYPE_MASK
  int32_t grade = 0;
  if (pair[0] == 0x0100000C) {  // CPU_TYPE_ARM64
    if (subtype == 0 || subtype == 1) grade = 1;      // arm64, arm64v8
    else if (subtype == 2) grade = 2;                 // arm64e
    else if (subtype == 12) grade = 3;                // arm64e_x1
  }
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  uint64_t cap = 0;
  if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
  if (oldp) {
    if (cap < sizeof grade) return Sys::fail(d::ENOMEM_);
    if (!copy_out(oldp, &grade, sizeof grade)) return Sys::fail(d::EFAULT_);
  }
  const uint64_t l = sizeof grade;
  if (!copy_out(oldlenp, &l, sizeof l)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

Sys read_proc_cputype(int32_t target, uint64_t oldp, uint64_t oldlenp, uint64_t newp, bool native = false) {
  if (newp) return Sys::fail(d::EPERM_);
  if (target <= 0 || proc::task_of_pid(target) < 0) return Sys::fail(d::ESRCH_);
  if (identity::ios() && proc::cred().euid != 0 && target != proc::self_pid())
    return Sys::fail(d::ESRCH_);
  return read_value(i32(native ? 1 : 0x0100000c), oldp, oldlenp);
}

constexpr int kDns4Oid = 0x1ffa;  // net.idroid.dns4
constexpr char kDns4Name[] = "net.idroid.dns4";
constexpr char kMotionName[] = "net.idroid.motion";
constexpr int kMotionOid = 0x1ffb;

// The OIDs answered here before g_dyn: each its own, or the first in sysctl()'s order answers the
// others' too (net.idroid.dns4's took kern.grade_cputype's, and apps on an arm64e_x1 firmware all
// "needed to be updated").
constexpr bool distinct_oids() {
  constexpr int oids[] = {kCellularOid, kLocationDemandOid, kLocationWaitOid, kLocationOid,
                          kResolve4Oid, kProcCpuType,       kGradeCpuType,    kDns4Oid, kProcNative,
                          kMotionOid};
  for (size_t i = 0; i < sizeof(oids) / sizeof(oids[0]); ++i)
    for (size_t j = i + 1; j < sizeof(oids) / sizeof(oids[0]); ++j)
      if (oids[i] == oids[j]) return false;
  return true;
}
static_assert(distinct_oids(), "two of iDroid's sysctl OIDs are the same");

// One foreground sample, shared by the motion and heading callbacks in the app.
Sys motion_value(const uint64_t* a) {
  if (a[4] || !identity::phone() || !panel::motion_client(g_exe_path)) return Sys::fail(d::EPERM_);
  uint8_t sample[152];  // guest/panel/Motion.h
  uint64_t length = sizeof sample, cap = 0;
  if (!a[3]) return a[2] ? Sys::fail(d::EFAULT_) : Sys::ok();
  if (a[2] && !copy_in(&cap, a[3], sizeof cap)) return Sys::fail(d::EFAULT_);
  if (!copy_out(a[3], &length, sizeof length)) return Sys::fail(d::EFAULT_);
  if (!a[2]) return Sys::ok();
  if (cap < length) return Sys::fail(d::ENOMEM_);
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  const int len = snprintf(addr.sun_path + 1, sizeof addr.sun_path - 1, "idroid.motion.%u", getuid());
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return Sys::fail(d::EIO_);
  ucred peer{};
  socklen_t size = sizeof peer;
  const int64_t deadline = motion_socket::deadline_us(100);
  bool ok = deadline >= 0 &&
            connect(fd, reinterpret_cast<sockaddr*>(&addr), offsetof(sockaddr_un, sun_path) + 1 + len) == 0 &&
            getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == getuid() &&
            motion_socket::recv_all(fd, sample, sizeof sample, deadline);
  close(fd);
  if (!ok) return Sys::fail(d::EAGAIN_);
  return copy_out(a[2], sample, sizeof sample) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

// net.idroid.cellular: the phone's SIM cards (kernel/cellular.h) for guest/cellular, on an
// iPhone and for root only. The new value is the number of the report the caller has (u32,
// 0: none); the call waits up to a minute for another one, then fails with EAGAIN. The old
// value: u32 number of the report, then cellular::Report.
Sys cellular_value(const uint64_t* a) {
  struct {
    uint32_t generation;
    cellular::Report report;
  } v;
  static_assert(sizeof v == 132);
  if (!identity::phone()) return Sys::fail(d::ENOENT_);
  if (proc::cred().euid != 0) return Sys::fail(d::EPERM_);
  uint32_t seen = 0;
  uint64_t size = 0;
  if (a[5] != sizeof seen) return Sys::fail(d::EINVAL_);
  if (!copy_in(&seen, a[4], sizeof seen) || !copy_in(&size, a[3], sizeof size))
    return Sys::fail(d::EFAULT_);
  if (size != sizeof v) return Sys::fail(d::EINVAL_);
  if (!cellular::wait(seen, 60000, &v.report, &v.generation)) return Sys::fail(d::EAGAIN_);
  return copy_out(a[2], &v, sizeof v) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

constexpr char kLocationName[] = "net.idroid.location";
constexpr char kLocationWaitName[] = "net.idroid.location.wait";
constexpr char kLocationDemandName[] = "net.idroid.location.demand";

pthread_mutex_t g_location_reader_mu = PTHREAD_MUTEX_INITIALIZER;
char g_location_reader_checked[sizeof g_exe_path];
bool g_location_reader_allowed = false;

__attribute__((constructor)) void register_location_reader_atfork() {
  pthread_atfork(nullptr, nullptr, []() {
    pthread_mutex_init(&g_location_reader_mu, nullptr);
    g_location_reader_checked[0] = 0;
    g_location_reader_allowed = false;
  });
}

// Whether this process's program may read net.idroid.location: its signature carries
// sensors::kReaderEntitlement. Asked again only after an exec has put another program here.
bool location_reader() {
  pthread_mutex_lock(&g_location_reader_mu);
  struct Unlock {
    pthread_mutex_t* m;
    ~Unlock() { pthread_mutex_unlock(m); }
  } guard{&g_location_reader_mu};
  if (strcmp(g_location_reader_checked, g_exe_path) != 0) {
    char value[8];
    g_location_reader_allowed =
        trap::entitlement(g_exe_path, sensors::kReaderEntitlement, value, sizeof value);
    std::snprintf(g_location_reader_checked, sizeof g_location_reader_checked, "%s", g_exe_path);
  }
  return g_location_reader_allowed;
}

// net.idroid.location: the host's last location fix (kernel/sensors.h) for guest/location,
// read only, and only by a program entitled to it (EPERM for any other: an app gets where
// it is from locationd, as the user lets it). The value: u32 count of fixes, u32 0, i64 age
// in ms (since Android made the fix), then sensors::Fix. ENOENT before the first fix.
Sys location_value(const uint64_t* a, bool blocking_wait, ThreadHost* th) {
  struct __attribute__((packed)) Value {
    uint32_t generation, zero;
    int64_t age_ms;
    sensors::Fix fix;
  } v{};
  static_assert(sizeof v == 52);
  if (!location_reader()) return Sys::fail(d::EPERM_);
  if (!blocking_wait && a[4]) return Sys::fail(d::EPERM_);
  uint32_t seen_gen = 0;
  int32_t timeout_ms = -1;
  if (blocking_wait && a[4]) {
    if (a[5] == 4) {
      if (!copy_in(&seen_gen, a[4], 4)) return Sys::fail(d::EFAULT_);
    } else if (a[5] == 8) {
      uint32_t req[2] = {};
      if (!copy_in(req, a[4], 8)) return Sys::fail(d::EFAULT_);
      seen_gen = req[0];
      timeout_ms = static_cast<int32_t>(req[1]);
      if (timeout_ms < -1) return Sys::fail(d::EINVAL_);
    } else {
      return Sys::fail(d::EINVAL_);
    }
  }
  uint32_t generation = 0;
  int64_t age_ms = 0;
  bool ok = blocking_wait
                ? sensors::wait_location(seen_gen, timeout_ms, &v.fix, &generation, &age_ms, th)
                : sensors::location(&v.fix, &generation, &age_ms);
  if (!ok) return Sys::fail(blocking_wait ? d::EAGAIN_ : d::ENOENT_);
  v.generation = generation;
  v.age_ms = age_ms;
  if (!a[3]) return a[2] ? Sys::fail(d::EFAULT_) : Sys::ok();
  if (!a[2]) {
    uint64_t sz = sizeof v;
    return copy_out(a[3], &sz, sizeof sz) ? Sys::ok() : Sys::fail(d::EFAULT_);
  }
  uint64_t cap = 0;
  if (!copy_in(&cap, a[3], sizeof cap)) return Sys::fail(d::EFAULT_);
  if (cap < sizeof v) {
    uint64_t sz = sizeof v;
    if (!copy_out(a[3], &sz, sizeof sz)) return Sys::fail(d::EFAULT_);
    return Sys::fail(d::ENOMEM_);
  }
  if (!copy_out(a[2], &v, sizeof v)) return Sys::fail(d::EFAULT_);
  uint64_t sz = sizeof v;
  return copy_out(a[3], &sz, sizeof sz) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

// net.idroid.location.demand: guest location demand tier (u32: 0 off, 1 balanced, 2 high
// accuracy), written by guest/location (entitled via sensors::kReaderEntitlement) and forwarded
// to the host panel as 'IDSR' sensor kLocation so Android only subscribes to LocationManager
// on demand with the requested accuracy tier.
Sys location_demand(const uint64_t* a) {
  if (!location_reader()) return Sys::fail(d::EPERM_);
  if (a[4]) {
    if (a[5] != sizeof(uint32_t)) return Sys::fail(d::EINVAL_);
    uint32_t want = 0;
    if (!copy_in(&want, a[4], sizeof want)) return Sys::fail(d::EFAULT_);
    uint32_t prev = 0;
    const bool had_prev = hostlink::sensor_interval_of(hostlink::kLocation, &prev);
    const uint32_t next = want > 2u ? 2u : want;
    hostlink::sensor_interval(hostlink::kLocation, next);
    if (!had_prev || prev != next)
      logf("ikernel: location: demand -> %u", next);
  }
  if (!a[3]) return a[2] ? Sys::fail(d::EFAULT_) : Sys::ok();
  uint32_t cur = 0;
  if (!hostlink::sensor_interval_of(hostlink::kLocation, &cur)) cur = 0;
  if (!a[2]) {
    uint64_t sz = sizeof cur;
    return copy_out(a[3], &sz, sizeof sz) ? Sys::ok() : Sys::fail(d::EFAULT_);
  }
  uint64_t cap = 0;
  if (!copy_in(&cap, a[3], sizeof cap)) return Sys::fail(d::EFAULT_);
  if (cap < sizeof cur) {
    uint64_t sz = sizeof cur;
    if (!copy_out(a[3], &sz, sizeof sz)) return Sys::fail(d::EFAULT_);
    return Sys::fail(d::ENOMEM_);
  }
  if (!copy_out(a[2], &cur, sizeof cur)) return Sys::fail(d::EFAULT_);
  uint64_t sz = sizeof cur;
  return copy_out(a[3], &sz, sizeof sz) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

}  // namespace

// The guest's memory as XNU's copyin/copyout reach it: an address not mapped (writable, for
// a write) is EFAULT for the caller, not a fault in ikernel. Only the guest's range counts:
// ikernel's own memory is mapped in the same process.
// The bytes are copied in place, so a page that the guest's own access would have had made
// ready is made ready here too, by the same fault handler: a cross-task mapping not touched
// yet, a copy-on-write snapshot, memory being made shareable. The handler finds a guest
// thread's block by its signal stack. ikernel's own threads (the kevent timer) have none,
// so for them the host's kernel copies, which raises no fault and refuses such a page.
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!vm::range_in_guest(src, n)) return false;
  if (self_thread()) return idroid_guest_write(dst, reinterpret_cast<const void*>(src), n) == 0;
  iovec local{dst, n}, remote{reinterpret_cast<void*>(src), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (!vm::range_in_guest(dst, n)) return false;
  if (self_thread()) return idroid_guest_write(reinterpret_cast<void*>(dst), src, n) == 0;
  iovec local{const_cast<void*>(src), n}, remote{reinterpret_cast<void*>(dst), n};
  return process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

namespace {

// KERN_PROC_PID: struct kinfo_proc (LP64, 648 bytes on arm64).
// Layout: XNU bsd/sys/sysctl.h (kinfo_proc, eproc) and bsd/sys/proc.h (extern_proc),
// as used by the Darwin 27.2 (xnu-13432.42.3) guest. Fill the fields programs read:
// the pid, the name (powerlogd runs only if its parent's is launchd's), the parent, the ids.
// A pid not in the table reads as no process: length 0.
constexpr size_t kKinfoProcSize = 648;
// One process's struct kinfo_proc into b (kKinfoProcSize bytes, zeroed by the caller).
void fill_kinfo_proc(const proc::Info& info, uint8_t* b) {
  auto put = [&](size_t off, uint32_t v) { memcpy(b + off, &v, 4); };
  // p_un.__p_starttime (struct timeval): ps reckons ELAPSED and STARTED from it.
  int64_t sec;
  int32_t usec;
  if (proc::start_time_of(info.pid, &sec, &usec)) {
    memcpy(b, &sec, 8);
    memcpy(b + 8, &usec, 4);
  }
  put(32, 0x4);                   // p_flag: P_LP64
  b[36] = info.exited ? 5 : 2;    // p_stat: SZOMB until its parent reaps it, else SRUN
  put(40, static_cast<uint32_t>(info.pid));
  memcpy(b + 243, info.comm, sizeof info.comm);  // p_comm
  const proc::Cred& cr = info.cred;
  put(392, cr.ruid);  // e_pcred
  put(396, cr.svuid);
  put(400, cr.rgid);
  put(404, cr.svgid);
  put(420, cr.euid);  // e_ucred.cr_uid
  uint32_t groups[16];
  const uint16_t group_count = static_cast<uint16_t>(proc::group_list(cr, groups));
  memcpy(b + 424, &group_count, sizeof group_count);  // e_ucred.cr_ngroups
  memcpy(b + 428, groups, group_count * 4u);  // e_ucred.cr_groups, egid first
  put(560, static_cast<uint32_t>(info.ppid));  // e_ppid
  put(564, static_cast<uint32_t>(info.pgid));  // e_pgid
}

Sys kern_proc_pid(int32_t pid, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  constexpr size_t kSize = kKinfoProcSize;
  proc::Info info;
  uint64_t len = proc::info_of_pid(pid, &info) ? kSize : 0;
  if (oldp && len) {
    uint64_t cap;
    if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
    if (cap < kSize) {
      len = 0;
      if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
      return Sys::fail(d::ENOMEM_);
    }
    uint8_t b[kSize] = {};
    fill_kinfo_proc(info, b);
    if (!copy_out(oldp, b, kSize)) return Sys::fail(d::EFAULT_);
  }
  if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

// sysctl.name ({0, 1, oid...}) and sysctl.oidfmt ({0, 4, oid...}) of a variable or a group
// ikernel has, written in pieces as XNU writes them (sysctl_reply.h write_pieces).
Sys oid_meta(int which, const int* oid, unsigned n, uint64_t oldp, uint64_t oldlenp) {
  const Entry* e = by_oid(oid, n);
  sysctl_detail::Piece pieces[2 * 12 + 1];  // CTL_MAXNAME (12) components, the dots, the NUL
  size_t count = 0, len = 0;
  char name[256 + 12 * 12];
  uint32_t kind = 0;
  if (which == 1) {
    // The dotted name, which sysctl(8) prints: as far as there is one, then the numbers left.
    unsigned known = n;
    while (known && !(e = by_oid(oid, known)) && !(e = in_group(oid, known))) --known;
    size_t end = 0;
    for (unsigned i = 0; i < known; ++i) end += strcspn(e->name + end + (i != 0), ".") + (i != 0);
    len = snprintf(name, sizeof name, "%.*s", static_cast<int>(end), known ? e->name : "");
    for (; known < n; ++known) len += snprintf(name + len, sizeof name - len, len ? ".%d" : "%d", oid[known]);
    count = sysctl_detail::name_pieces(name, pieces, sizeof pieces / sizeof *pieces);
  } else if (!e) {
    if (!in_group(oid, n)) {
      while (n && !by_oid(oid, n)) --n;
      return Sys::fail(n ? d::EISDIR_ : d::ENOENT_);  // numbers past a variable's
    }
    kind = 0xc0000001u;  // CTLFLAG_RW, CTLTYPE_NODE
    pieces[count++] = {&kind, sizeof kind};
    pieces[count++] = {"N", 2};
  } else {
    // The kind (CTLFLAG_RD | the CTLTYPE of the value given), then the format and its
    // NUL, which sysctl(8) reads before the value.
    const Value v = e->get ? e->get() : Value{e->type};
    uint32_t type = 5;  // CTLTYPE_OPAQUE
    const char* format = "";
    switch (v.type) {
      case T::kStr: type = 3; format = "A"; break;  // CTLTYPE_STRING
      case T::kI32: type = 2; format = "I"; break;  // CTLTYPE_INT
      case T::kI64: type = 4; format = "Q"; break;  // CTLTYPE_QUAD
      case T::kOpaque:
        if (!strcmp(e->name, "kern.boottime")) format = "S,timeval";
        if (!strcmp(e->name, "kern.clockrate")) format = "S,clockinfo";
        if (!strncmp(e->name, "hw.cache", 8)) format = "Q";
        if (!strcmp(e->name, "vfs.generic.vfsidlist")) format = "S,fsid";
        if (!strcmp(e->name, "kern.sysv.ipcs.shm")) format = "S,IPCS_shm_command";
        if (!strcmp(e->name, "kern.sysv.ipcs.sem")) format = "S,IPCS_sem_command";
        if (!strcmp(e->name, "kern.sysv.ipcs.msg")) format = "S,IPCS_msg_command";
        break;
    }
    kind = 0x80000000u | type;  // CTLFLAG_RD
    if (e->who >= kRoot) kind |= 0x40000000;  // CTLFLAG_WR
    if (e->who == kAnybody) kind |= 0x10000000;  // CTLFLAG_ANYBODY
    pieces[count++] = {&kind, sizeof kind};
    pieces[count++] = {format, strlen(format) + 1};
  }
  int err = sysctl_detail::write_pieces(oldp, oldlenp, pieces, count, copy_in, copy_out);
  return err ? Sys::fail(err) : Sys::ok();
}

// KERN_PROC_ALL, _PGRP, _UID and _RUID: a kinfo_proc for each process that matches, as
// XNU's sysctl_prochandle gives them (ps, pgrep, killall, top read the list so), unreaped
// ones included (SZOMB). Without a buffer the length asked is the list's with room for five
// more processes (KERN_PROCSLOP); a buffer too small for all of them is ENOMEM with a
// length of 0, as XNU answers. The session and terminal selections match none here
// (ikernel keeps neither of a process). A non-root iOS process sees itself alone, as
// proc_listpids keeps it (bsd_proc.cpp, tests/guest/fork.c).
Sys kern_proc_list(int op, uint32_t arg, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return Sys::fail(d::EFAULT_);
  int type = 0;  // proc::procs_matching's selection
  switch (op) {
    case 0: type = 1; break;  // KERN_PROC_ALL
    case 2: type = 2; break;  // KERN_PROC_PGRP
    case 5: type = 4; break;  // KERN_PROC_UID
    case 6: type = 5; break;  // KERN_PROC_RUID
    default: break;           // KERN_PROC_SESSION, KERN_PROC_TTY, ...: none
  }
  std::vector<proc::Info> procs(type ? proc::kMaxProcs : 0);
  int count = type ? proc::procs_matching(type, arg, procs.data(), proc::kMaxProcs) : 0;
  if (identity::ios() && proc::cred().euid != 0) {
    const int32_t self = proc::self_pid();
    int kept = 0;
    for (int i = 0; i < count; i++)
      if (procs[i].pid == self) procs[kept++] = procs[i];
    count = kept;
  }
  if (!oldp) {
    const uint64_t needed = static_cast<uint64_t>(count + 5) * kKinfoProcSize;
    if (!copy_out(oldlenp, &needed, sizeof needed)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  uint64_t cap;
  if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
  uint64_t done = 0;
  bool short_of_room = false;
  for (int i = 0; i < count; i++) {
    if (cap - done < kKinfoProcSize) { short_of_room = true; break; }
    uint8_t b[kKinfoProcSize] = {};
    fill_kinfo_proc(procs[i], b);
    if (!copy_out(oldp + done, b, kKinfoProcSize)) return Sys::fail(d::EFAULT_);
    done += kKinfoProcSize;
  }
  if (short_of_room) done = 0;
  if (!copy_out(oldlenp, &done, sizeof done)) return Sys::fail(d::EFAULT_);
  return short_of_room ? Sys::fail(d::ENOMEM_) : Sys::ok();
}

// KERN_PROCARGS2: int argc, the executable path padded with NULs to a multiple of 8 bytes,
// the arguments (each NUL-ended), trailing NUL. ps shows them and pkill -f matches them. The environment, which
// XNU gives after them, is not kept.
// Matches XNU's sysctl_procargsx: read-only, live process only, and caller must
// be root or match the target's effective UID.
Sys kern_procargs2(int32_t pid, uint64_t oldp, uint64_t oldlenp, uint64_t newp) {
  if (newp) return Sys::fail(d::EPERM_);
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  uint64_t cap = 0;
  if (oldp) {
    if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
    constexpr uint64_t kArgMax = 1048576;
    if (cap <= sizeof(int32_t) || cap - sizeof(int32_t) > kArgMax) return Sys::fail(d::EINVAL_);
  }
  proc::Info info;
  if (pid <= 0 || !proc::info_of_pid(pid, &info) || info.exited) return Sys::fail(d::EINVAL_);
  const proc::Cred& caller = proc::cred();
  if (caller.euid != 0 && info.cred.euid != caller.euid) return Sys::fail(d::EINVAL_);
  // argc, the path and its padding, then the kept arguments (proc::exec_of: up to 1 KiB) or
  // the path again, and the last NUL.
  static_assert(path::kMax >= 1024);
  char data[4 + path::kMax + 8 + path::kMax + 1] = {};
  // The path and the arguments of one exec, read together: XNU's come from the one image.
  char kept_args[1024];
  uint32_t kept = 0;
  size_t args = 0;
  if (!proc::exec_of(pid, data + 4, path::kMax, &kept, kept_args, sizeof kept_args, &args))
    return Sys::fail(d::EINVAL_);
  path::to_process_name(data + 4);
  // XNU pads the path with NULs to a multiple of 8 bytes (none where its NUL ends one).
  const size_t path_len = strlen(data + 4);
  const size_t at = 4 + ((path_len + 1 + 7) & ~size_t{7});
  // A name shortened by to_process_name() leaves the old tail behind it; clear that with
  // the padding so only the path remains before the arguments.
  memset(data + 4 + path_len, 0, at - 4 - path_len);
  memcpy(data + at, kept_args, args);
  int32_t argc = static_cast<int32_t>(kept);
  if (!args) {
    // None kept (a process that has not been through exec here): the path as argv[0].
    args = strlen(data + 4) + 1;
    memcpy(data + at, data + 4, args);
    argc = 1;
  }
  data[at + args] = 0;
  memcpy(data, &argc, sizeof argc);
  uint64_t size = at + args + 1;
  if (!oldp) return copy_out(oldlenp, &size, sizeof size) ? Sys::ok() : Sys::fail(d::EFAULT_);
  uint64_t out_len = cap < size ? cap : size;
  if (!copy_out(oldp, data, out_len)) return Sys::fail(d::EFAULT_);
  return copy_out(oldlenp, &out_len, sizeof out_len) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

}  // namespace

// sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen)
Sys sysctl(Ctx& c, const uint64_t* a) {
  constexpr unsigned kCtlMaxName = 12;
  unsigned n = static_cast<unsigned>(a[1]);
  if (n > kCtlMaxName) return Sys::fail(d::EINVAL_);
  int name[kCtlMaxName] = {};
  if (n && (!a[0] || !copy_in(name, a[0], static_cast<size_t>(n) * sizeof(int))))
    return Sys::fail(d::EFAULT_);
  if (n >= 2 && name[0] == 0 && name[1] == 3) {
    // sysctl.name2oid: newp = name, oldp = int[]
    auto reply_oid = [&](const void* oid, uint64_t size) {
      int e = sysctl_detail::write_oid_reply(a[2], a[3], oid, size, copy_in, copy_out);
      return e ? Sys::fail(e) : Sys::ok();
    };
    char nm[256] = {};
    size_t nl = static_cast<size_t>(a[5]);
    if (nl > sizeof nm) return Sys::fail(d::EINVAL_);
    if (nl && (!a[4] || !copy_in(nm, a[4], nl))) return Sys::fail(d::EFAULT_);
    while (nl && nm[nl - 1] == 0) --nl;
    if (nl == sizeof(kProcCpuTypeName) - 1 && !memcmp(nm, kProcCpuTypeName, nl)) {
      return reply_oid(&kProcCpuType, sizeof kProcCpuType);
    }
    if (nl == sizeof(kProcNativeName) - 1 && !memcmp(nm, kProcNativeName, nl))
      return reply_oid(&kProcNative, sizeof kProcNative);
    if (grades_cputype() && nl == sizeof(kGradeCpuTypeName) - 1 && !memcmp(nm, kGradeCpuTypeName, nl)) {
      return reply_oid(&kGradeCpuType, sizeof kGradeCpuType);
    }
    if (nl == sizeof(kResolve4Name) - 1 && !memcmp(nm, kResolve4Name, nl)) {
      int oid = kResolve4Oid;
      return reply_oid(&oid, sizeof oid);
    }
    if (nl == sizeof(kDns4Name) - 1 && !memcmp(nm, kDns4Name, nl)) {
      int oid = kDns4Oid;
      return reply_oid(&oid, sizeof oid);
    }
    if (nl == sizeof(kMotionName) - 1 && !memcmp(nm, kMotionName, nl))
      return reply_oid(&kMotionOid, sizeof kMotionOid);
    if (nl == sizeof(kCellularName) - 1 && !memcmp(nm, kCellularName, nl))
      return reply_oid(&kCellularOid, sizeof kCellularOid);
    if (nl == sizeof(kLocationName) - 1 && !memcmp(nm, kLocationName, nl)) {
      int oid = kLocationOid;
      return reply_oid(&oid, sizeof oid);
    }
    if (nl == sizeof(kLocationWaitName) - 1 && !memcmp(nm, kLocationWaitName, nl)) {
      int oid = kLocationWaitOid;
      return reply_oid(&oid, sizeof oid);
    }
    if (nl == sizeof(kLocationDemandName) - 1 && !memcmp(nm, kLocationDemandName, nl)) {
      int oid = kLocationDemandOid;
      return reply_oid(&oid, sizeof oid);
    }
    if (const ArgName* v = arg_name(nm, nl)) return reply_oid(v->oid, v->count * sizeof(int));
    if (nl && nm[nl - 1] == '.') --nl;
    const std::string_view wanted(nm, nl);
    const Place* place = nl ? place_of(wanted) : nullptr;
    ILOG(kTrap, "  name2oid %.*s", static_cast<int>(nl), nm);
    if (place) return reply_oid(place->oid, parts_of(wanted) * sizeof(int));
    ILOG(kMissing, "sysctl name2oid %.*s", static_cast<int>(nl), nm);
    return Sys::fail(d::ENOENT_);
  }
  if (n >= 2 && name[0] == 0 && name[1] == 2) {
    // sysctl.next: the variable after one, or the first of a group, which sysctl(8) lists them by.
    const Place* next = place_after(name + 2, n - 2);
    if (!next) return Sys::fail(d::ENOENT_);
    const sysctl_detail::Piece oid{next->oid, next->n * sizeof(int)};
    const int e = sysctl_detail::write_pieces(a[2], a[3], &oid, 1, copy_in, copy_out);
    return e ? Sys::fail(e) : Sys::ok();
  }
  if (n >= 3 && name[0] == 0 && (name[1] == 1 || name[1] == 4))
    return oid_meta(name[1], name + 2, n - 2, a[2], a[3]);
  if (n == 1 && name[0] == kResolve4Oid) return resolve4(a);
  if (n == 1 && name[0] == kDns4Oid) return dns4(a);
  if (n == 1 && name[0] == kGradeCpuType && grades_cputype()) return grade_cputype(a[2], a[3], a[4], a[5]);
  if ((n == 1 || n == 2) && name[0] == kProcCpuType)
    return read_proc_cputype(n == 2 ? name[1] : proc::self_pid(), a[2], a[3], a[4]);
  if ((n == 1 || n == 2) && name[0] == kProcNative)
    return read_proc_cputype(n == 2 ? name[1] : proc::self_pid(), a[2], a[3], a[4], true);
  if (n == 1 && name[0] == kMotionOid) return motion_value(a);
  if (n == 1 && name[0] == kCellularOid) return cellular_value(a);
  if (n == 1 && name[0] == kLocationOid) return location_value(a, false, c.th);
  if (n == 1 && name[0] == kLocationWaitOid) return location_value(a, true, c.th);
  if (n == 1 && name[0] == kLocationDemandOid) return location_demand(a);
  const Entry* e = by_oid(name, n);
  if (!e) {
    if (n == 3 && name[0] == 1 && name[1] == 49)  // KERN_PROCARGS2
      return kern_procargs2(name[2], a[2], a[3], a[4]);
    if (n >= 2 && name[0] == 4 && (name[1] == 17 || name[1] == 18))
      return net_mib(name, n, a[2], a[3]);
    if (n > 3 && name[0] == 3 && name[1] == 0)  // CTL_VFS, VFS_GENERIC
      for (VfsNode node : {VfsNode::kConf, VfsNode::kCtlByFsid})
        if (name[2] == vfs_number(node)) return vfs_generic(node, name + 3, n - 3, a);
    if (n == 4 && name[0] == 1 && name[1] == 14 && name[2] == 1)  // KERN_PROC, KERN_PROC_PID
      return kern_proc_pid(name[3], a[2], a[3]);
    if (n >= 3 && name[0] == 1 && name[1] == 14)  // KERN_PROC: the list of a selection
      return kern_proc_list(name[2], n > 3 ? static_cast<uint32_t>(name[3]) : 0, a[2], a[3]);
    if (n == 2 && name[0] == 1 && name[1] == 14) {  // KERN_PROC with no selection
      ILOG(kMissing, "sysctl kern.proc %d", -1);
      if (a[3]) { uint64_t z = 0; if (!copy_out(a[3], &z, 8)) return Sys::fail(d::EFAULT_); }
      return Sys::ok();
    }
    ILOG(kMissing, "sysctl oid %d.%d (%u)", n > 0 ? name[0] : -1, n > 1 ? name[1] : -1, n);
    while (n && !by_oid(name, n)) --n;
    return Sys::fail(n ? d::EISDIR_ : d::ENOENT_);  // numbers past a variable's
  }
  if (e->rw) return e->rw(a);
  if (e->who != kAny) return number(*e, a, shared()->numbers[e - kEntries]);
  if (a[4]) return Sys::ok();  // writes are accepted and ignored
  return read_value(*e, a[2], a[3]);
}

// sysctlbyname(const char* name, size_t namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen)
Sys sysctlbyname(Ctx& c, const uint64_t* a) {
  constexpr size_t kMaxName = 256;
  const size_t nlen = static_cast<size_t>(a[1]);
  if (nlen > kMaxName) return Sys::fail(d::ENAMETOOLONG_);
  char nm[kMaxName + 1] = {};
  if (nlen && (!a[0] || !copy_in(nm, a[0], nlen))) return Sys::fail(d::EFAULT_);
  if (a[1] == sizeof(kResolve4Name) - 1 && !memcmp(nm, kResolve4Name, a[1])) return resolve4(a);
  if (a[1] == sizeof(kDns4Name) - 1 && !memcmp(nm, kDns4Name, a[1])) return dns4(a);
  if (a[1] == sizeof(kProcCpuTypeName) - 1 && !memcmp(nm, kProcCpuTypeName, a[1]))
    return read_proc_cputype(proc::self_pid(), a[2], a[3], a[4]);
  if (a[1] == sizeof(kProcNativeName) - 1 && !memcmp(nm, kProcNativeName, a[1]))
    return read_proc_cputype(proc::self_pid(), a[2], a[3], a[4], true);
  if (a[1] == sizeof(kMotionName) - 1 && !memcmp(nm, kMotionName, a[1])) return motion_value(a);
  if (a[1] == sizeof(kCellularName) - 1 && !memcmp(nm, kCellularName, a[1])) return cellular_value(a);
  if (a[1] == sizeof(kLocationName) - 1 && !memcmp(nm, kLocationName, a[1]))
    return location_value(a, false, c.th);
  if (a[1] == sizeof(kLocationWaitName) - 1 && !memcmp(nm, kLocationWaitName, a[1]))
    return location_value(a, true, c.th);
  if (a[1] == sizeof(kLocationDemandName) - 1 && !memcmp(nm, kLocationDemandName, a[1]))
    return location_demand(a);
  if (grades_cputype() && a[1] == sizeof(kGradeCpuTypeName) - 1 && !memcmp(nm, kGradeCpuTypeName, a[1]))
    return grade_cputype(a[2], a[3], a[4], a[5]);
  const Entry* e = by_name(nm, a[1]);
  if (!e) {
    ILOG(kMissing, "sysctlbyname %.*s", static_cast<int>(a[1]), nm);
    return Sys::fail(d::ENOENT_);
  }
  if (e->rw) return e->rw(a);
  if (e->who != kAny) return number(*e, a, shared()->numbers[e - kEntries]);
  if (a[4]) return Sys::ok();
  return read_value(*e, a[2], a[3]);
}

void init_boot_session_uuid() {
  places();  // before the first fork: every process has it
  if (g_boot_session_uuid[0]) return;
  uint8_t b[16]{};
  if (getrandom(b, sizeof b, 0) != static_cast<ssize_t>(sizeof b)) {
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t s1 = static_cast<uint64_t>(ts.tv_nsec) ^ (static_cast<uint64_t>(getpid()) << 32);
    uint64_t s2 = static_cast<uint64_t>(ts.tv_sec) ^ 0x9e3779b97f4a7c15ULL;
    memcpy(b, &s1, 8);
    memcpy(b + 8, &s2, 8);
  }
  b[6] = static_cast<uint8_t>((b[6] & 0x0f) | 0x40);  // UUID version 4
  b[8] = static_cast<uint8_t>((b[8] & 0x3f) | 0x80);  // RFC 4122 variant 1
  snprintf(g_boot_session_uuid, sizeof g_boot_session_uuid,
           "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
           b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

}  // namespace idroid::trap
