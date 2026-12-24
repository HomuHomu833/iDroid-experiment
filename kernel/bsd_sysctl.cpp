// SPDX-License-Identifier: GPL-3.0-or-later

// sysctl: the values an iPhone 14 (iPhone14,7, D27AP, A15) on iOS 27.2.1 (24B156) reports,
// with host counts for CPUs and memory, and the device and system of the root (identity.h).
#include <netinet/in.h>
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
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "bluetooth.h"
#include "cellular.h"
#include "commpage.h"
#include "cpu_topo.h"
#include "darwin.h"
#include "identity.h"
#include "iokit.h"
#include "ipc.h"
#include "mig.h"
#include "panel_clients.h"
#include "loader.h"
#include "log.h"
#include "path.h"
#include "proc.h"
#include "sensors.h"
#include "signals.h"
#include "sysctl_reply.h"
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

struct Entry {
  const char* name;
  int oid[4];  // CTL_* numbers for the classic MIBs; {0} -> synthetic OID from the index
  Getter get;
  // Names whose handler reads the new value (XNU SYSCTL_PROC): the call's arguments, oldp at a[2].
  Sys (*rw)(const uint64_t* a) = nullptr;
  On on = On::kBoth;
};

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
Sys rw_int(int32_t& value, const uint64_t* a, bool (*ok)(int32_t)) {
  const Sys r = out_int(value, a[2], a[3]);
  if (r.err || !a[4]) return r;
  if (proc::cred().euid != 0) return Sys::fail(d::EPERM_);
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
    {"security.codesigning.monitor", {0}, [] { return i32(loader::is_macos() ? 1 : 2); }},
    {"security.codesigning.config", {0}, [] { return i32(static_cast<int32_t>(0xFC000000u)); }},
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
    // bsd/kern/sysv_shm.c DEFAULT_SHM*).
    {"kern.sysv.semmni", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semmns", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semmnu", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semmsl", {0}, [] { return i32(87381); }, nullptr, On::kMac},
    {"kern.sysv.semume", {0}, [] { return i32(10); }, nullptr, On::kMac},
    {"kern.sysv.shmmax", {0}, [] { return i64(4 * 1024 * 1024); }, nullptr, On::kMac},
    {"kern.sysv.shmmin", {0}, [] { return i64(1); }, nullptr, On::kMac},
    {"kern.sysv.shmmni", {0}, [] { return i64(32); }, nullptr, On::kMac},
    {"kern.sysv.shmseg", {0}, [] { return i64(8); }, nullptr, On::kMac},
    {"kern.sysv.shmall", {0}, [] { return i64(1024); }, nullptr, On::kMac},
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
    {"kern.bootargs", {0}, [] { return str(""); }},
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
    {"hw.cpusubtype", {0}, [] { return i32(2); }},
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
    {"machdep.wake_abstime", {0}, [] { return i64(0); }},
    {"machdep.wake_conttime", {0}, [] { return i64(0); }},
    {"security.mac.amfi.developer_mode_status", {0}, [] { return i32(1); }},
    // The package tree survives disabling Sileo. Only the boot option authorizes its service.
    {"kern.idroid.packages", {0}, [] { return i32(proc::g_sileo_enabled); }},
    {"kern.idroid.bluetooth", {0}, [] { return i32(bluetooth::socket_path != nullptr); }},
    {"security.mac.sandbox.sentinel", {0}, [] { return str(".sb-00000000"); }},
};
constexpr int kCount = sizeof kEntries / sizeof kEntries[0];
constexpr int kSyntheticBase = 0x1000;  // OIDs {kSyntheticBase + index}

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

// A name only the other platform's kernel has: ENOENT, for a write too.
bool other_platform(const char* n, size_t len) {
  for (const auto& e : kEntries)
    if (e.on != On::kBoth && strlen(e.name) == len && memcmp(e.name, n, len) == 0) return !entry_visible(e);
  return false;
}

const Entry* by_oid(const int* oid, unsigned n) {
  if (n == 1 && oid[0] >= kSyntheticBase && oid[0] < kSyntheticBase + kCount) {
    const Entry& e = kEntries[oid[0] - kSyntheticBase];
    return entry_visible(e) ? &e : nullptr;
  }
  if (n == 4) {
    for (const auto& e : kEntries)
      if (e.oid[3] && !memcmp(e.oid, oid, sizeof e.oid)) return entry_visible(e) ? &e : nullptr;
    return nullptr;
  }
  if (n != 2) return nullptr;
  static const struct OidTable {
    const Entry* tbl[10][128]{};
    OidTable() {
      for (const auto& e : kEntries) {
        if (!e.oid[3] && e.oid[0] > 0 && e.oid[0] < 10 && e.oid[1] >= 0 && e.oid[1] < 128 &&
            !tbl[e.oid[0]][e.oid[1]]) {
          tbl[e.oid[0]][e.oid[1]] = &e;
        }
      }
    }
  } kOidTable;
  if (oid[0] > 0 && oid[0] < 10 && oid[1] >= 0 && oid[1] < 128) {
    const Entry* e = kOidTable.tbl[oid[0]][oid[1]];
    return (e && entry_visible(*e)) ? e : nullptr;
  }
  for (const auto& e : kEntries)
    if (!e.oid[3] && e.oid[0] == oid[0] && e.oid[1] == oid[1])
      return entry_visible(e) ? &e : nullptr;
  return nullptr;
}

Sys read_value(const Entry& e, uint64_t oldp, uint64_t oldlenp) {
  Value v = e.get();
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

// Values the guest sets for names this table does not know (hw.mempath, ...): kept so
// that a later read returns them.
struct Dyn { char name[96]; uint8_t val[256]; uint32_t len; bool set; };
constexpr int kDynBase = 0x2000;  // OIDs {kDynBase + index} for these
constexpr char kIfCountName[] = "net.link.generic.system.ifcount";
constexpr int kIfCountOid[] = {4, 18, 0, 1, 1};  // Darwin net/if_mib.h
constexpr int kLocationWaitOid = 0x1ff9;  // net.idroid.location.wait (futex wait, bypassing g_dyn)
constexpr int kLocationOid = 0x1ffd;      // net.idroid.location (bypassing g_dyn)
constexpr int kResolve4Oid = 0x1fff;  // net.idroid.resolve4 (bypassing g_dyn)
constexpr int kProcCpuType = 0x1ffe;  // sysctl.proc_cputype, optionally followed by a guest PID
constexpr char kProcCpuTypeName[] = "sysctl.proc_cputype";
constexpr char kResolve4Name[] = "net.idroid.resolve4";

Sys read_proc_cputype(int32_t target, uint64_t oldp, uint64_t oldlenp, uint64_t newp) {
  if (newp) return Sys::fail(d::EPERM_);
  if (target <= 0 || proc::task_of_pid(target) < 0) return Sys::fail(d::ESRCH_);
  if (identity::ios() && proc::cred().euid != 0 && target != proc::self_pid())
    return Sys::fail(d::ESRCH_);
  static const Entry cpu_type = {"sysctl.proc_cputype", {0}, [] { return i32(0x0100000c); }};
  return read_value(cpu_type, oldp, oldlenp);
}

constexpr int kDns4Oid = 0x1ffa;  // net.idroid.dns4 (bypassing g_dyn)
constexpr char kDns4Name[] = "net.idroid.dns4";
constexpr char kMotionName[] = "net.idroid.motion";
constexpr int kMotionOid = 0x1ffb;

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
  timeval timeout{0, 100000};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  ucred peer{};
  socklen_t size = sizeof peer;
  bool ok = connect(fd, reinterpret_cast<sockaddr*>(&addr), offsetof(sockaddr_un, sun_path) + 1 + len) == 0 &&
            getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0 && peer.uid == getuid() &&
            recv(fd, sample, sizeof sample, MSG_WAITALL) == sizeof sample;
  close(fd);
  if (!ok) return Sys::fail(d::EAGAIN_);
  return copy_out(a[2], sample, sizeof sample) ? Sys::ok() : Sys::fail(d::EFAULT_);
}

constexpr char kCellularName[] = "net.idroid.cellular";
constexpr int kCellularOid = 0x1ff8;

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
Dyn g_dyn[64];
int g_ndyn;

Dyn* dyn_find(const char* n, size_t len) {
  for (int i = 0; i < g_ndyn; ++i)
    if (strlen(g_dyn[i].name) == len && memcmp(g_dyn[i].name, n, len) == 0) return &g_dyn[i];
  return nullptr;
}

Sys dyn_read(const Dyn& dv, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return Sys::ok();
  uint64_t cap;
  if (!copy_in(&cap, oldlenp, 8)) return Sys::fail(d::EFAULT_);
  if (oldp) {
    if (cap < dv.len) return Sys::fail(d::ENOMEM_);
    if (dv.len && !copy_out(oldp, dv.val, dv.len)) return Sys::fail(d::EFAULT_);
  }
  uint64_t l = dv.len;
  if (!copy_out(oldlenp, &l, 8)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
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

// sysctl.name ({0, 1, oid...}) and sysctl.oidfmt ({0, 4, oid...}) of a variable ikernel
// has, written in pieces as XNU writes them (sysctl_reply.h write_pieces).
Sys oid_meta(int which, const int* oid, unsigned n, uint64_t oldp, uint64_t oldlenp) {
  const Entry* e = by_oid(oid, n);
  if (!e) return Sys::fail(d::ENOENT_);
  sysctl_detail::Piece pieces[2 * 12 + 1];  // CTL_MAXNAME (12) components, the dots, the NUL
  size_t count = 0;
  uint32_t kind = 0;
  if (which == 1) {
    // The dotted name, which sysctl(8) prints.
    count = sysctl_detail::name_pieces(e->name, pieces, sizeof pieces / sizeof *pieces);
    if (!count) return Sys::fail(d::ENOENT_);
  } else {
    // The kind (CTLFLAG_RD | the CTLTYPE of the value given), then the format and its
    // NUL, which sysctl(8) reads before the value.
    const Value v = e->get();
    uint32_t type = 5;  // CTLTYPE_OPAQUE
    const char* format = "";
    switch (v.type) {
      case T::kStr: type = 3; format = "A"; break;  // CTLTYPE_STRING
      case T::kI32: type = 2; format = "I"; break;  // CTLTYPE_INT
      case T::kI64: type = 4; format = "Q"; break;  // CTLTYPE_QUAD
      case T::kOpaque:
        if (!strcmp(e->name, "kern.boottime")) format = "S,timeval";
        if (!strcmp(e->name, "kern.clockrate")) format = "S,clockinfo";
        break;
    }
    kind = 0x80000000u | type;  // CTLFLAG_RD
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
  // XNU pads the path with NULs to a multiple of 8 bytes (none where its NUL ends one).
  const size_t at = 4 + ((strlen(data + 4) + 1 + 7) & ~size_t{7});
  memcpy(data + at, kept_args, args);
  int32_t argc = static_cast<int32_t>(kept);
  if (!args) {
    // None kept (a process that has not been through exec here): the path as argv[0].
    args = strlen(data + 4) + 1;
    memcpy(data + at, data + 4, args);
    argc = 1;
  }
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
    if (nl == sizeof(kIfCountName) - 1 && !memcmp(nm, kIfCountName, nl)) {
      return reply_oid(kIfCountOid, sizeof kIfCountOid);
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
    const Entry* e = by_name(nm, nl);
    ILOG(kTrap, "  name2oid %.*s", static_cast<int>(nl), nm);
    if (!e && nl < sizeof g_dyn[0].name && !other_platform(nm, nl)) {
      // Unknown: an OID that reads ENOENT until the guest writes a value.
      Dyn* dv = dyn_find(nm, nl);
      if (!dv && g_ndyn < 64) {
        dv = &g_dyn[g_ndyn++];
        memcpy(dv->name, nm, nl);
        dv->name[nl] = 0;
      }
      if (dv) {
        int oid = kDynBase + static_cast<int>(dv - g_dyn);
        ILOG(kMissing, "sysctl name2oid %.*s (unknown: settable)", static_cast<int>(nl), nm);
        return reply_oid(&oid, sizeof oid);
      }
    }
    if (!e) {
      ILOG(kMissing, "sysctl name2oid %.*s", static_cast<int>(nl), nm);
      return Sys::fail(d::ENOENT_);
    }
    if (e->oid[0]) return reply_oid(e->oid, (e->oid[3] ? 4 : 2) * sizeof(int));
    const int oid = kSyntheticBase + static_cast<int>(e - kEntries);
    return reply_oid(&oid, sizeof oid);
  }
  if (n >= 3 && name[0] == 0 && (name[1] == 1 || name[1] == 4))
    return oid_meta(name[1], name + 2, n - 2, a[2], a[3]);
  if (n == 1 && name[0] == kResolve4Oid) return resolve4(a);
  if (n == 1 && name[0] == kDns4Oid) return dns4(a);
  if ((n == 1 || n == 2) && name[0] == kProcCpuType)
    return read_proc_cputype(n == 2 ? name[1] : proc::self_pid(), a[2], a[3], a[4]);
  if (n == 1 && name[0] == kMotionOid) return motion_value(a);
  if (n == 1 && name[0] == kCellularOid) return cellular_value(a);
  if (n == 1 && name[0] == kLocationOid) return location_value(a, false, c.th);
  if (n == 1 && name[0] == kLocationWaitOid) return location_value(a, true, c.th);
  if (n == 1 && name[0] >= kDynBase && name[0] < kDynBase + g_ndyn) {
    Dyn& dv = g_dyn[name[0] - kDynBase];
    if (a[4]) {
      uint32_t dlen = static_cast<uint32_t>(a[5] < sizeof dv.val ? a[5] : sizeof dv.val);
      uint8_t tmp[sizeof dv.val];
      if (dlen && !copy_in(tmp, a[4], dlen)) return Sys::fail(d::EFAULT_);
      memcpy(dv.val, tmp, dlen);
      dv.len = dlen;
      dv.set = true;
      return Sys::ok();
    }
    if (!dv.set) return Sys::fail(d::ENOENT_);
    return dyn_read(dv, a[2], a[3]);
  }
  const Entry* e = by_oid(name, n);
  if (!e) {
    if (n == 3 && name[0] == 1 && name[1] == 49)  // KERN_PROCARGS2
      return kern_procargs2(name[2], a[2], a[3], a[4]);
    if (n >= 2 && name[0] == 4 && (name[1] == 17 || name[1] == 18))
      return net_mib(name, n, a[2], a[3]);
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
    return Sys::fail(d::ENOENT_);
  }
  if (e->rw) return e->rw(a);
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
  if (a[1] == sizeof(kIfCountName) - 1 && !memcmp(nm, kIfCountName, a[1]))
    return net_mib(kIfCountOid, 5, a[2], a[3]);
  if (a[1] == sizeof(kResolve4Name) - 1 && !memcmp(nm, kResolve4Name, a[1])) return resolve4(a);
  if (a[1] == sizeof(kDns4Name) - 1 && !memcmp(nm, kDns4Name, a[1])) return dns4(a);
  if (a[1] == sizeof(kProcCpuTypeName) - 1 && !memcmp(nm, kProcCpuTypeName, a[1]))
    return read_proc_cputype(proc::self_pid(), a[2], a[3], a[4]);
  if (a[1] == sizeof(kMotionName) - 1 && !memcmp(nm, kMotionName, a[1])) return motion_value(a);
  if (a[1] == sizeof(kCellularName) - 1 && !memcmp(nm, kCellularName, a[1])) return cellular_value(a);
  if (a[1] == sizeof(kLocationName) - 1 && !memcmp(nm, kLocationName, a[1]))
    return location_value(a, false, c.th);
  if (a[1] == sizeof(kLocationWaitName) - 1 && !memcmp(nm, kLocationWaitName, a[1]))
    return location_value(a, true, c.th);
  const Entry* e = by_name(nm, a[1]);
  if (!e) {
    if (other_platform(nm, a[1])) return Sys::fail(d::ENOENT_);
    Dyn* dv = dyn_find(nm, a[1]);
    if (a[4] && a[1] < sizeof g_dyn[0].name) {  // a write: remember it
      uint32_t dlen = static_cast<uint32_t>(a[5] < sizeof dv->val ? a[5] : sizeof dv->val);
      uint8_t tmp[sizeof dv->val];
      if (dlen && !copy_in(tmp, a[4], dlen)) return Sys::fail(d::EFAULT_);
      if (!dv && g_ndyn < 64) {
        dv = &g_dyn[g_ndyn++];
        memcpy(dv->name, nm, a[1]);
        dv->name[a[1]] = 0;
      }
      if (dv) {
        memcpy(dv->val, tmp, dlen);
        dv->len = dlen;
        dv->set = true;
      }
      ILOG(kMissing, "sysctlbyname %.*s set (kept)", static_cast<int>(a[1]), nm);
      return Sys::ok();
    }
    if (dv && dv->set) return dyn_read(*dv, a[2], a[3]);
    ILOG(kMissing, "sysctlbyname %.*s", static_cast<int>(a[1]), nm);
    return Sys::fail(d::ENOENT_);
  }
  if (e->rw) return e->rw(a);
  if (a[4]) return Sys::ok();
  return read_value(*e, a[2], a[3]);
}

void init_boot_session_uuid() {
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
