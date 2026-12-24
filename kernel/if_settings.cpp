// SPDX-License-Identifier: GPL-3.0-or-later

// The settings of an interface as XNU keeps them (bsd/net/if.c ifioctl, ifioctl_ifreq and the
// functions they call). Numbers and layouts are of bsd/sys/sockio.h, sockio_private.h and
// bsd/net/if_private.h; a struct ifreq is the name and 16 bytes.
#include "if_settings.h"

#include <algorithm>
#include <cstring>

#include "darwin.h"
#include "proc.h"
#include "shm.h"
#include "wifi.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::netif {
namespace {
namespace d = idroid::darwin;
using trap::Sys;

constexpr int kUp = 1, kRunning = 0x40;
constexpr int kCantChange = 0x8e52;  // IFF_CANTCHANGE

// Link events (XNU bsd/net/net_kev.h KEV_DL_*)
enum { kSetFlags = 1, kSetMetric = 2, kSetMtu = 3, kQualityChanged = 20, kQosModeChanged = 29 };

struct Settings {
  int32_t metric, mtu;  // 0: the interface's own
  uint32_t eflags, xflags, qos_mode, l4s_mode, throttle;
  int32_t log_level;
  uint32_t log_flags;
  uint16_t flags;
  bool flags_set, down;
  uint8_t state_valid;  // IF_INTERFACE_STATE_*_VALID
  int8_t quality;
  uint8_t unavailable;
  uint32_t description_len;
  uint8_t description[128];
  uint8_t signature_len[2], signature[2][20];  // IPv4's, IPv6's
  struct Prefix { uint8_t addr[16]; uint32_t len; } nat64[4];
};
struct Shared {
  shm::Lock lock;
  Settings of[2];
};
Shared* g_shared;

Settings& settings(bool lo) { return g_shared->of[lo ? 0 : 1]; }
bool root() { return proc::cred().euid == 0; }

// An on/off setting: the request that reads it, the one that sets it, its flag.
// shortcut: PRIV_NET_INTERFACE_CONTROL is root alone; a Sandbox profile can grant it too.
constexpr uint32_t kIowr = 0xc0206900, kIow = 0x80206900;
struct Toggle {
  uint32_t get, set, flag;
  bool extended;  // an IFXF_ flag
  bool byte = false;
  bool anyone = false;
};
constexpr Toggle kToggles[] = {
    {0, kIowr | 161, kExpensive, false},  // SIOCSIFEXPENSIVE, whose answer has the host's too
    {kIowr | 162, kIowr | 163, 0x800000, false},  // SIOCSIF2KCL
    {kIowr | 183, kIowr | 181, 0x40000000, false},  // SIOCSQOSMARKINGENABLED
    {kIowr | 207, kIowr | 208, kNoAckPriority, false},  // SIOCSIFNOACKPRIO
    {kIowr | 222, kIowr | 221, 0x20000000, false, true},  // SIOCSIFDIRECTLINK
    {kIowr | 204, kIowr | 205, kConstrained, true},  // SIOCSIFCONSTRAINED
    {kIowr | 218, kIowr | 219, kUltraConstrained, true},  // SIOCSIFULTRACONSTRAINED
    {kIowr | 216, kIowr | 215, 0x2000, true},  // SIOCSIFNOTRAFFICSHAPING
    {0, kIowr | 223, 0x10000, true, true},  // SIOCSIFISVPN
    {0, kIow | 227, 0x100000, true, true},  // SIOCSIFISCOMPANIONLINK
    {kIowr | 95, kIow | 95, 0x2000000, true},  // SIOCSPOINTOPOINTMDNS
    {kIowr | 96, kIow | 96, 0x4000000, true},  // SIOCSINBANDWAKEPKT
    {kIowr | 97, kIow | 97, kLowPowerWake, true},  // SIOCSLOWPOWERWAKE
    {kIowr | 226, kIow | 226, 0x80000, true},  // SIOCSIFCONGESTEDLINK
    {kIowr | 202, kIowr | 203, kMpkLog, true, false, true},  // SIOCSIFMPKLOG
};

// XNU's ifnet_lqm_normalize: the threshold a metric is under.
int8_t threshold(int metric) {
  if (metric == -2) return -2;
  if (metric <= 0) return -1;
  return metric <= 10 ? 10 : metric <= 20 ? 20 : metric <= 50 ? 50 : 100;
}
bool quality_valid(int metric) { return metric >= -2 && metric <= 100; }

bool set_quality(Settings& s, int metric) {  // whether it changed
  const int8_t now = threshold(metric);
  if ((s.state_valid & 2) && s.quality == now) return false;
  s.state_valid |= 2;
  s.quality = now;
  return true;
}
}  // namespace

void init() { g_shared = new (shm::alloc(sizeof(Shared))) Shared(); }

int flags(bool lo, int host) {
  const Settings& s = settings(lo);
  int now = s.flags_set ? (host & (kCantChange | kUp)) | s.flags : host;
  if (s.down) now &= lo ? ~kUp : ~(kUp | kRunning);
  return now;
}

// shortcut: an interface that is down only says so, as its traffic is the host's; refuse sends
// and close its sockets when a program relies on it.
Sys set_flags(bool lo, int host, uint16_t want) {
  if (!root()) return Sys::fail(d::EPERM_);
  {
    shm::Hold hold(g_shared->lock);
    Settings& s = settings(lo);
    s.flags = static_cast<uint16_t>(want & ~(kCantChange | kUp));
    s.flags_set = true;
    // Flags read while the host has no network say nothing of what the guest wants.
    s.down = (host & kUp) && !(want & kUp);
  }
  wifi::post_link_event(lo, kSetFlags);
  return Sys::ok();
}

int32_t metric(bool lo) { return settings(lo).metric; }

int32_t mtu(bool lo) {
  const int32_t set = settings(lo).mtu;
  return set ? set : lo ? 16384 : 1500;
}
uint32_t eflags(bool lo) { return settings(lo).eflags; }
uint32_t xflags(bool lo) { return settings(lo).xflags; }
bool link_quality(bool lo, int8_t* metric) {
  *metric = settings(lo).quality;
  return settings(lo).state_valid & 2;
}

bool global_request(uint32_t cmd, uint64_t arg, Sys* out) {
  switch (cmd) {
    case 0xc0106981u: {  // SIOCIFGCLONERS64: total, the list's room, the list
      // shortcut: no interface can be made here, so there are no cloners (XNU has bridge, vlan,
      // feth and more); add them with the first kind that works.
      struct { int32_t total, count; uint64_t list; } want;
      if (!trap::copy_in(&want, arg, sizeof want)) { *out = Sys::fail(d::EFAULT_); return true; }
      if (want.list && want.count < 0) { *out = Sys::fail(d::EINVAL_); return true; }
      want.total = 0;
      *out = trap::copy_out(arg, &want, sizeof want) ? Sys::ok() : Sys::fail(d::EFAULT_);
      return true;
    }
    case kIowr | 120:  // SIOCIFCREATE
    case kIowr | 122:  // SIOCIFCREATE2
    case kIow | 121:   // SIOCIFDESTROY: a name of no cloner
      *out = Sys::fail(root() ? d::EINVAL_ : d::EPERM_);
      return true;
    case 0xc01069b2u: {  // SIOCSIFORDER (if_order): only NECP would use the order
      struct { uint32_t count, reserved; uint64_t list; } want;
      if (!trap::copy_in(&want, arg, sizeof want)) { *out = Sys::fail(d::EFAULT_); return true; }
      constexpr uint32_t kLast = 4;  // if_index: en0's
      uint32_t order[kLast];
      if (!root()) *out = Sys::fail(d::EPERM_);
      else if (want.count > kLast || (want.count && !want.list)) *out = Sys::fail(d::EINVAL_);
      else if (!trap::copy_in(order, want.list, want.count * sizeof *order)) *out = Sys::fail(d::EFAULT_);
      else {
        *out = Sys::ok();
        for (uint32_t i = 0; i < want.count; ++i)
          if (!order[i] || order[i] > kLast || std::find(order, order + i, order[i]) != order + i)
            *out = Sys::fail(d::EINVAL_);
      }
      return true;
    }
    case 0xc01069b3u:  // SIOCGIFORDER: a development kernel's
      *out = Sys::fail(d::EOPNOTSUPP_);
      return true;
    default: return false;
  }
}

bool request(uint32_t cmd, uint64_t arg, bool lo, Sys* out) {
  union {
    uint8_t bytes[148];
    struct { char name[16]; int32_t value; uint32_t more[3]; } ifr;
    struct { char name[16]; uint32_t len; uint8_t text[128]; } desc;
    struct { char name[16]; uint8_t family, len; uint16_t flags; uint8_t data[20]; } signature;
    struct { char name[16]; Settings::Prefix prefix[4]; } nat64;
  } r;
  const uint32_t size = (cmd >> 16) & 0x1fff;
  if (size < 20 || size > sizeof r) return false;
  if (!trap::copy_in(&r, arg, size)) { *out = Sys::fail(d::EFAULT_); return true; }
  auto fail = [&](int error) { *out = Sys::fail(error); return true; };
  auto done = [&] { *out = Sys::ok(); return true; };
  auto answer = [&](const auto& v) {
    *out = trap::copy_out(arg + 16, &v, sizeof v) ? Sys::ok() : Sys::fail(d::EFAULT_);
    return true;
  };
  const int32_t value = r.ifr.value;
  Settings& s = settings(lo);

  for (const Toggle& t : kToggles) {
    if (cmd != t.set && (cmd != t.get || !t.get)) continue;
    if (cmd == t.set && !t.anyone && !root()) return fail(d::EPERM_);
    shm::Hold hold(g_shared->lock);
    uint32_t& word = t.extended ? s.xflags : s.eflags;
    if (cmd == t.set) {
      word = (t.byte ? r.bytes[16] != 0 : value != 0) ? word | t.flag : word & ~t.flag;
      return done();
    }
    if (t.byte) return answer(static_cast<uint8_t>((word & t.flag) != 0));
    return answer(int32_t{(word & t.flag) != 0});
  }

  int event = 0;
  int32_t event_value = 0;
  const bool own = [&] {
    // An error of the setter comes after EPERM, except where XNU has no such setter in release.
    auto setter = [&](auto&& set) {
      if (!root()) return fail(d::EPERM_);
      shm::Hold hold(g_shared->lock);
      return set();
    };
    switch (cmd) {
      case kIowr | 23: return answer(s.metric);  // SIOCGIFMETRIC
      case kIow | 24:  // SIOCSIFMETRIC
        return setter([&] { s.metric = value; event = kSetMetric; return done(); });
      case kIow | 52:  // SIOCSIFMTU: IF_MINMTU to IF_MAXMTU, and en0's driver takes no jumbo frame
        return setter([&] {
          if (value < 72 || value > (lo ? 65535 : 1500)) return fail(d::EINVAL_);
          s.mtu = value;
          event = kSetMtu;
          return done();
        });
      case kIow | 90:  // SIOCSIFCAP: there are none to set
        return setter([&] { return fail(value ? d::EINVAL_ : d::EOPNOTSUPP_); });
      case kIowr | 141:  // SIOCSETROUTERMODE
        return setter([&] {
          if (lo) return fail(d::ENODEV_);
          if (value != 0 && value != 1) return fail(d::EINVAL_);
          s.eflags = value ? s.eflags | kIpv4Router : s.eflags & ~kIpv4Router;
          return done();
        });
      case kIowr | 209: return answer(int32_t{(s.eflags & kIpv4Router) != 0});  // SIOCGETROUTERMODE
      case kIowr | 142: return answer(uint64_t{s.eflags});  // SIOCGIFEFLAGS
      case kIowr | 206: return answer(uint64_t{s.xflags});  // SIOCGIFXFLAGS
      case 0xc094698fu:  // SIOCSIFDESC
        return setter([&] {
          if (r.desc.len > sizeof s.description) return fail(d::EINVAL_);
          memset(s.description, 0, sizeof s.description);
          memcpy(s.description, r.desc.text, s.description_len = r.desc.len);
          return done();
        });
      case 0xc0946990u: {  // SIOCGIFDESC
        shm::Hold hold(g_shared->lock);
        r.desc.len = s.description_len;
        memcpy(r.desc.text, s.description, sizeof s.description);
        *out = trap::copy_out(arg, &r, size) ? Sys::ok() : Sys::fail(d::EFAULT_);
        return true;
      }
      // Only an interface with a start routine can hold its packets back: not lo0.
      case kIowr | 139:  // SIOCSIFOPPORTUNISTIC: flags, how many sockets are held back
      case 0xc0146994u:  // SIOCSIFTHROTTLE
        return setter([&] {
          const bool old = cmd != 0xc0146994u;
          if (old && value != 0 && value != 1) return fail(d::EINVAL_);
          if (lo) return fail(d::ENXIO_);
          if (value != 0 && value != 1) return fail(d::EINVAL_);
          s.throttle = static_cast<uint32_t>(value);
          return old ? answer(uint64_t{s.throttle}) : done();
        });
      case kIowr | 140:  // SIOCGIFOPPORTUNISTIC
        return lo ? fail(d::ENXIO_) : answer(uint64_t{s.throttle});
      case 0xc0146995u:  // SIOCGIFTHROTTLE
        return lo ? fail(d::ENXIO_) : answer(s.throttle);
      case kIowr | 155:  // SIOCSIFLOG: level, flags
        return setter([&] {
          const uint32_t layers = r.ifr.more[0] & 0x11010001;  // IFNET_LOGF_MASK
          if (value < 0 || value > 7 || !layers) return fail(d::EINVAL_);
          const uint32_t link = (layers | s.log_flags) & 1;  // no driver here logs
          s.log_level = link ? value : 0;
          s.log_flags = s.log_level ? s.log_flags | link : 0;
          return done();
        });
      case kIowr | 156: {  // SIOCGIFLOG: level, flags, category, subcategory
        const uint32_t log[4] = {static_cast<uint32_t>(s.log_level), s.log_flags, 0, 0};
        return answer(log);
      }
      case kIowr | 171:  // SIOCSIFPROBECONNECTIVITY
        return setter([&] {
          if (value != 0 && value != 1) return fail(d::EINVAL_);
          s.eflags = value ? s.eflags | 8 : s.eflags & ~8u;  // IFEF_PROBE_CONNECTIVITY
          return done();
        });
      case kIowr | 172:  // SIOCGIFPROBECONNECTIVITY
        return root() ? answer(int32_t{(s.eflags & 8) != 0}) : fail(d::EPERM_);
      case kIowr | 180:  // SIOCSQOSMARKINGMODE: none, Fastlane, RFC 4594
        return setter([&] {
          if (value < 0 || value > 2) return fail(d::EINVAL_);
          if (s.qos_mode != static_cast<uint32_t>(value)) event = kQosModeChanged;
          s.qos_mode = static_cast<uint32_t>(value);
          return done();
        });
      case kIowr | 182: return answer(s.qos_mode);  // SIOCGQOSMARKINGMODE
      case kIowr | 184:  // SIOCSIFTIMESTAMPENABLE
      case kIowr | 185:  // SIOCSIFTIMESTAMPDISABLE
        return setter([&] {
          s.xflags = cmd == (kIowr | 184) ? s.xflags | 2 : s.xflags & ~2u;  // IFXF_TIMESTAMP_ENABLED
          return done();
        });
      case kIowr | 186: return answer(int32_t{(s.xflags & 2) != 0});  // SIOCGIFTIMESTAMPENABLED
      case kIowr | 191:  // SIOCSIFLOWINTERNET: up 1, down 2, as IFXF_LOW_INTERNET_UL and _DL
        return setter([&] { s.xflags = (s.xflags & ~0x30u) | (value & 3) << 4; return done(); });
      case kIowr | 192: return answer(int32_t{static_cast<int32_t>(s.xflags >> 4 & 3)});  // SIOCGIFLOWINTERNET
      case kIow | 228:  // SIOCSIFL4S: default, on, off
        return setter([&] {
          if (r.bytes[16] > 2) return fail(d::EINVAL_);
          s.l4s_mode = r.bytes[16];
          return done();
        });
      case kIowr | 228: return answer(s.l4s_mode);  // SIOCGIFL4S
      case kIowr | 212:  // SIOCSIFESTTHROUGHPUT
      case kIowr | 213:  // SIOCSIFRADIODETAILS: told to NECP's clients alone
        return setter(done);
      case kIowr | 214:  // SIOCSIFLINKQUALITYMETRIC
        return setter([&] {
          if (!quality_valid(value)) return fail(d::EINVAL_);
          if (set_quality(s, value)) event = kQualityChanged, event_value = s.quality;
          return done();
        });
      case kIowr | 169:  // SIOCSIFINTERFACESTATE: what is valid, RRC, link quality, availability
        return setter([&] {
          const uint8_t valid = r.bytes[16];
          const int8_t quality = static_cast<int8_t>(r.bytes[18]);
          if (valid & 1) return fail(d::ENOTSUP_);  // cellular's
          if ((valid & 2) && !quality_valid(quality)) return fail(d::EINVAL_);
          if ((valid & 2) && set_quality(s, quality)) event = kQualityChanged, event_value = s.quality;
          if (valid & 4) s.state_valid |= 4, s.unavailable = r.bytes[19];
          return done();
        });
      case kIowr | 170: {  // SIOCGIFINTERFACESTATE: the host tells en0's quality
        if (!s.state_valid) return false;
        const uint8_t state[4] = {s.state_valid, 0, static_cast<uint8_t>(s.quality), s.unavailable};
        return answer(state);
      }
      case 0xc03169d2u:  // SIOCSIFNETWORKID: the name, a length, 32 bytes nothing can read back
        return setter([&] { return r.bytes[16] > 32 ? fail(d::EINVAL_) : done(); });
      case 0xc02869aeu:  // SIOCSIFNETSIGNATURE
        return setter([&] {
          const auto& want = r.signature;
          if (want.len > sizeof want.data || (want.family != 2 && want.family != 30)) return fail(d::EINVAL_);
          const int six = want.family == 30;
          memcpy(s.signature[six], want.data, s.signature_len[six] = want.len);
          return done();
        });
      case 0xc02869afu: {  // SIOCGIFNETSIGNATURE
        if (r.signature.family != 2 && r.signature.family != 30) return fail(d::EINVAL_);
        shm::Hold hold(g_shared->lock);
        const int six = r.signature.family == 30;
        if (!(r.signature.len = s.signature_len[six])) return fail(d::ENOENT_);
        memcpy(r.signature.data, s.signature[six], r.signature.len);
        *out = trap::copy_out(arg, &r, size) ? Sys::ok() : Sys::fail(d::EFAULT_);
        return true;
      }
      case 0xc06069c2u:  // SIOCSIFNAT64PREFIX: four, their lengths in bytes
        return setter([&] {
          for (int i = 0; i < 4; ++i) {
            const Settings::Prefix& want = r.nat64.prefix[i];
            if (!want.len) { s.nat64[i] = {}; continue; }
            // Of 32 to 64 bits or 96, and of no single link (IN6_IS_SCOPE_EMBED)
            const uint8_t* a = want.addr;
            const bool link_local = (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) ||
                                    (a[0] == 0xff && ((a[1] & 15) == 1 || (a[1] & 15) == 2));
            if (((want.len < 4 || want.len > 8) && want.len != 12) || link_local) return fail(d::EINVAL_);
            s.nat64[i] = want;
          }
          return done();
        });
      case 0xc06069c1u: {  // SIOCGIFNAT64PREFIX
        shm::Hold hold(g_shared->lock);
        if (std::none_of(s.nat64, s.nat64 + 4, [](const auto& p) { return p.len != 0; })) return fail(d::ENOENT_);
        return answer(s.nat64);
      }
      // Entitled programs' alone, root or not.
      case kIowr | 92:  // SIOCSIFMANAGEMENT
      case kIow | 224: {  // SIOCSIFDELAYWAKEPKTEVENT
        const bool management = cmd == (kIowr | 92);
        char allowed[8];
        if (!trap::entitlement(g_exe_path, management ? "com.apple.private.network.management.control"
                                                      : "com.apple.private.network.wake_pkt.control",
                               allowed, sizeof allowed))
          return fail(d::EPERM_);
        shm::Hold hold(g_shared->lock);
        const uint32_t flag = management ? 0x4000 : 0x20000;  // IFXF_MANAGEMENT, IFXF_DELAYWAKEPKTEVENT
        s.xflags = value ? s.xflags | flag : s.xflags & ~flag;
        return done();
      }
      case kIowr | 224: return answer(int32_t{(s.xflags & 0x20000) != 0});  // SIOCGIFDELAYWAKEPKTEVENT
      // A development kernel's (DEBUG || DEVELOPMENT), refused before any privilege is asked for.
      case kIow | 177:  // SIOCSECNMODE
      case kIow | 225:  // SIOCSIFDISABLEINPUT
        return fail(d::EINVAL_);
      case kIowr | 187:  // SIOCSIFDISABLEOUTPUT
      case kIowr | 200:  // SIOCSIFLOWPOWER
      case kIowr | 211:  // SIOCSIFMARKWAKEPKT
      case kIowr | 220:  // SIOCSIFPEEREGRESSFUNCTIONALTYPE: not of the requests ifioctl passes on
        return fail(d::EOPNOTSUPP_);
      default: return false;
    }
  }();
  if (event) wifi::post_link_event(lo, static_cast<uint32_t>(event), event == kQualityChanged ? &event_value : nullptr);
  return own;
}

}  // namespace idroid::netif
