// SPDX-License-Identifier: GPL-3.0-or-later

// The panel link's input reader, from MapleDroid-Next 40ae255 (bywanfeng, cherry-picked from
// c439f53). One reader per connection: take whatever is already queued, but never wait for
// another packet once this one is complete. A timestamp, a touch and a sensor sample written
// together used to take three recv calls; now one read delivers all of them.
#pragma once
#include <cerrno>
#include <cstdint>
#include <cstring>

namespace idroid::hostlink {

constexpr uint32_t kDeviceMotionMagic = 0x4d444449;   // 'IDDM'
constexpr uint32_t kCompassMotionMagic = 0x4d434449;  // 'IDCM'
constexpr uint32_t kKeyboardMagic = 0x424b4449;      // 'IDKB'
constexpr uint32_t kGamepadMagic = 0x50474449;       // 'IDGP'
constexpr uint32_t kGamepadDeviceMagic = 0x44474449; // 'IDGD'
constexpr uint32_t kMouseDeviceMagic = 0x444d4449;   // 'IDMD'
constexpr uint32_t kMouseMagic = 0x524d4449;         // 'IDMR'
constexpr uint32_t kPadTouchMagic = 0x54474449;      // 'IDGT'
// An external device's record: the 20-byte header, then DeviceInfo's uuid and name.
constexpr size_t kDeviceRecordSize = 20 + 40 + 128;

// Every record is 20 bytes but these.
constexpr size_t record_size(uint32_t magic) {
  switch (magic) {
    case kCompassMotionMagic: return 80;  // magic + 18 floats + cal_flags
    case kDeviceMotionMagic: return 48;   // magic + 10 floats + padding
    case kMouseMagic:
    case kGamepadMagic: return 32;
    case kPadTouchMagic: return 24;
    case kKeyboardMagic:
    case kMouseDeviceMagic:
    case kGamepadDeviceMagic: return kDeviceRecordSize;
    default: return 20;
  }
}

// A magic as the links' records have them: 'I', then three of A-Z and 0-9. A record with
// such a magic that this ikernel does not know is one a newer client sends: it is passed
// over, as 20 bytes, and the connection stays (docs/contracts/links.md, L10). Anything else
// is not a record, and ends the connection as before.
constexpr bool link_magic(uint32_t magic) {
  if ((magic & 0xff) != 'I') return false;
  for (int shift = 8; shift < 32; shift += 8) {
    const uint32_t c = (magic >> shift) & 0xff;
    if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
  }
  return true;
}
constexpr uint32_t magic_of(const char (&tag)[5]) {
  return static_cast<uint32_t>(tag[0]) | static_cast<uint32_t>(tag[1]) << 8 | static_cast<uint32_t>(tag[2]) << 16 |
         static_cast<uint32_t>(tag[3]) << 24;
}
static_assert(magic_of("IDDM") == kDeviceMotionMagic);
static_assert(link_magic(magic_of("IDDM")) && link_magic(magic_of("IDX0")) && link_magic(magic_of("IXLO")));
static_assert(!link_magic(0) && !link_magic(0xffffffff));
static_assert(!link_magic(magic_of("IDdm")) && !link_magic(magic_of("XDDM")) && !link_magic(magic_of("IDD ")));

// One reader per connection. Take whatever is already queued, but never
// wait for another packet once this one is complete. See hostlink.h.
class PanelReader {
 public:
  template <typename Read>
  const uint8_t* next(Read read) {
    for (;;) {
      if (end_ - start_ >= 20) {
        const uint8_t* packet = data_ + start_;
        uint32_t magic;
        memcpy(&magic, packet, sizeof magic);
        const size_t size = record_size(magic);
        if (end_ - start_ >= size) {
          start_ += size;
          return packet;
        }
      }
      if (start_) {
        end_ -= start_;
        if (end_) memmove(data_, data_ + start_, end_);
        start_ = 0;
      }
      auto n = read(data_ + end_, sizeof data_ - end_);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) return nullptr;
      end_ += static_cast<size_t>(n);
    }
  }

 private:
  uint8_t data_[512];
  size_t start_ = 0, end_ = 0;
};

}  // namespace idroid::hostlink
