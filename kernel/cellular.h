// SPDX-License-Identifier: GPL-3.0-or-later

// The Android phone's SIM cards, sent by the app (CellularLink.java) over the battery link
// (hostlink.h) as 'IDCL' records. ikernel keeps the latest one in the shared arena, and
// idroid-cellular (guest/cellular) reads it with sysctl("net.idroid.cellular") to show it in
// iOS's status bar. Nothing that identifies a SIM card or its user is in it.
#pragma once
#include <cstdint>

namespace idroid::cellular {

inline constexpr uint32_t kMagic = 0x4c434449;  // 'IDCL'

// A SIM card as iOS's status bar shows it: `status` and `type` are the values of iOS's
// STStatusBarDataCellularEntry (CellularMapping.java makes them from Android's).
struct Sim {
  uint8_t status;    // 0: no SIM card, 2: no service, 5: in service
  uint8_t bars;      // 0 to 4
  uint8_t type;      // the network's name: 0 none, 4 3G, 5 4G, 6 LTE, 10 5G, 11 5G+, ...
  char carrier[61];  // UTF-8, NUL-terminated
};

struct Report {
  Sim sims[2];
};
static_assert(sizeof(Report) == 128);

// Makes the shared state: once, before the first fork.
void init();

// Keeps a report from the battery link's thread and wakes the reader. Drops an invalid one.
void report(const Report& r);

// Waits until there is a report other than number `seen` (0: any); false when there is none
// after `timeout_ms`, or when a signal ends the wait.
bool wait(uint32_t seen, int timeout_ms, Report* out, uint32_t* generation);

}  // namespace idroid::cellular
