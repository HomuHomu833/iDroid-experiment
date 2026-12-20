// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// PF_SYSTEM sockets as every guest process sees them, for net.systm.kctl.* and
// net.systm.kevt.* (XNU bsd/kern/kern_control.c, kern_event.c): the kernel controls and
// which open sockets are control or event sockets, by socket inode. Whether a socket is
// still open is not kept here: the lists find the live ones in the guest processes'
// descriptor tables.
#include <sys/stat.h>

#include <cstdint>
#include <cstring>

#include "shm.h"

namespace idroid::systm {

enum Kind : uint32_t { kFree = 0, kControl = 1, kEvent = 2 };
struct Control {
  uint32_t id, flags, sendsize, recvsize;
  char name[96];  // MAX_KCTL_NAME
};
struct Pcb {
  uint64_t ino;
  uint32_t kind, id, unit;              // a control socket: its control and unit
  uint32_t vendor, kev_class, subclass;  // an event socket: its filter
};
inline constexpr uint32_t kMaxControls = 128, kMaxPcbs = 512;
struct Table {
  shm::Lock lock;
  uint32_t ncontrols;
  Control controls[kMaxControls];
  Pcb pcbs[kMaxPcbs];
  uint64_t kctl_gen, kevt_gen, connections;
};
inline Table* table;

// The statistics control, registered first: XNU bsd/net/ntstat.c (flags
// CTL_FLAG_REG_EXTENDED | CTL_FLAG_REG_CRIT, 2048 and 8192 byte buffers).
inline constexpr uint32_t kNstatId = 1;
inline constexpr char kNstatName[] = "com.apple.network.statistics";

// Defined in bsd_proc.cpp: frees the entries no guest process has open any more.
void sweep();

inline uint64_t inode(int fd) {
  struct stat st{};
  return fstat(fd, &st) ? 0 : st.st_ino;
}

inline uint32_t register_locked(const char* name, uint32_t flags, uint32_t sendsize, uint32_t recvsize) {
  if (table->ncontrols == kMaxControls) return 0;
  Control& c = table->controls[table->ncontrols++];
  c = Control{table->ncontrols, flags, sendsize, recvsize, {}};  // XNU: the next free id
  strncpy(c.name, name, sizeof c.name - 1);
  ++table->kctl_gen;
  return c.id;
}

inline void init() {
  table = shm::make<Table>();
  register_locked(kNstatName, 0x18, 2048, 8192);
}

// CTLIOCGINFO: the control's id, or 0 if there is no room for another.
// shortcut: every name looked up is registered as an inert control (CTL_SENDSIZE 2048,
// CTL_RECVSIZE 8192), where XNU answers ENOENT for a control no kext registered; a list
// of the firmware kernel's controls would let the others fail as they do there.
inline uint32_t control_id(const char* name) {
  if (!table) return !strncmp(name, kNstatName, 96) ? kNstatId : kNstatId + 1;
  shm::Hold hold(table->lock);
  for (uint32_t i = 0; i < table->ncontrols; ++i)
    if (!strncmp(table->controls[i].name, name, 96)) return table->controls[i].id;
  return register_locked(name, 0, 2048, 8192);
}

inline Pcb* find_locked(uint64_t ino) {
  for (Pcb& p : table->pcbs)
    if (p.kind && p.ino == ino) return &p;
  return nullptr;
}

inline Pcb* add_locked(uint64_t ino) {
  for (Pcb& p : table->pcbs)
    if (!p.kind) return &(p = Pcb{ino, kFree, 0, 0, 0, 0, 0});
  return nullptr;
}

// Records `fd` under `kind`, sweeping out closed sockets once if the table is full.
template <typename F>
void record(int fd, F fill) {
  if (!table) return;
  const uint64_t ino = inode(fd);
  if (!ino) return;
  for (int pass = 0; pass < 2; ++pass) {
    {
      shm::Hold hold(table->lock);
      Pcb* p = find_locked(ino);
      if (!p) p = add_locked(ino);
      if (p) { fill(*p); return; }
    }
    if (!pass) sweep();
  }
}

// socket(PF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT): XNU kev_attach sets a vendor filter that
// matches no event until SIOCSKEVFILT.
inline void event_opened(int fd) {
  record(fd, [](Pcb& p) {
    p.kind = kEvent;
    p.vendor = 0xffffffffu;
    ++table->kevt_gen;
  });
}

// SIOCSKEVFILT on a known event socket.
inline void event_filter(int fd, uint32_t vendor, uint32_t kev_class, uint32_t subclass) {
  if (!table) return;
  const uint64_t ino = inode(fd);
  shm::Hold hold(table->lock);
  if (Pcb* p = find_locked(ino); p && p->kind == kEvent) {
    p->vendor = vendor;
    p->kev_class = kev_class;
    p->subclass = subclass;
  }
}

// SIOCGKEVFILT: false if `fd` is not a known event socket.
inline bool event_filter_of(int fd, uint32_t out[3]) {
  if (!table) return false;
  const uint64_t ino = inode(fd);
  shm::Hold hold(table->lock);
  const Pcb* p = find_locked(ino);
  if (!p || p->kind != kEvent) return false;
  out[0] = p->vendor;
  out[1] = p->kev_class;
  out[2] = p->subclass;
  return true;
}

// connect() to control `id`: unit 0 takes the lowest unit not in use (XNU ctl_setup_kctl).
// shortcut: units of sockets closed since the last sweep still count as in use, so an
// automatic unit can be higher than XNU's; sweep first if a daemon ever depends on it.
inline void control_connected(int fd, uint32_t id, uint32_t unit) {
  record(fd, [&](Pcb& p) {
    if (p.kind == kControl) return;  // already connected: XNU sets a socket up once
    if (!unit) {
      unit = 1;
      for (bool taken = true; taken; ) {
        taken = false;
        for (const Pcb& q : table->pcbs)
          if (q.kind == kControl && q.id == id && q.unit == unit) { taken = true; ++unit; break; }
      }
    }
    p.kind = kControl;
    p.id = id;
    p.unit = unit;
    ++table->kctl_gen;
    ++table->connections;
  });
}

}  // namespace idroid::systm
