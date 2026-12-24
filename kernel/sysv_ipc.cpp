// SPDX-License-Identifier: GPL-3.0-or-later

// Behavior: XNU bsd/kern/sysv_{shm,msg,ipc}.c. Numbers and layouts: bsd/sys/{ipc,shm,shm_internal,
// msg,ipcs,sem_internal}.h.
#include "sysv_ipc.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <ctime>

#include "darwin.h"
#include "memobj.h"
#include "path.h"
#include "proc.h"
#include "shm.h"
#include "signals.h"
#include "sysctl_reply.h"
#include "sysv_sem.h"
#include "vm.h"
#include "gen/trap_names.inc"

namespace idroid::sysv_ipc {
namespace {
namespace d = darwin;
using trap::Sys;

constexpr int kCreate = 01000, kExclusive = 02000, kNowait = 04000, kNoError = 010000;
constexpr int kRemove = 0, kSet = 1, kStat = 2;                      // IPC_RMID, IPC_SET, IPC_STAT
constexpr int kRead = 0400, kWrite = 0200, kModify = 010000;         // IPC_R, IPC_W, IPC_M
constexpr int kShmReadOnly = 010000, kShmRound = 020000;             // SHM_RDONLY, SHM_RND
constexpr int kEidrm = 90, kEnomsg = 91;                             // bsd/sys/errno.h
// Above a segment's or queue's permission bits, where a guest can see them.
constexpr uint16_t kSegRemoved = 0x400, kSegAllocated = 0x800, kQueueLocked = 01000;

#pragma pack(push, 4)
struct Perm {  // struct ipc_perm
  uint32_t uid, gid, creator, group;
  uint16_t mode, seq;
  int32_t key;
};
struct Segment {  // struct shmid_ds
  Perm perm;
  uint64_t size;
  int32_t last_pid, creator_pid;
  int16_t attached;
  int64_t attach_time, detach_time, change_time;
  uint64_t internal;
};
struct Queue {  // struct msqid_ds
  Perm perm;
  int32_t reserved[2];
  uint64_t bytes, count, max_bytes;  // no max_bytes: no queue
  int32_t send_pid, receive_pid;
  int64_t send_time;
  int32_t pad1;
  int64_t receive_time;
  int32_t pad2;
  int64_t change_time;
  int32_t pad3[5];
};
#pragma pack(pop)
static_assert(sizeof(Segment) == 76 && offsetof(Segment, attach_time) == 44);
static_assert(sizeof(Queue) == 116 && offsetof(Queue, change_time) == 88);

// struct msginfo: MSGMAX, MSGMNI, MSGMNB, MSGTQL, MSGSSZ, MSGSEG.
constexpr int32_t kMsgInfo[6] = {16384, 40, 2048, 40, 8, 2048};
constexpr int kQueues = 40, kMessages = 40, kParts = 2048;
constexpr uint64_t kQueueBytes = 2048, kPartBytes = 8;

struct Message {
  int64_t type;
  uint64_t order;  // of all messages sent
  uint32_t size;
  int32_t queue;  // its place among queues, plus one; 0: a free message
  uint8_t data[kQueueBytes];
};
struct Attachment {
  int32_t pid, slot;
  uint64_t address, size;
};

// shortcut: at most kSegments segments and kAttachments attachments whatever kern.sysv.shmmni and
// shmseg are raised to (a Mac starts with 32, and 8 a process); raise these if a program needs it.
constexpr int kSegments = 256, kAttachments = 1024;

struct Table {
  shm::Lock lock;
  int64_t limits[5];  // struct shminfo
  bool used;          // a call was made: shmmni is fixed from then on
  int32_t next_slot;  // the last segment freed, taken first; -1: none
  Segment segments[kSegments];
  Attachment attachments[kAttachments];
  Queue queues[kQueues];
  int32_t holder[kQueues];  // the process whose waiting sender locked the queue
  Message messages[kMessages];
  uint64_t sent;
  std::atomic<uint32_t> changed;  // of the messages: every waiter waits on this one
};
Table* table;
enum { kMax, kMin, kIds, kPerProcess, kPages };

int identifier(int slot, const Perm& p) { return (p.seq << 16) | slot; }
uint16_t next_seq(const Perm& p) { return (p.seq + 1) & 0x7fff; }

// ipcperm: `want` in the owner's bits, or kModify. 0 or the errno.
int refused(const Perm& p, int want) {
  const auto& c = proc::cred();
  if (!c.euid) return 0;
  const bool owner = c.euid == p.creator || c.euid == p.uid;
  if (want & kModify) return owner ? 0 : d::EPERM_;
  bool allowed;
  if (owner) {
    allowed = (p.mode & want) == want;
  } else {
    const bool group = ((p.mode << 3) & want) == want, world = ((p.mode << 6) & want) == want;
    const bool in_owners = proc::in_group(c, p.gid, c.egid), in_creators = proc::in_group(c, p.group, c.egid);
    allowed = group == world ? group : group ? in_owners || in_creators : !(in_owners && in_creators);
  }
  return allowed ? 0 : d::EACCES_;
}

void own(Perm& p, int32_t key, uint16_t mode) {
  const auto& c = proc::cred();
  p = {c.euid, c.egid, c.euid, c.egid, mode, next_seq(p), key};
}

// ---- Shared memory

void file_of(int slot, char (&out)[path::kMax + 32]) {
  snprintf(out, sizeof out, "%s/sysv-%d", path::shm_dir(), slot);
}

Segment* find_segment(int id) {
  const int slot = id & 0xffff;
  if (slot >= kSegments) return nullptr;
  Segment& s = table->segments[slot];
  if ((s.perm.mode & (kSegAllocated | kSegRemoved)) != kSegAllocated || identifier(slot, s.perm) != id) return nullptr;
  return &s;
}

void free_segment(Segment& s) {
  const int slot = static_cast<int>(&s - table->segments);
  char file[path::kMax + 32];
  file_of(slot, file);
  unlink(file);
  s.perm.mode = 0;
  table->next_slot = slot;
}

void detach(Attachment& a) {
  Segment& s = table->segments[a.slot];
  a = {};
  s.detach_time = time(nullptr);
  if (--s.attached <= 0 && (s.perm.mode & kSegRemoved)) free_segment(s);
}

Sys shm_get(int32_t key, uint64_t size, int flags) {
  const uint16_t mode = flags & 0777;
  shm::Hold h(table->lock);
  table->used = true;
  int64_t pages = 0, used = 0;
  int slot = -1;
  for (int i = 0; i < kSegments; ++i) {
    const Segment& s = table->segments[i];
    if (!(s.perm.mode & kSegAllocated)) {
      if (slot < 0) slot = i;
      continue;
    }
    ++used;
    pages += static_cast<int64_t>(vm::round_up(s.size) / vm::kPage);
    if (!key || s.perm.key != key) continue;
    if ((s.perm.mode & mode) != mode) return Sys::fail(d::EACCES_);
    if (size > s.size) return Sys::fail(d::EINVAL_);
    if ((flags & kCreate) && (flags & kExclusive)) return Sys::fail(d::EEXIST_);
    return Sys::ok(identifier(i, s.perm));
  }
  if (key && !(flags & kCreate)) return Sys::fail(d::ENOENT_);
  const int64_t* limits = table->limits;
  if (!size || size < static_cast<uint64_t>(limits[kMin]) || size > static_cast<uint64_t>(limits[kMax]))
    return Sys::fail(d::EINVAL_);
  if (used >= limits[kIds] || slot < 0) return Sys::fail(d::ENOSPC_);
  if (pages + static_cast<int64_t>(vm::round_up(size) / vm::kPage) > limits[kPages]) return Sys::fail(d::ENOMEM_);
  if (table->next_slot >= 0) slot = table->next_slot;

  char file[path::kMax + 32];
  file_of(slot, file);
  mkdir(path::shm_dir(), 0777);
  const int fd = open(file, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  const bool made = fd >= 0 && ftruncate(fd, static_cast<off_t>(vm::round_up(size))) == 0;
  if (fd >= 0) close(fd);
  if (!made) {
    unlink(file);
    return Sys::fail(d::ENOMEM_);
  }
  table->next_slot = -1;
  Segment& s = table->segments[slot];
  const Perm old = s.perm;
  s = {};
  s.perm = old;
  own(s.perm, key, mode | kSegAllocated);
  s.size = size;
  s.creator_pid = proc::self_pid();
  s.change_time = time(nullptr);
  return Sys::ok(identifier(slot, s.perm));
}

Sys shm_attach(int id, uint64_t address, int flags) {
  const int32_t pid = proc::self_pid();
  const bool read_only = flags & kShmReadOnly, fixed = address != 0;
  shm::Hold h(table->lock);
  // Another process may have released what this one was attached to, as it is ending.
  if (proc::ending()) return Sys::fail(d::EINTR_);
  table->used = true;
  Segment* s = find_segment(id);
  if (!s) return Sys::fail(d::EINVAL_);
  if (int e = refused(s->perm, read_only ? kRead : kRead | kWrite)) return Sys::fail(e);
  Attachment* free = nullptr;
  int64_t held = 0;
  for (Attachment& a : table->attachments) {
    held += a.pid == pid;
    if (!a.pid && !free) free = &a;
  }
  if (held >= table->limits[kPerProcess]) return Sys::fail(d::EMFILE_);
  if (!free) return Sys::fail(d::ENOMEM_);
  if (flags & kShmRound) address = vm::round_down(address);
  if (address != vm::round_down(address)) return Sys::fail(d::EINVAL_);

  // An address given is that one or none: what is mapped there stays.
  const uint64_t size = vm::round_up(s->size);
  if (fixed ? !vm::claim_if_free(address, size) : !(address = vm::allocate(size))) return Sys::fail(d::ENOMEM_);
  memobj::on_unmap(address, size);
  char file[path::kMax + 32];
  file_of(id & 0xffff, file);
  // Opened to read alone, the mapping cannot be made writable later (its maximum protection).
  const int fd = open(file, (read_only ? O_RDONLY : O_RDWR) | O_CLOEXEC);
  void* at = fd < 0 ? MAP_FAILED
                    : mmap(reinterpret_cast<void*>(address), size, read_only ? PROT_READ : PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_FIXED, fd, 0);
  if (fd >= 0) close(fd);
  if (at == MAP_FAILED) {
    vm::release(address, size);
    return Sys::fail(d::EINVAL_);
  }
  memobj::bump_maps_gen(address, address + size);
  *free = {pid, id & 0xffff, address, size};
  s->last_pid = pid;
  s->attach_time = time(nullptr);
  ++s->attached;
  return Sys::ok(address);
}

Sys shm_detach(uint64_t address) {
  const int32_t pid = proc::self_pid();
  shm::Hold h(table->lock);
  if (proc::ending()) return Sys::fail(d::EINTR_);
  table->used = true;
  for (Attachment& a : table->attachments) {
    if (a.pid != pid || a.address != address) continue;
    vm::release(a.address, a.size);
    detach(a);
    return Sys::ok();
  }
  return Sys::fail(d::EINVAL_);
}

Sys shm_control(int id, int command, uint64_t buffer) {
  shm::Hold h(table->lock);
  table->used = true;
  Segment* s = find_segment(id);
  if (!s || command < kRemove || command > kStat) return Sys::fail(d::EINVAL_);
  if (int e = refused(s->perm, command == kStat ? kRead : kModify)) return Sys::fail(e);
  if (command == kStat) return trap::copy_out(buffer, s, sizeof *s) ? Sys::ok() : Sys::fail(d::EFAULT_);
  if (command == kSet) {
    Segment next;
    if (!trap::copy_in(&next, buffer, sizeof next)) return Sys::fail(d::EFAULT_);
    s->perm.uid = next.perm.uid;
    s->perm.gid = next.perm.gid;
    s->perm.mode = (s->perm.mode & ~0777) | (next.perm.mode & 0777);
    s->change_time = time(nullptr);
    return Sys::ok();
  }
  // Gone by its key and id now, and its memory with the last process attached to it.
  s->perm.key = 0;
  s->perm.mode |= kSegRemoved;
  if (s->attached <= 0) free_segment(*s);
  return Sys::ok();
}

// ---- Message queues

Queue* find_queue(int id) {
  const int slot = id & 0xffff;
  if (slot >= kQueues) return nullptr;
  Queue& q = table->queues[slot];
  return q.max_bytes && identifier(slot, q.perm) == id ? &q : nullptr;
}

Sys msg_get(int32_t key, int flags) {
  shm::Hold h(table->lock);
  int slot = -1;
  for (int i = 0; i < kQueues; ++i) {
    const Queue& q = table->queues[i];
    if (!q.max_bytes) {
      // A sender still waiting to lock a queue removed meanwhile keeps its place from reuse.
      if (slot < 0 && !(q.perm.mode & kQueueLocked)) slot = i;
      continue;
    }
    if (!key || q.perm.key != key) continue;
    if ((flags & kCreate) && (flags & kExclusive)) return Sys::fail(d::EEXIST_);
    if (int e = refused(q.perm, flags & 0700)) return Sys::fail(e);
    return Sys::ok(identifier(i, q.perm));
  }
  if (key && !(flags & kCreate)) return Sys::fail(d::ENOENT_);
  if (slot < 0) return Sys::fail(d::ENOSPC_);
  Queue& q = table->queues[slot];
  const Perm old = q.perm;
  q = {};
  q.perm = old;
  own(q.perm, key, flags & 0777);
  q.max_bytes = kQueueBytes;
  q.change_time = time(nullptr);
  return Sys::ok(identifier(slot, q.perm));
}

Sys msg_control(int id, int command, uint64_t buffer) {
  shm::Hold h(table->lock);
  Queue* q = find_queue(id);
  if (!q || command < kRemove || command > kStat) return Sys::fail(d::EINVAL_);
  if (int e = refused(q->perm, command == kStat ? kRead : kModify)) return Sys::fail(e);
  if (command == kStat) return trap::copy_out(buffer, q, sizeof *q) ? Sys::ok() : Sys::fail(d::EFAULT_);
  if (command == kSet) {
    Queue next;
    if (!trap::copy_in(&next, buffer, sizeof next)) return Sys::fail(d::EFAULT_);
    if (next.max_bytes > q->max_bytes && proc::cred().euid) return Sys::fail(d::EPERM_);
    if (!next.max_bytes) return Sys::fail(d::EINVAL_);
    q->perm.uid = next.perm.uid;
    q->perm.gid = next.perm.gid;
    q->perm.mode = (q->perm.mode & ~0777) | (next.perm.mode & 0777);
    q->max_bytes = std::min<uint64_t>(next.max_bytes, kQueueBytes);
    q->change_time = time(nullptr);
    return Sys::ok();
  }
  for (Message& m : table->messages)
    if (m.queue == (id & 0xffff) + 1) m.queue = 0;
  q->max_bytes = q->bytes = q->count = 0;
  shm::wake_all(&table->changed);
  return Sys::ok();
}

Sys msg_send(int id, uint64_t from, uint64_t size, int flags) {
  bool waited = false, interrupted = false, holding = false;
  const int slot = id & 0xffff;
  for (;;) {
    uint32_t seq;
    {
      shm::Hold h(table->lock);
      if (proc::ending()) return Sys::fail(d::EINTR_);  // which let go of the queue already
      if (holding) {
        table->queues[slot].perm.mode &= ~kQueueLocked;
        table->holder[slot] = 0;
        holding = false;
        shm::wake_all(&table->changed);
      }
      if (interrupted || thread_ending()) return Sys::fail(d::EINTR_);
      Queue* q = find_queue(id);
      if (!q) return Sys::fail(waited ? kEidrm : d::EINVAL_);
      if (!waited)
        if (int e = refused(q->perm, kWrite)) return Sys::fail(e);
      if (size > q->max_bytes) return Sys::fail(d::EINVAL_);

      auto parts = [](uint64_t bytes) { return (bytes + kPartBytes - 1) / kPartBytes; };
      uint64_t in_use = 0;
      Message* m = nullptr;
      for (Message& x : table->messages) {
        if (x.queue) in_use += parts(x.size);
        else if (!m) m = &x;
      }
      const bool locked = q->perm.mode & kQueueLocked;
      if (!locked && m && size + q->bytes <= q->max_bytes && in_use + parts(size) <= kParts) {
        // struct msgbuf: the type, a long, then the text.
        if (!trap::copy_in(&m->type, from, sizeof m->type)) return Sys::fail(d::EFAULT_);
        if (m->type < 1) return Sys::fail(d::EINVAL_);
        if (size && !trap::copy_in(m->data, from + sizeof m->type, size)) return Sys::fail(d::EFAULT_);
        m->size = static_cast<uint32_t>(size);
        m->order = ++table->sent;
        m->queue = slot + 1;
        q->bytes += size;
        ++q->count;
        q->send_pid = proc::self_pid();
        q->send_time = time(nullptr);
        shm::wake_all(&table->changed);
        return Sys::ok();
      }
      if (flags & kNowait) return Sys::fail(d::EAGAIN_);
      if (!locked) {  // later senders wait behind this one, even with a message that would fit
        q->perm.mode |= kQueueLocked;
        table->holder[slot] = proc::self_pid();
        holding = true;
      }
      seq = table->changed.load();
    }
    interrupted = sysv_sem::sleep_on(&table->changed, seq);
    waited = true;
  }
}

Sys msg_receive(int id, uint64_t to, uint64_t size, int64_t type, int flags) {
  bool waited = false, interrupted = false;
  for (;;) {
    uint32_t seq;
    {
      shm::Hold h(table->lock);
      if (proc::ending() || interrupted || thread_ending()) return Sys::fail(d::EINTR_);
      Queue* q = find_queue(id);
      if (!q) return Sys::fail(waited ? kEidrm : d::EINVAL_);
      if (!waited)
        if (int e = refused(q->perm, kRead)) return Sys::fail(e);
      // The oldest of the type, or for a negative one of a type up to that: not of the lowest.
      const int64_t up_to = static_cast<int64_t>(-static_cast<uint64_t>(type));
      Message* m = nullptr;
      for (Message& x : table->messages)
        if (x.queue == (id & 0xffff) + 1 && (!type || x.type == type || x.type <= up_to) && (!m || x.order < m->order))
          m = &x;
      if (m) {
        if (size < m->size && !(flags & kNoError)) return Sys::fail(d::E2BIG_);
        size = std::min<uint64_t>(size, m->size);
        // Off the queue before it is copied: a bad buffer loses it.
        m->queue = 0;
        q->bytes -= m->size;
        --q->count;
        q->receive_pid = proc::self_pid();
        q->receive_time = time(nullptr);
        shm::wake_all(&table->changed);
        if (!trap::copy_out(to, &m->type, sizeof m->type) ||
            (size && !trap::copy_out(to + sizeof m->type, m->data, size)))
          return Sys::fail(d::EFAULT_);
        return Sys::ok(size);
      }
      if (flags & kNowait) return Sys::fail(kEnomsg);
      seq = table->changed.load();
    }
    interrupted = sysv_sem::sleep_on(&table->changed, seq);
    waited = true;
  }
}
}  // namespace

void init() {
  table = shm::make<Table>();
  // DEFAULT_SHM{MAX,MIN,MNI,SEG,ALL}
  constexpr int64_t kLimits[] = {4 * 1024 * 1024, 1, 32, 8, 1024};
  std::copy(std::begin(kLimits), std::end(kLimits), table->limits);
}

Sys call(int number, const uint64_t* a) {
  // The one call of each kind that names another by its place in a list.
  if (number == gen::B_shmsys || number == gen::B_msgsys || number == gen::B_semsys) {
    static constexpr int kShm[] = {gen::B_shmat, 0, gen::B_shmdt, gen::B_shmget, gen::B_shmctl};
    static constexpr int kMsg[] = {gen::B_msgctl, gen::B_msgget, gen::B_msgsnd, gen::B_msgrcv};
    static constexpr int kSem[] = {gen::B_semctl, gen::B_semget, gen::B_semop};
    const uint32_t which = static_cast<uint32_t>(a[0]);
    const auto pick = [&](const auto& list) { return which < std::size(list) ? list[which] : 0; };
    number = number == gen::B_shmsys ? pick(kShm) : number == gen::B_msgsys ? pick(kMsg) : pick(kSem);
    ++a;
  }
  switch (number) {
    case gen::B_shmget: return shm_get(a[0], a[1], a[2]);
    case gen::B_shmat: return shm_attach(a[0], a[1], a[2]);
    case gen::B_shmdt: return shm_detach(a[0]);
    case gen::B_shmctl: return shm_control(a[0], a[1], a[2]);
    case gen::B_msgget: return msg_get(a[0], a[1]);
    case gen::B_msgctl: return msg_control(a[0], a[1], a[2]);
    case gen::B_msgsnd: case gen::B_msgsnd_nocancel: return msg_send(a[0], a[1], a[2], a[3]);
    case gen::B_msgrcv: case gen::B_msgrcv_nocancel:
      return msg_receive(a[0], a[1], a[2], static_cast<int64_t>(a[3]), a[4]);
    case gen::B_semget: return sysv_sem::get(a[0], a[1], a[2]);
    case gen::B_semctl: return sysv_sem::control(a[0], a[1], a[2], a[3]);
    case gen::B_semop: return sysv_sem::operate(a[0], a[1], a[2]);
    default: return Sys::fail(d::EINVAL_);
  }
}

void fork(int32_t parent, int32_t child) {
  if (!table) return;
  shm::Hold h(table->lock);
  Attachment* to = table->attachments;
  Attachment* const end = to + kAttachments;
  for (const Attachment& a : table->attachments) {
    if (a.pid != parent) continue;
    to = std::find_if(to, end, [](const Attachment& x) { return !x.pid; });
    if (to == end) return;  // as XNU, which may fail to attach the child
    *to = a;
    to->pid = child;
    ++table->segments[a.slot].attached;
  }
}

void release(int32_t pid) {
  if (!table || pid <= 0) return;
  shm::Hold h(table->lock);
  for (Attachment& a : table->attachments)
    if (a.pid == pid) detach(a);
  for (int i = 0; i < kQueues; ++i) {
    if (table->holder[i] != pid) continue;
    table->holder[i] = 0;
    table->queues[i].perm.mode &= ~kQueueLocked;
    shm::wake_all(&table->changed);
  }
}

int64_t shm_limit(int which) { return table->limits[which]; }

Sys shm_limit_rw(int which, const uint64_t* a) {  // sysctl_shminfo
  if (a[4] && proc::cred().euid) return Sys::fail(d::EPERM_);
  shm::Hold h(table->lock);
  int64_t& limit = table->limits[which];
  const trap::sysctl_detail::Piece old{&limit, sizeof limit};
  if (int e = trap::sysctl_detail::write_pieces(a[2], a[3], &old, 1, trap::copy_in, trap::copy_out)) return Sys::fail(e);
  if (!a[4]) return Sys::ok();
  if (which == kIds && table->used) return Sys::fail(d::EPERM_);
  int64_t next;
  if (a[5] < sizeof next) return Sys::fail(d::EINVAL_);
  if (!trap::copy_in(&next, a[4], sizeof next)) return Sys::fail(d::EFAULT_);
  if (next < 0 || (which == kMax ? (next & (vm::kPage - 1)) != 0 : which != kMin && next > INT32_MAX))
    return Sys::fail(d::EINVAL_);
  limit = next;
  return Sys::ok();
}

Sys ipcs(Kind kind, const uint64_t* a) {
  struct {  // struct IPCS_command
    int32_t version, op, cursor, length;
    uint64_t data;
  } c{};
  if (a[4]) {
    if (a[5] < sizeof c) return Sys::fail(d::EINVAL_);
    if (!trap::copy_in(&c, a[4], sizeof c)) return Sys::fail(d::EFAULT_);
  }
  if (c.version != 1) return Sys::fail(d::EINVAL_);
  static constexpr struct { int config, each; size_t config_size, size; } kOps[] = {
      {0x1, 0x2, sizeof(int64_t[5]), sizeof(Segment)},
      {0x10, 0x20, sizeof(int32_t[10]), sysv_sem::kInfoSize},
      {0x100, 0x200, sizeof kMsgInfo, sizeof(Queue)},
  };
  const auto& ops = kOps[static_cast<int>(kind)];
  if (c.op != ops.config && c.op != ops.each) return Sys::fail(d::EINVAL_);

  shm::Hold h(table->lock);
  if (kind == Kind::kShm) table->used = true;
  int32_t sem_info[10];
  if (kind == Kind::kSem) sysv_sem::info(sem_info);
  uint8_t found[sizeof(Queue)];
  const void* from = found;
  size_t size = ops.size;
  if (c.op == ops.config) {
    size = ops.config_size;
    const bool shm = kind == Kind::kShm;
    if (static_cast<uint32_t>(c.length) != size) return Sys::fail(shm && c.cursor ? d::ENOMEM_ : d::ERANGE_);
    if (c.cursor && !shm) return Sys::fail(d::EINVAL_);
    from = shm ? static_cast<const void*>(table->limits) : kind == Kind::kSem ? sem_info : kMsgInfo;
  } else {
    const int64_t count = kind == Kind::kShm ? table->limits[kIds] : kind == Kind::kSem ? sem_info[1] : kQueues;
    if (c.cursor < 0 || c.cursor >= count) return Sys::fail(d::ERANGE_);
    if (static_cast<uint32_t>(c.length) != size) return Sys::fail(d::EINVAL_);
    auto at = [&](int i) {
      if (kind == Kind::kSem) return sysv_sem::describe(i, found);
      if (kind == Kind::kShm) {
        if (i >= kSegments || !(table->segments[i].perm.mode & kSegAllocated)) return false;
        memcpy(found, &table->segments[i], size);
        return true;
      }
      memcpy(found, &table->queues[i], size);
      return table->queues[i].max_bytes != 0;
    };
    const int end = static_cast<int>(std::min<int64_t>(count, kSegments));
    while (c.cursor < end && !at(c.cursor)) ++c.cursor;
    if (c.cursor >= end) return Sys::fail(d::ENOENT_);
    ++c.cursor;
  }
  if (!trap::copy_out(c.data, from, size)) return Sys::fail(d::EFAULT_);
  // A walk answers with the command, moved on to the next; the limits with nothing.
  const trap::sysctl_detail::Piece reply{&c, sizeof c};
  const int e = trap::sysctl_detail::write_pieces(a[2], a[3], &reply, c.op == ops.each, trap::copy_in, trap::copy_out);
  return e ? Sys::fail(e) : Sys::ok();
}

}  // namespace idroid::sysv_ipc
