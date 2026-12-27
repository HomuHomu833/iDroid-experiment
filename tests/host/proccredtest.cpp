// SPDX-License-Identifier: GPL-3.0-or-later

// Credential decision/commit races in proc.cpp. Link with --wrap for the two
// symbols below: the wrappers pause a real policy call and observe a real lock
// attempt, then forward to the implementations. No timing-based sleeps.
//   scripts/test-host.sh
#include <unistd.h>

#include <atomic>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <mutex>
#include <thread>

#include "../../kernel/cred.h"
#include "../../kernel/darwin.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"

using namespace idroid;

namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}
namespace commpage {
uint64_t absolute_time() { return 0; }
}
}  // namespace idroid

namespace {
std::mutex mutex;
std::condition_variable changed;
bool first_paused, release_first, second_reached, second_locked, second_done;
shm::Lock* process_lock;
thread_local bool capture_lock;
thread_local int role;
int failures;

void check(bool ok, const char* text) {
  printf("%s %s\n", ok ? "ok" : "FAIL", text);
  if (!ok) ++failures;
}

bool same(const proc::Cred& a, const proc::Cred& b) {
  return a.ruid == b.ruid && a.euid == b.euid && a.svuid == b.svuid &&
         a.rgid == b.rgid && a.egid == b.egid && a.svgid == b.svgid && a.sugid == b.sugid;
}

struct Operation {
  bool gid;
  cred::Which which;
  uint32_t a, b;
};

bool model(proc::Cred& cr, Operation op) {
  cred::Ids ids{op.gid ? cr.rgid : cr.ruid, op.gid ? cr.egid : cr.euid,
                op.gid ? cr.svgid : cr.svuid};
  if (!cred::set_ids(ids, op.which, op.a, op.b, cr.euid == 0)) return false;
  (op.gid ? cr.rgid : cr.ruid) = ids.real;
  (op.gid ? cr.egid : cr.euid) = ids.eff;
  (op.gid ? cr.svgid : cr.svuid) = ids.saved;
  return true;
}

void race(const proc::Cred& initial, Operation a, Operation b, const char* text) {
  proc::cred() = initial;  // no worker is running yet
  first_paused = release_first = second_reached = second_locked = second_done = false;
  bool allowed[2] = {};
  std::thread first([&] {
    role = 1;
    proc::Cred result;
    allowed[0] = proc::set_ids(a.gid, a.which, a.a, a.b, &result);
  });
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return first_paused; });
  }
  std::thread second([&] {
    role = 2;
    proc::Cred result;
    allowed[1] = proc::set_ids(b.gid, b.which, b.a, b.b, &result);
    std::lock_guard<std::mutex> hold(mutex);
    second_done = true;
    changed.notify_all();
  });
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return second_reached; });
    // A locked setter has reached its lock, so release the first setter. An
    // unlocked setter instead finishes before the first snapshot is committed.
    if (!second_locked) changed.wait(hold, [] { return second_done; });
    release_first = true;
    changed.notify_all();
  }
  first.join();
  second.join();
  const proc::Cred actual = proc::cred();
  proc::Cred ab = initial, ba = initial;
  bool a_then = model(ab, a), b_after = model(ab, b);
  bool b_then = model(ba, b), a_after = model(ba, a);
  const bool serial = (allowed[0] == a_then && allowed[1] == b_after && same(actual, ab)) ||
                      (allowed[0] == a_after && allowed[1] == b_then && same(actual, ba));
  if (!serial)
    printf("  got allowed=%d/%d uid=%u/%u/%u gid=%u/%u/%u\n", allowed[0], allowed[1],
           actual.ruid, actual.euid, actual.svuid, actual.rgid, actual.egid, actual.svgid);
  check(serial, text);
}
}  // namespace

extern "C" bool real_ids(cred::Ids&, cred::Which, uint32_t, uint32_t, bool)
    asm("__real__ZN6idroid4cred7set_idsERNS0_3IdsENS0_5WhichEjjb");
extern "C" bool wrap_ids(cred::Ids&, cred::Which, uint32_t, uint32_t, bool)
    asm("__wrap__ZN6idroid4cred7set_idsERNS0_3IdsENS0_5WhichEjjb");
extern "C" void real_lock(shm::Lock*) asm("__real__ZN6idroid3shm4Lock4lockEv");
extern "C" void wrap_lock(shm::Lock*) asm("__wrap__ZN6idroid3shm4Lock4lockEv");

extern "C" bool wrap_ids(cred::Ids& ids, cred::Which which, uint32_t a, uint32_t b, bool privileged) {
  {
    std::unique_lock<std::mutex> hold(mutex);
    if (role == 1) {
      first_paused = true;
      changed.notify_all();
      changed.wait(hold, [] { return release_first; });
    } else if (role == 2) {
      second_reached = true;
      changed.notify_all();
    }
  }
  return real_ids(ids, which, a, b, privileged);
}

extern "C" void wrap_lock(shm::Lock* lock) {
  if (capture_lock) process_lock = lock;
  if (role == 2 && lock == process_lock) {
    std::lock_guard<std::mutex> hold(mutex);
    second_reached = second_locked = true;
    changed.notify_all();
  }
  real_lock(lock);
}

int main() {
  alarm(15);  // A broken synchronization path should fail rather than hang the runner.
  shm::init();
  proc::init_first(getpid());
  proc::Cred snapshot;
  capture_lock = true;
  check(proc::cred_of_pid(proc::self_pid(), &snapshot), "capture the real process lock");
  capture_lock = false;

  const proc::Cred root{0, 0, 0, 10, 10, 10, true};
  race(root, {false, cred::kSetEffective, 501, 0}, {false, cred::kSet, 502, 0},
       "seteuid versus setuid has a serial authorization and commit result");
  race(root, {true, cred::kSetEffective, 20, 0}, {true, cred::kSet, 30, 0},
       "setegid versus setgid does not restore obsolete real/saved GIDs");
  race({501, 502, 0, 10, 10, 10, true}, {false, cred::kSetEffective, 0, 0},
       {false, cred::kSetBoth, 501, 501},
       "saved-UID restoration versus setreuid has a serial result");
  race(root, {true, cred::kSetBoth, cred::kNone, 21}, {true, cred::kSetBoth, 30, cred::kNone},
       "concurrent setregid preserves updates to opposite fields");

  // The same process lock protects credential snapshots used by fork/spawn and
  // identity assumption. A waiter must authorize against the completed update.
  proc::cred() = root;
  second_reached = second_locked = second_done = false;
  int assume_error = -1;
  real_lock(process_lock);
  std::thread waiter([&] {
    role = 2;
    assume_error = proc::assume_identity(700, 800);
    std::lock_guard<std::mutex> hold(mutex);
    second_reached = second_done = true;
    changed.notify_all();
  });
  bool ran_early;
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return second_reached; });
    ran_early = second_done;
    proc::cred() = {501, 501, 501, 10, 10, 10, true};
  }
  process_lock->unlock();
  waiter.join();
  check(!ran_early && assume_error == darwin::EPERM_,
        "assume_identity waits for the credential update before authorizing");

  proc::cred() = root;
  check(proc::assume_identity(0, 20) == 0, "assume a thread-local identity");
  check(proc::set_ids(false, cred::kSet, 700, 0, &snapshot) && snapshot.euid == 700 &&
            snapshot.egid == 20 && snapshot.sugid,
        "ID commit selects the assumed credential and keeps its other fields");
  check(proc::cred_of_pid(proc::self_pid(), &snapshot) && same(snapshot, root),
        "an assumed-identity update leaves the process credential unchanged");
  check(!proc::set_ids(false, cred::kSetEffective, 701, 0, &snapshot) && proc::cred().euid == 700,
        "a denied ID update leaves the selected credential unchanged");
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0 && same(proc::cred(), root),
        "return from the assumed identity to the process credential");

  // XNU's PROC_SETTOKEN_SETUGID: only a call that changes the credential taints the process.
  proc::cred() = {0, 0, 0, 10, 10, 10, false};
  check(proc::set_ids(false, cred::kSet, 0, 0, &snapshot) && !snapshot.sugid,
        "a set-ID call that changes nothing leaves the process untainted");
  check(proc::set_ids(true, cred::kSetEffective, 20, 0, &snapshot) && snapshot.sugid && proc::cred().sugid,
        "a set-ID call that changes an id taints the process");

  // setgroups, as XNU's setgroups_internal: root's list becomes cr_groups as given, its first
  // entry the egid; anyone else's is refused.
  auto groups_are = [](const proc::Cred& cr, std::initializer_list<uint32_t> want) {
    uint32_t list[16];
    const uint32_t n = proc::group_list(cr, list);
    if (n != want.size()) return false;
    uint32_t i = 0;
    for (uint32_t gid : want)
      if (list[i++] != gid) return false;
    for (i = cr.ngroups; i < 16; ++i)
      if (cr.groups[i]) return false;
    return true;
  };
  proc::cred() = {0, 0, 0, 20, 20, 20, false};
  const uint32_t admin[] = {20, 80, 80, 12, 20};
  check(proc::set_groups(admin, 5) == 0 && groups_are(proc::cred(), {20, 80, 80, 12, 20}),
        "setgroups keeps the list as given, repeats included");
  check(proc::cred().sugid, "setgroups that changes the list taints the process");
  check(proc::in_group(proc::cred(), 80, 20) && !proc::in_group(proc::cred(), 0, 20),
        "membership follows the groups set");
  const uint32_t staff[] = {20};
  check(proc::set_groups(staff, 1) == 0 && groups_are(proc::cred(), {20}) &&
            !proc::in_group(proc::cred(), 0, 20),
        "a shorter list leaves no entry of the longer one behind");
  check(proc::cred_of_pid(proc::self_pid(), &snapshot) && groups_are(snapshot, {20}),
        "fork's credential snapshot carries the new list");
  proc::cred().sugid = false;
  check(proc::set_groups(staff, 1) == 0 && !proc::cred().sugid,
        "setgroups that changes nothing leaves the process untainted");
  const uint32_t other[] = {80, 20};
  check(proc::set_groups(other, 2) == 0 && proc::cred().egid == 80 && groups_are(proc::cred(), {80, 20}),
        "the first entry becomes the effective group");
  check(proc::set_groups(nullptr, 0) == 0 && proc::cred().egid == 0 && groups_are(proc::cred(), {0}),
        "an empty list is {0}, wheel");
  proc::cred() = {0, 501, 0, 20, 20, 20, false};
  check(proc::set_groups(admin, 5) == darwin::EPERM_ && groups_are(proc::cred(), {20}),
        "setgroups by a non-root credential is EPERM and changes nothing");

  // A setgroups racing fork's snapshot waits for the process lock.
  proc::cred() = {0, 0, 0, 20, 20, 20, false};
  second_reached = second_locked = second_done = false;
  real_lock(process_lock);
  std::thread grouper([&] {
    role = 2;
    proc::set_groups(admin, 5);
    std::lock_guard<std::mutex> hold(mutex);
    second_reached = second_done = true;
    changed.notify_all();
  });
  {
    std::unique_lock<std::mutex> hold(mutex);
    changed.wait(hold, [] { return second_reached; });
    ran_early = second_done;
  }
  const bool unchanged_while_locked = groups_are(proc::cred(), {20}) || proc::cred().ngroups == 0;
  process_lock->unlock();
  grouper.join();
  check(!ran_early && unchanged_while_locked && groups_are(proc::cred(), {20, 80, 80, 12, 20}),
        "setgroups commits under the process lock");

  // Membership read without the lock while the list changes: always the old list or the new
  // one, never an entry cleared in the middle (GID 0, wheel).
  {
    proc::cred() = {0, 0, 0, 20, 20, 20, false};
    const uint32_t two[] = {20, 80}, one[] = {20};
    proc::set_groups(two, 2);
    std::atomic<bool> stop{false};
    std::thread writer([&] {
      for (int i = 0; i < 200000; ++i) proc::set_groups(i & 1 ? one : two, i & 1 ? 1 : 2);
      stop = true;
    });
    bool wheel = false, torn = false;
    while (!stop.load()) {
      wheel |= proc::in_group(proc::cred(), 0, 20);
      uint32_t list[16];
      const uint32_t n = proc::group_list(proc::cred(), list);
      torn |= !(n == 1 || (n == 2 && list[1] == 80)) || list[0] != 20;
    }
    writer.join();
    check(!wheel && !torn, "a membership read during setgroups sees one whole list");
  }

  // Sixteen groups, the egid among them: after the egid changes, the old first entry is
  // gone and the new egid may be listed twice, as in XNU's cr_groups.
  {
    proc::cred() = {0, 0, 0, 20, 20, 20, false};
    uint32_t full[16];
    for (uint32_t i = 0; i < 16; ++i) full[i] = 100 + i;
    proc::set_groups(full, 16);
    uint32_t list[16];
    uint32_t n = proc::group_list(proc::cred(), list);
    check(n == 16 && list[0] == 100 && list[15] == 115, "a full list is 16 groups, egid first");
    check(proc::in_group(proc::cred(), 115, 100) && !proc::in_group(proc::cred(), 20, 100),
          "membership counts what getgroups lists, no more");
    proc::cred().egid = 105;
    n = proc::group_list(proc::cred(), list);
    check(n == 16 && list[0] == 105 && list[5] == 105 && !proc::in_group(proc::cred(), 100, 105),
          "a new egid replaces the first entry only");
  }

  // posix_spawn's credentials (XNU: RESETIDS, then spawn_posix_cred_adopt).
  {
    proc::Cred c = {501, 0, 0, 20, 80, 80, false};
    const uint32_t two[] = {80, 12};
    c.ngroups = 1, c.groups[0] = 12;
    check(proc::spawn_creds(c, true, nullptr) == 0 && c.euid == 501 && c.svuid == 501 && c.egid == 20 &&
              c.svgid == 20 && c.ngroups == 0 && c.groups[0] == 0,
          "RESETIDS makes every id the real one, with no other groups");
    cred::SpawnPosixCred pc{};
    pc.flags = cred::kSpawnCredUid | cred::kSpawnCredGid | cred::kSpawnCredGroups;
    pc.uid = 501, pc.gid = 501, pc.ngroups = 2;
    memcpy(pc.groups, two, sizeof two);
    c = {0, 0, 0, 0, 0, 0, false};
    check(proc::spawn_creds(c, false, &pc) == 0 && c.ruid == 501 && c.euid == 501 && c.svuid == 501 &&
              c.rgid == 501 && c.svgid == 501 && c.egid == 80 && c.ngroups == 1 && c.groups[0] == 12,
          "posix_cred_info sets the gid, then the groups (egid first), then the uid");
    pc.flags = cred::kSpawnCredGroups, pc.ngroups = 0;
    c = {0, 0, 0, 20, 20, 20, false};
    check(proc::spawn_creds(c, false, &pc) == 0 && c.egid == 0 && c.ngroups == 0,
          "posix_cred_info with no groups leaves {0}");
    c = {501, 0, 0, 20, 20, 20, false};
    check(proc::spawn_creds(c, true, &pc) == darwin::EPERM_, "groups after RESETIDS dropped root are EPERM");
    pc.flags = cred::kSpawnCredUid, pc.uid = 0;
    c = {501, 501, 501, 20, 20, 20, false};
    check(proc::spawn_creds(c, false, &pc) == darwin::EPERM_, "a uid a non-root child cannot set is EPERM");
  }

  // adopt_posix_cred: applies GID, GROUPS (updating egid to groups[0] or 0 when empty, as
  // XNU's cr_gid == cr_groups[0]), then UID; treats kAuthIdNone as no-op; preserves sugid;
  // and updates egid + groups[] atomically under groups_seq for lock-free readers.
  {
    auto reset_root_with_groups = [&](bool tainted = false) {
      proc::cred() = {0, 0, 0, 0, 0, 0, tainted};
      const uint32_t root_groups[] = {0, 1, 2, 80};
      proc::set_groups(root_groups, 4);
      proc::cred().sugid = tainted;  // which setgroups set
    };

    reset_root_with_groups(false);
    cred::SpawnPosixCred uid_only{};
    uid_only.flags = cred::kSpawnCredUid;
    uid_only.uid = 501;
    proc::adopt_posix_cred(proc::cred(), uid_only);
    check(proc::cred().ruid == 501 && proc::cred().euid == 501 && proc::cred().svuid == 501 &&
              proc::cred().rgid == 0 && proc::cred().egid == 0 && proc::cred().svgid == 0 &&
              !proc::cred().sugid && groups_are(proc::cred(), {0, 1, 2, 80}),
          "adopt_posix_cred with UID updates all three UIDs, preserves sugid=false");

    reset_root_with_groups(true);
    cred::SpawnPosixCred gid_only{};
    gid_only.flags = cred::kSpawnCredGid;
    gid_only.gid = 501;
    proc::adopt_posix_cred(proc::cred(), gid_only);
    uint32_t list[16];
    uint32_t n = proc::group_list(proc::cred(), list);
    check(proc::cred().ruid == 0 && proc::cred().euid == 0 && proc::cred().svuid == 0 &&
              proc::cred().rgid == 501 && proc::cred().egid == 501 && proc::cred().svgid == 501 &&
              proc::cred().sugid && n == 4 && list[0] == 501 && list[1] == 1 && list[2] == 2 &&
              list[3] == 80 && !proc::in_group(proc::cred(), 0, 501),
          "adopt_posix_cred with GID replaces primary group, drops parent wheel (0), preserves sugid=true");

    // GID present in supplementary groups swaps with old primary (XNU kauth_cred_change_egid).
    reset_root_with_groups();
    cred::SpawnPosixCred gid_swap{};
    gid_swap.flags = cred::kSpawnCredGid;
    gid_swap.gid = 80;
    proc::adopt_posix_cred(proc::cred(), gid_swap);
    n = proc::group_list(proc::cred(), list);
    check(proc::cred().rgid == 80 && proc::cred().egid == 80 && proc::cred().svgid == 80 &&
              n == 4 && list[0] == 80 && list[1] == 1 && list[2] == 2 && list[3] == 0 &&
              proc::in_group(proc::cred(), 0, 80),
          "adopt_posix_cred with GID in supplementary list swaps primary group as XNU does");

    // GID on a credential with no supplementary groups keeps ngroups == 0.
    proc::cred() = {0, 0, 0, 0, 0, 0, false};
    proc::adopt_posix_cred(proc::cred(), gid_only);
    n = proc::group_list(proc::cred(), list);
    check(proc::cred().egid == 501 && proc::cred().ngroups == 0 && n == 1 && list[0] == 501,
          "adopt_posix_cred with GID and no supplementary groups keeps ngroups zero");

    // GROUPS alone sets egid = groups[0] so parent wheel (gid 0) is not retained.
    reset_root_with_groups();
    cred::SpawnPosixCred groups_only{};
    groups_only.flags = cred::kSpawnCredGroups;
    groups_only.ngroups = 2;
    groups_only.groups[0] = 20;
    groups_only.groups[1] = 80;
    proc::adopt_posix_cred(proc::cred(), groups_only);
    n = proc::group_list(proc::cred(), list);
    check(proc::cred().rgid == 0 && proc::cred().egid == 20 && proc::cred().svgid == 0 &&
              n == 2 && list[0] == 20 && list[1] == 80 && !proc::in_group(proc::cred(), 0, 20),
          "adopt_posix_cred with GROUPS alone sets egid=groups[0] and drops parent gid 0");

    // GID + GROUPS where groups[0] != gid: rgid/svgid follow GID while egid follows groups[0].
    reset_root_with_groups();
    cred::SpawnPosixCred gid_and_diff_groups{};
    gid_and_diff_groups.flags = cred::kSpawnCredGid | cred::kSpawnCredGroups;
    gid_and_diff_groups.gid = 501;
    gid_and_diff_groups.ngroups = 3;
    gid_and_diff_groups.groups[0] = 20;
    gid_and_diff_groups.groups[1] = 80;
    gid_and_diff_groups.groups[2] = 12;
    proc::adopt_posix_cred(proc::cred(), gid_and_diff_groups);
    n = proc::group_list(proc::cred(), list);
    check(proc::cred().rgid == 501 && proc::cred().egid == 20 && proc::cred().svgid == 501 &&
              n == 3 && list[0] == 20 && list[1] == 80 && list[2] == 12 &&
              !proc::in_group(proc::cred(), 501, 20),
          "adopt_posix_cred with GID != groups[0] sets rgid/svgid=gid and egid=groups[0]");

    // 16 distinct groups preserve all 16 entries without evicting the last one.
    reset_root_with_groups();
    cred::SpawnPosixCred full16{};
    full16.flags = cred::kSpawnCredGid | cred::kSpawnCredGroups;
    full16.gid = 501;
    full16.ngroups = 16;
    for (uint32_t i = 0; i < 16; ++i) full16.groups[i] = 100 + i;
    proc::adopt_posix_cred(proc::cred(), full16);
    n = proc::group_list(proc::cred(), list);
    check(proc::cred().egid == 100 && n == 16 && list[0] == 100 && list[15] == 115 &&
              proc::in_group(proc::cred(), 115, 100),
          "adopt_posix_cred keeps all 16 groups when egid follows groups[0]");

    // UID + GID + GROUPS together replaces the groups, repeats included, and drops root cleanly.
    reset_root_with_groups();
    cred::SpawnPosixCred all{};
    all.flags = cred::kSpawnCredUid | cred::kSpawnCredGid | cred::kSpawnCredGroups;
    all.uid = 501;
    all.gid = 20;
    all.ngroups = 4;
    all.groups[0] = 20;
    all.groups[1] = 80;
    all.groups[2] = 20;
    all.groups[3] = 12;
    proc::adopt_posix_cred(proc::cred(), all);
    n = proc::group_list(proc::cred(), list);
    check(proc::cred().ruid == 501 && proc::cred().euid == 501 && proc::cred().svuid == 501 &&
              proc::cred().rgid == 20 && proc::cred().egid == 20 && proc::cred().svgid == 20 &&
              groups_are(proc::cred(), {20, 80, 20, 12}) && n == 4 && !proc::in_group(proc::cred(), 0, 20),
          "adopt_posix_cred with UID+GID+GROUPS drops root and replaces groups cleanly");

    // ngroups == 0 sets egid = 0 and clears supplementary groups (XNU setgroups_internal).
    cred::SpawnPosixCred clear_groups{};
    clear_groups.flags = cred::kSpawnCredGid | cred::kSpawnCredGroups;
    clear_groups.gid = 501;
    clear_groups.ngroups = 0;
    proc::adopt_posix_cred(proc::cred(), clear_groups);
    n = proc::group_list(proc::cred(), list);
    check(proc::cred().rgid == 501 && proc::cred().egid == 0 && proc::cred().svgid == 501 &&
              groups_are(proc::cred(), {0}) && n == 1 && list[0] == 0 &&
              !proc::in_group(proc::cred(), 80, 0),
          "adopt_posix_cred with zero groups sets egid=0 and clears supplementary groups");

    // KAUTH_UID_NONE / KAUTH_GID_NONE leave their axis unchanged; UINT32_MAX applies literally.
    reset_root_with_groups();
    cred::SpawnPosixCred none_ids{};
    none_ids.flags = cred::kSpawnCredUid | cred::kSpawnCredGid;
    none_ids.uid = proc::kAuthIdNone;
    none_ids.gid = proc::kAuthIdNone;
    proc::adopt_posix_cred(proc::cred(), none_ids);
    check(proc::cred().euid == 0 && proc::cred().egid == 0,
          "adopt_posix_cred treats KAUTH_UID_NONE and KAUTH_GID_NONE as no-op");

    cred::SpawnPosixCred max_ids{};
    max_ids.flags = cred::kSpawnCredUid | cred::kSpawnCredGid;
    max_ids.uid = UINT32_MAX;
    max_ids.gid = UINT32_MAX;
    proc::adopt_posix_cred(proc::cred(), max_ids);
    check(proc::cred().ruid == UINT32_MAX && proc::cred().euid == UINT32_MAX &&
              proc::cred().rgid == UINT32_MAX && proc::cred().egid == UINT32_MAX,
          "adopt_posix_cred writes UINT32_MAX literally as XNU setuid/setgid does");

    // kSpawnCredLogin-only and zero-flags leave credentials unchanged.
    reset_root_with_groups();
    cred::SpawnPosixCred login_only{};
    login_only.flags = cred::kSpawnCredLogin;
    login_only.uid = 999;
    login_only.gid = 999;
    proc::adopt_posix_cred(proc::cred(), login_only);
    check(proc::cred().euid == 0 && proc::cred().egid == 0 &&
              groups_are(proc::cred(), {0, 1, 2, 80}),
          "adopt_posix_cred with login-only flag leaves uid/gid/groups unchanged");

    // Concurrent lock-free group_list reads during adopt_posix_cred must never observe a
    // torn (egid, groups[]) combination, including GID+GROUPS (n=1 vs n=16 with gid!=groups[0])
    // and GID-only primary-group replacement/swap.
    {
      reset_root_with_groups();
      cred::SpawnPosixCred set_empty{};
      set_empty.flags = cred::kSpawnCredGid | cred::kSpawnCredGroups;
      set_empty.gid = 501;
      set_empty.ngroups = 0;
      cred::SpawnPosixCred set_full{};
      set_full.flags = cred::kSpawnCredGid | cred::kSpawnCredGroups;
      set_full.gid = 502;
      set_full.ngroups = 16;
      for (uint32_t i = 0; i < 16; ++i) set_full.groups[i] = 100 + i;
      proc::adopt_posix_cred(proc::cred(), set_empty);
      std::atomic<bool> stop{false};
      std::thread writer([&] {
        for (int i = 0; i < 200000; ++i)
          proc::adopt_posix_cred(proc::cred(), (i & 1) ? set_full : set_empty);
        stop.store(true, std::memory_order_release);
      });
      bool torn = false;
      while (!stop.load(std::memory_order_acquire)) {
        uint32_t snap[16];
        const uint32_t cnt = proc::group_list(proc::cred(), snap);
        const bool is_empty = cnt == 1 && snap[0] == 0;
        bool is_full = cnt == 16;
        for (uint32_t i = 0; is_full && i < 16; ++i) is_full &= snap[i] == 100 + i;
        torn |= !(is_empty || is_full);
      }
      writer.join();
      check(!torn, "concurrent group_list during GID+GROUPS adopt never sees torn egid/groups");

      reset_root_with_groups();
      cred::SpawnPosixCred swap_a{};
      swap_a.flags = cred::kSpawnCredGid;
      swap_a.gid = 80;
      cred::SpawnPosixCred swap_b{};
      swap_b.flags = cred::kSpawnCredGid;
      swap_b.gid = 0;
      stop.store(false, std::memory_order_relaxed);
      std::thread gid_writer([&] {
        for (int i = 0; i < 200000; ++i)
          proc::adopt_posix_cred(proc::cred(), (i & 1) ? swap_b : swap_a);
        stop.store(true, std::memory_order_release);
      });
      bool gid_torn = false;
      while (!stop.load(std::memory_order_acquire)) {
        uint32_t snap[16];
        const uint32_t cnt = proc::group_list(proc::cred(), snap);
        const bool is_a = cnt == 4 && snap[0] == 80 && snap[1] == 1 && snap[2] == 2 && snap[3] == 0;
        const bool is_b = cnt == 4 && snap[0] == 0 && snap[1] == 1 && snap[2] == 2 && snap[3] == 80;
        gid_torn |= !(is_a || is_b);
      }
      gid_writer.join();
      check(!gid_torn, "concurrent group_list during GID-only swap never sees torn egid/groups");
    }
  }

  printf("proccredtest: %s\n", failures ? "FAILED" : "all ok");
  return failures ? 1 : 0;
}
