// SPDX-License-Identifier: GPL-3.0-or-later

// The setuid family's rules for one id axis (user or group), as XNU has them
// (bsd/kern/kern_prot.c: setuid, seteuid, setreuid, and the gid twins that share their
// rules): the superuser sets any id, and setuid/setgid all three of them; another process
// only moves between the ids its credential already has, and setreuid/setregid also makes
// the saved id the new effective one when neither id asked for is it.
#pragma once
#include <cstdint>

namespace idroid::cred {

// (uid_t)-1 and (gid_t)-1: this id of setreuid/setregid is not changed.
inline constexpr uint32_t kNone = 0xffffffffu;

// One axis of a process's credential: the real, effective and saved id.
struct Ids {
  uint32_t real, eff, saved;
};

// The system call whose rule applies: setuid/setgid, seteuid/setegid, or
// setreuid/setregid.
enum Which : int { kSet, kSetEffective, kSetBoth };

// Applies one to ids. a is the id (setuid, seteuid) or the real id (setreuid), b the
// effective id of setreuid (kNone: keep it). privileged is whether the caller is the
// superuser, whose effective id is 0. Returns false when XNU answers EPERM, and ids is
// then as it was.
bool set_ids(Ids& ids, Which which, uint32_t a, uint32_t b, bool privileged);

// A set-user-ID or set-group-ID image moves the effective id to the file's owner/group when
// its bit is set. Darwin exec then copies the resulting effective id into the saved id; the
// real id stays. Bits not set leave the effective id unchanged, but saved still follows it.
void exec_setid(Ids& ids, uint32_t file_id, bool setid_bit);

// POSIX credential overrides passed in struct _posix_spawn_args_desc
// (XNU bsd/sys/spawn_internal.h: struct _posix_spawn_posix_cred_info, 340 bytes)
// for posix_spawnattr_set_{uid,gid,groups,login}_np.
inline constexpr uint32_t kSpawnCredUid = 0x00010000u;     // POSIX_SPAWN_POSIX_CRED_UID
inline constexpr uint32_t kSpawnCredGid = 0x00020000u;     // POSIX_SPAWN_POSIX_CRED_GID
inline constexpr uint32_t kSpawnCredGroups = 0x00040000u;  // POSIX_SPAWN_POSIX_CRED_GROUPS
inline constexpr uint32_t kSpawnCredLogin = 0x00080000u;   // POSIX_SPAWN_POSIX_CRED_LOGIN
inline constexpr uint32_t kMaxGroups = 16;                 // Darwin NGROUPS / NGROUPS_MAX

struct SpawnPosixCred {
  uint32_t flags;
  uint32_t uid;
  uint32_t gid;
  uint32_t ngroups;
  uint32_t groups[kMaxGroups];
  uint32_t gmuid;
  char login[256];
};
static_assert(sizeof(SpawnPosixCred) == 340);

// Copies up to kMaxGroups unique GIDs from gids[0..n) into out, preserving first-seen order
// and zeroing trailing slots. Returns the count written.
inline uint32_t dedup_groups(const uint32_t* gids, uint32_t n, uint32_t out[kMaxGroups]) {
  uint32_t k = 0;
  for (uint32_t i = 0; i < n && i < kMaxGroups; ++i) {
    bool dup = false;
    for (uint32_t j = 0; j < k; ++j) dup |= out[j] == gids[i];
    if (!dup) out[k++] = gids[i];
  }
  for (uint32_t i = k; i < kMaxGroups; ++i) out[i] = 0;
  return k;
}

// Whether a copied-in _posix_spawn_posix_cred_info block has valid field bounds.
inline bool valid_spawn_cred(const SpawnPosixCred& info) {
  return !(info.flags & kSpawnCredGroups) || info.ngroups <= kMaxGroups;
}

// Updates a primary-first group list when the effective GID changes (XNU
// kauth_cred_change_egid): if new_egid is already in groups[1..n), swaps it into
// groups[0]; otherwise replaces groups[0] so the old primary group is not left behind.
inline void change_egid_groups(uint32_t groups[kMaxGroups], uint32_t n, uint32_t new_egid) {
  if (n == 0 || groups[0] == new_egid) return;
  for (uint32_t i = 1; i < n && i < kMaxGroups; ++i) {
    if (groups[i] == new_egid) {
      groups[i] = groups[0];
      groups[0] = new_egid;
      return;
    }
  }
  groups[0] = new_egid;
}

}  // namespace idroid::cred
