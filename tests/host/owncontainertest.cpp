// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of consuming com.apple.sandbox.container tokens (kernel/bsd.cpp calls 5 and 6):
// the first token assigns a process's own container; a second valid token for another app's
// container keeps the original own container, acts only as a sandbox extension, and leaves a
// third container denied.
//   scripts/test-host.sh
#include <unistd.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/proc.h"
#include "../../kernel/sandbox.h"
#include "../../kernel/shm.h"
#include "../../kernel/trap.h"

namespace idroid {
uint32_t g_log_mask = 0;
char g_exe_path[1024];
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
}  // namespace idroid

namespace idroid::trap {
bool entitlement(const char*, const char*, char*, size_t) { return false; }
}  // namespace idroid::trap

using namespace idroid;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok   %s\n", what);
  }
}

static bool issue_and_consume_token(int32_t pid, const char* path, int64_t* handle_out,
                                    char* cpath_out, size_t cpath_cap) {
  char tok[sandbox::kMaxTokenLen];
  if (sandbox::issue_extension("com.apple.sandbox.container", 0, path, 0, pid, tok, sizeof tok)) {
    return false;
  }
  proc::issue_container(pid, path);
  if (sandbox::consume_extension(tok, strlen(tok) + 1, handle_out, cpath_out, cpath_cap)) {
    return false;
  }
  return cpath_out[0] != '\0';
}

static bool issue_and_consume_container(int32_t pid, const char* path, int64_t* handle_out) {
  char cpath[sandbox::kMaxSubjectLen] = {};
  if (!issue_and_consume_token(pid, path, handle_out, cpath, sizeof cpath)) return false;
  sandbox::assign_container(*handle_out, cpath);
  return true;
}

int main() {
  static constexpr char kAppA[] = "/private/var/mobile/Containers/Data/Application/UUID-A";
  static constexpr char kAppB[] = "/private/var/mobile/Containers/Data/Application/UUID-B";
  static constexpr char kAppC[] = "/private/var/mobile/Containers/Data/Application/UUID-C";
  static constexpr char kFileA[] =
      "/private/var/mobile/Containers/Data/Application/UUID-A/Documents/a";
  static constexpr char kFileB[] =
      "/private/var/mobile/Containers/Data/Application/UUID-B/Documents/b";
  static constexpr char kFileC[] =
      "/private/var/mobile/Containers/Data/Application/UUID-C/Documents/c";

  shm::init();
  sandbox::init();
  proc::init_first(getpid());
  const int32_t pid = proc::self_pid();
  char got[sandbox::kMaxPathLen] = {};

  check(!proc::has_container(), "process starts without a container");

  // First container token assigns the process's own container.
  int64_t h_a = -1;
  check(issue_and_consume_container(pid, kAppA, &h_a) && h_a > 0,
        "issue and consume first container token (A)");
  check(proc::has_container() && proc::self_container(got, sizeof got) && strcmp(got, kAppA) == 0,
        "first container token sets own container to A");

  // Check access policy as non-root mobile user (UID 501).
  check(proc::assume_identity(501, 501) == 0, "assume mobile identity (UID 501)");
  check(!sandbox::guest_path_denied(kFileA, true), "own container A is allowed");
  check(sandbox::guest_path_denied(kFileB, false), "container B is denied before token");
  check(sandbox::guest_path_denied(kFileC, false), "container C is denied before token");

  // Switch back to root only to issue the second token, matching containermanagerd.
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0,
        "restore root identity to issue second token");
  int64_t h_b = -1;
  check(issue_and_consume_container(pid, kAppB, &h_b) && h_b > 0,
        "issue and consume second container token (B)");
  check(proc::self_container(got, sizeof got) && strcmp(got, kAppA) == 0,
        "second container token keeps own container as A");

  check(proc::assume_identity(501, 501) == 0, "re-assume mobile identity (UID 501)");
  check(!sandbox::guest_path_denied(kFileA, true), "own container A stays allowed");
  check(!sandbox::guest_path_denied(kFileB, false), "second container B read allowed as extension");
  check(!sandbox::guest_path_denied(kFileB, true), "second container B write allowed as extension");
  check(sandbox::guest_path_denied(kFileC, false), "third container C remains denied (read)");
  check(sandbox::guest_path_denied(kFileC, true), "third container C remains denied (write)");

  check(sandbox::release_extension(h_b) == 0, "release second container extension");
  check(!sandbox::guest_path_denied(kFileA, true), "own container A remains allowed after release");
  check(sandbox::guest_path_denied(kFileB, false), "container B is denied after releasing extension");
  check(sandbox::guest_path_denied(kFileC, false), "third container C stays denied after release");

  // Token for the already-own container keeps it as own; releasing its handle changes nothing.
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0,
        "restore root identity for same-container token");
  int64_t h_a2 = -1;
  check(issue_and_consume_container(pid, kAppA, &h_a2) && h_a2 > 0,
        "issue and consume token for already-own container (A)");
  check(proc::self_container(got, sizeof got) && strcmp(got, kAppA) == 0,
        "same-container token keeps own container as A");
  check(sandbox::release_extension(h_a2) == 0, "release same-container handle");
  check(proc::assume_identity(501, 501) == 0, "re-assume mobile identity after same-container release");
  check(!sandbox::guest_path_denied(kFileA, true),
        "own container A stays allowed after releasing same-container token");

  // Race: process has no container when consuming token for B, then set_container sets A
  // before assign_container runs. A must stay own container, B becomes a RW extension.
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0,
        "restore root identity for consume/set_container race");
  check(proc::set_container(pid, nullptr) && !proc::has_container(),
        "clear container before race scenario");
  int64_t h_race = -1;
  char cpath_race[sandbox::kMaxSubjectLen] = {};
  check(issue_and_consume_token(pid, kAppB, &h_race, cpath_race, sizeof cpath_race) && h_race > 0,
        "consume token for B while process has no container");
  check(proc::set_container(pid, kAppA), "set own container to A before assign_container");
  sandbox::assign_container(h_race, cpath_race);
  check(proc::self_container(got, sizeof got) && strcmp(got, kAppA) == 0,
        "race keeps own container as A");
  check(proc::assume_identity(501, 501) == 0, "assume mobile identity after race");
  check(!sandbox::guest_path_denied(kFileA, true), "race leaves own container A allowed");
  check(!sandbox::guest_path_denied(kFileB, false), "race grants read extension on B");
  check(!sandbox::guest_path_denied(kFileB, true), "race grants write extension on B");
  check(sandbox::guest_path_denied(kFileC, false), "race keeps third container C denied");
  check(sandbox::release_extension(h_race) == 0, "release race extension handle");
  check(sandbox::guest_path_denied(kFileB, false), "container B denied after releasing race handle");

  // Handle released before assign_container runs must not grant access to B.
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0,
        "restore root identity for pre-released handle scenario");
  int64_t h_early = -1;
  char cpath_early[sandbox::kMaxSubjectLen] = {};
  check(issue_and_consume_token(pid, kAppB, &h_early, cpath_early, sizeof cpath_early) && h_early > 0,
        "consume token for B before early release");
  check(sandbox::release_extension(h_early) == 0, "release handle before assign_container");
  sandbox::assign_container(h_early, cpath_early);
  check(proc::self_container(got, sizeof got) && strcmp(got, kAppA) == 0,
        "early release keeps own container as A");
  check(proc::assume_identity(501, 501) == 0, "assume mobile identity after early release");
  check(!sandbox::guest_path_denied(kFileA, true), "own container A stays allowed after early release");
  check(sandbox::guest_path_denied(kFileB, false), "early-released handle grants no read on B");
  check(sandbox::guest_path_denied(kFileB, true), "early-released handle grants no write on B");

  // Long subject (>511 bytes) must not be truncated to a 511-byte prefix.
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0,
        "restore root identity for long container subject");
  char long_dir[sandbox::kMaxSubjectLen] = {};
  size_t base_len = snprintf(long_dir, sizeof long_dir, "%s/", kAppB);
  static constexpr size_t kLongLen = 600;
  memset(long_dir + base_len, 'x', kLongLen - base_len);
  long_dir[kLongLen] = '\0';
  char prefix_511[512] = {};
  memcpy(prefix_511, long_dir, 511);
  prefix_511[511] = '\0';
  char sibling_511[512] = {};
  memcpy(sibling_511, prefix_511, 512);
  sibling_511[510] = 'y';
  char long_sibling[sandbox::kMaxSubjectLen] = {};
  memcpy(long_sibling, long_dir, kLongLen + 1);
  long_sibling[kLongLen - 1] = 'y';

  int64_t h_long = -1;
  check(issue_and_consume_container(pid, long_dir, &h_long) && h_long > 0,
        "issue and consume long (>511 byte) container token");
  check(proc::self_container(got, sizeof got) && strcmp(got, kAppA) == 0,
        "long container token keeps own container as A");
  check(proc::assume_identity(501, 501) == 0, "assume mobile identity for long subject checks");
  check(!sandbox::guest_path_denied(long_dir, false), "exact long subject read allowed");
  check(!sandbox::guest_path_denied(long_dir, true), "exact long subject write allowed");
  check(sandbox::guest_path_denied(prefix_511, false), "511-byte prefix remains denied");
  check(sandbox::guest_path_denied(sibling_511, false), "511-byte prefix sibling remains denied");
  check(sandbox::guest_path_denied(long_sibling, false), "long subject sibling remains denied");
  check(sandbox::release_extension(h_long) == 0, "release long subject extension");
  check(sandbox::guest_path_denied(long_dir, false), "long subject denied after release");

  // Over-limit subject (>= kMaxSubjectLen) must be rejected instead of granting a prefix.
  check(proc::assume_identity(proc::kAuthIdNone, proc::kAuthIdNone) == 0,
        "restore root identity for over-limit subject");
  char over_dir[sandbox::kMaxSubjectLen + 16] = {};
  size_t over_base = snprintf(over_dir, sizeof over_dir, "%s/", kAppB);
  memset(over_dir + over_base, 'z', sandbox::kMaxSubjectLen - over_base);
  over_dir[sandbox::kMaxSubjectLen] = '\0';
  char over_tok[sandbox::kMaxTokenLen];
  check(sandbox::issue_extension("com.apple.sandbox.container", 0, over_dir, 0, pid, over_tok,
                                 sizeof over_tok) != 0,
        "over-limit container subject is rejected at issue");

  if (failures) {
    printf("%d checks failed\n", failures);
    return 1;
  }
  printf("done\n");
  return 0;
}
