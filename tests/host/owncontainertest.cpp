// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of consuming com.apple.sandbox.container tokens (kernel/bsd.cpp calls 5 and 6):
// the first token assigns a process's own container; a second valid token for another app's
// container keeps the original own container, acts only as a sandbox extension, and leaves a
// third container denied.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/darwin.h"
#include "../../kernel/path.h"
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
bool copy_in(void* dst, uint64_t src, size_t n) {
  memcpy(dst, reinterpret_cast<const void*>(src), n);
  return true;
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  memcpy(reinterpret_cast<void*>(dst), src, n);
  return true;
}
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

  // macOS SIP write protection: sandbox queries and write enforcement paths agree even for root.
  {
    const char* tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
    char root_dir[path::kMax];
    snprintf(root_dir, sizeof root_dir, "%s/owncontainertest.XXXXXX", tmp);
    if (!mkdtemp(root_dir)) {
      fprintf(stderr, "FAIL create temporary guest root for SIP test (%s)\n", strerror(errno));
      ++failures;
    } else {
      char lib_dir[path::kMax], apple_dir[path::kMax], xp_file[path::kMax];
      char app_dir[path::kMax], app_file[path::kMax];
      snprintf(lib_dir, sizeof lib_dir, "%s/Library", root_dir);
      snprintf(apple_dir, sizeof apple_dir, "%s/Library/Apple", root_dir);
      snprintf(xp_file, sizeof xp_file, "%s/Library/Apple/XProtect.meta.plist", root_dir);
      snprintf(app_dir, sizeof app_dir, "%s/Applications", root_dir);
      snprintf(app_file, sizeof app_file, "%s/Applications/writable", root_dir);
      mkdir(lib_dir, 0755);
      mkdir(apple_dir, 0755);
      mkdir(app_dir, 0755);
      int fd = open(xp_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      int app_fd = open(app_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      check(fd >= 0 && app_fd >= 0, "seed SIP and writable test files on host");
      if (fd >= 0) (void)darwin::set_guest_mode(nullptr, fd, 0644);
      if (app_fd >= 0) (void)darwin::set_guest_mode(nullptr, app_fd, 0644);
      path::set_root(root_dir);
      darwin::g_macos_ssv = true;
      static constexpr char kXP[] = "/Library/Apple/XProtect.meta.plist";
      static constexpr char kXPUpdate[] = "/private/var/protected/xprotect/XProtect.bundle";
      static constexpr char kSealed[] = "/System/Library/CoreServices/Finder.app";
      check(sandbox::guest_path_denied(kXP, true), "root guest write denied on /Library/Apple");
      check(sandbox::guest_path_denied(kXPUpdate, true),
            "root guest write denied on /private/var/protected/xprotect");
      check(!sandbox::guest_path_denied(kXP, false), "root guest read allowed on /Library/Apple");
      check(sandbox::host_path_denied(xp_file, true), "root host write denied on /Library/Apple");
      check(!sandbox::host_path_denied(xp_file, false), "root host read allowed on /Library/Apple");
      check(sandbox::fd_denied(fd, true), "root fd write denied on /Library/Apple");
      check(!sandbox::fd_denied(fd, false), "root fd read allowed on /Library/Apple");
      check(sandbox::check_path_for_pid(pid, kXP, true) == sandbox::CheckResult::kDeny,
            "check_path_for_pid denies write on /Library/Apple");
      check(sandbox::check_path_for_pid(0, kXPUpdate, true) == sandbox::CheckResult::kDeny,
            "check_path_for_pid denies write on /private/var/protected/xprotect");
      check(sandbox::check_path_for_pid(pid, kXP, false) == sandbox::CheckResult::kAllow,
            "check_path_for_pid allows read on /Library/Apple");
      check(sandbox::check_path_for_pid(pid, kSealed, true) == sandbox::CheckResult::kDeny,
            "check_path_for_pid denies write on sealed /System path");
      check(!sandbox::guest_path_denied(kSealed, true),
            "sealed /System path left to is_read_only_host_path (EROFS)");
      check(!sandbox::guest_path_denied("/private/var/protected/other", true),
            "non-xprotect /private/var/protected path stays writable for root");
      char rw_tok[sandbox::kMaxTokenLen];
      check(sandbox::issue_extension("com.apple.app-sandbox.read-write", 0, kXP, 0, pid, rw_tok,
                                     sizeof rw_tok) == darwin::EPERM_,
            "issuing read-write extension for /Library/Apple returns EPERM");
      if (fd >= 0 && app_fd >= 0) {
        // Actual metadata mutation through B_fsetattrlist must be denied on SIP-protected paths
        // without leaking the held descriptor, while remaining allowed on writable paths.
        uint32_t al[6] = {5 /*ATTR_BIT_MAP_COUNT*/, 0x20000u /*ATTR_CMN_ACCESSMASK*/, 0, 0, 0, 0};
        uint32_t new_mode = 0600u;
        int probe_before = dup(fd);
        if (probe_before >= 0) close(probe_before);
        trap::Sys sip_res = trap::fsetattrlist_fd(
            fd, reinterpret_cast<uint64_t>(al), reinterpret_cast<uint64_t>(&new_mode),
            sizeof new_mode, 0);
        int probe_after = dup(fd);
        if (probe_after >= 0) close(probe_after);
        struct stat xp_st{};
        bool xp_unchanged = fstat(fd, &xp_st) == 0;
        if (xp_unchanged) {
          darwin::apply_guest_mode(xp_st, nullptr, fd);
          xp_unchanged = (xp_st.st_mode & 07777) == 0644;
        }
        check(sip_res.err == darwin::EPERM_ && xp_unchanged && probe_before == probe_after,
              "fsetattrlist denies root mode mutation on /Library/Apple without leaking fd");

        trap::Sys ok_res = trap::fsetattrlist_fd(
            app_fd, reinterpret_cast<uint64_t>(al), reinterpret_cast<uint64_t>(&new_mode),
            sizeof new_mode, 0);
        struct stat app_st{};
        bool app_changed = fstat(app_fd, &app_st) == 0;
        if (app_changed) {
          darwin::apply_guest_mode(app_st, nullptr, app_fd);
          app_changed = (app_st.st_mode & 07777) == 0600;
        }
        check(ok_res.err == 0 && app_changed,
              "fsetattrlist allows root mode mutation on writable /Applications path");
      }
      darwin::g_macos_ssv = false;
      if (app_fd >= 0) close(app_fd);
      if (fd >= 0) close(fd);
      unlink(app_file);
      unlink(xp_file);
      rmdir(app_dir);
      rmdir(apple_dir);
      rmdir(lib_dir);
      rmdir(root_dir);
    }
  }

  if (failures) {
    printf("%d checks failed\n", failures);
    return 1;
  }
  printf("done\n");
  return 0;
}
