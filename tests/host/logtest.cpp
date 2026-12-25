// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of kernel/log.cpp:
// - log_program() comma-separated exact matching, partial-name rejection, kDetail stripping,
//   preservation of non-detail bits, empty g_log_only no-op, and g_log_full_mask() snapshot
// - log_init() regular-file O_APPEND dup3 isolation and non-regular fallback
// - is_log_file() by fd and by path (matching file, different file, non-regular kLogFd)
// - vlogf() / logf() formatting, auto-newline appending, existing-newline preservation,
//   and truncation safely inside the 4608-byte buffer
// - fatal() emits header + formatted line and exits with status 134 in a forked child
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/log.h"

using namespace idroid;

static int checks = 0;
static int failures = 0;
static int g_diag_fd = 2;

static void check(bool ok, const char* what) {
  ++checks;
  if (!ok) {
    dprintf(g_diag_fd, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static int make_temp_file(char* path_out, size_t path_len, const char* tag) {
  snprintf(path_out, path_len, "/data/local/tmp/logtest.%s.XXXXXX", tag);
  int fd = mkstemp(path_out);
  if (fd < 0) {
    snprintf(path_out, path_len, "/tmp/logtest.%s.XXXXXX", tag);
    fd = mkstemp(path_out);
  }
  if (fd < 0) {
    const char* tmpdir = getenv("TMPDIR");
    if (tmpdir && *tmpdir) {
      snprintf(path_out, path_len, "%s/logtest.%s.XXXXXX", tmpdir, tag);
      fd = mkstemp(path_out);
    }
  }
  if (fd < 0) {
    fprintf(stderr, "FATAL: mkstemp failed\n");
    exit(2);
  }
  return fd;
}

static size_t read_file_all(const char* path, char* buf, size_t cap) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  size_t total = 0;
  while (total + 1 < cap) {
    ssize_t n = read(fd, buf + total, cap - 1 - total);
    if (n <= 0) break;
    total += static_cast<size_t>(n);
  }
  buf[total] = '\0';
  close(fd);
  return total;
}

static void test_log_program_filtering() {
  constexpr uint32_t kDetail =
      static_cast<uint32_t>(Log::kTrap) | static_cast<uint32_t>(Log::kEnter) |
      static_cast<uint32_t>(Log::kVm) | static_cast<uint32_t>(Log::kPath) |
      static_cast<uint32_t>(Log::kCaller);
  constexpr uint32_t kNonDetail =
      static_cast<uint32_t>(Log::kMissing) | static_cast<uint32_t>(Log::kLoad);
  constexpr uint32_t kAll = kDetail | kNonDetail;

  // Empty g_log_only leaves mask untouched.
  g_log_mask = kAll;
  g_log_only[0] = '\0';
  log_program("SpringBoard");
  check(g_log_mask == kAll, "empty g_log_only leaves g_log_mask unchanged");

  // Single and multi-entry comma-separated matching.
  snprintf(g_log_only, sizeof g_log_only, "SpringBoard,launchd,WebContent");
  g_log_mask = kAll;
  log_program("SpringBoard");
  check(g_log_full_mask() == kAll, "g_log_full_mask captures original mask");
  check(g_log_mask == kAll, "first entry in g_log_only keeps full mask");

  log_program("launchd");
  check(g_log_mask == kAll, "middle entry in g_log_only keeps full mask");

  log_program("WebContent");
  check(g_log_mask == kAll, "last entry in g_log_only keeps full mask");

  // Non-matching and partial/prefix/superstring names strip only kDetail bits.
  log_program("backboardd");
  check(g_log_mask == kNonDetail, "non-matching program strips kDetail and keeps non-detail");

  log_program("launch");
  check(g_log_mask == kNonDetail, "prefix of listed program does not match");

  log_program("launchd2");
  check(g_log_mask == kNonDetail, "superstring of listed program does not match");

  // Re-matching restores full mask from g_full.
  log_program("launchd");
  check(g_log_mask == kAll, "subsequent matching program restores full mask");

  // Empty entry inside comma list does not match non-empty name.
  snprintf(g_log_only, sizeof g_log_only, ",foo,,bar,");
  log_program("baz");
  check(g_log_mask == kNonDetail, "empty comma segments do not match unrelated program");
  log_program("bar");
  check(g_log_mask == kAll, "valid entry surrounded by empty segments still matches");
}

static void test_log_init_and_is_log_file() {
  char p1[256], p2[256];
  int fd1 = make_temp_file(p1, sizeof p1, "main");
  int fd2 = make_temp_file(p2, sizeof p2, "other");

  int saved_stderr = dup(2);
  dup2(fd1, 2);
  log_init();

  // Verify kLogFd has O_APPEND independently of stderr.
  const int err_fl = fcntl(2, F_GETFL);
  const int log_fl = fcntl(kLogFd, F_GETFL);
  check(err_fl >= 0 && (err_fl & O_APPEND) == 0 && log_fl >= 0 && (log_fl & O_APPEND) != 0,
        "log_init opens an independent O_APPEND descriptor without changing stderr");
  check(is_log_file(fd1, nullptr), "is_log_file matches log file by fd");
  check(is_log_file(-1, p1), "is_log_file matches log file by path");
  check(!is_log_file(fd2, nullptr), "is_log_file rejects different file by fd");
  check(!is_log_file(-1, p2), "is_log_file rejects different file by path");
  check(!is_log_file(-1, "/nonexistent/idroid-logtest-missing"), "is_log_file returns false for missing path");

  // Non-regular stderr (pipe) makes is_log_file return false and still receives logf() output.
  int pfd[2];
  check(pipe(pfd) == 0, "created pipe for non-regular log test");
  dup2(pfd[1], 2);
  log_init();
  check(!is_log_file(fd1, nullptr), "is_log_file returns false when kLogFd is a pipe");
  check(!is_log_file(-1, p1), "is_log_file by path returns false when kLogFd is a pipe");
  logf("pipe fallback check");
  char pbuf[64]{};
  const int rfl = fcntl(pfd[0], F_GETFL);
  if (rfl >= 0) fcntl(pfd[0], F_SETFL, rfl | O_NONBLOCK);
  ssize_t pn = read(pfd[0], pbuf, sizeof pbuf - 1);
  check(pn > 0 && strcmp(pbuf, "pipe fallback check\n") == 0,
        "pipe fallback writes logf output to stderr pipe");
  close(pfd[0]);
  close(pfd[1]);

  dup2(saved_stderr, 2);
  close(saved_stderr);
  close(fd1);
  close(fd2);
  unlink(p1);
  unlink(p2);
}

static void test_vlogf_and_truncation() {
  char path[256];
  int fd = make_temp_file(path, sizeof path, "fmt");
  int saved_stderr = dup(2);
  dup2(fd, 2);
  log_init();

  // Seeking fd back to 0 must NOT overwrite kernel's appended line.
  logf("first line %d", 1);
  lseek(fd, 0, SEEK_SET);
  logf("second line with newline\n");
  logf("third line");

  char out[16384];
  read_file_all(path, out, sizeof out);
  check(strcmp(out, "first line 1\nsecond line with newline\nthird line\n") == 0,
        "logf appends cleanly and normalizes trailing newline");

  // Overlong line (> 4608 bytes) truncates safely and ends with newline.
  char huge[6000];
  memset(huge, 'X', sizeof huge - 1);
  huge[sizeof huge - 1] = '\0';
  logf("%s", huge);

  read_file_all(path, out, sizeof out);
  const char* last_line = strstr(out, "XXX");
  check(last_line != nullptr, "truncated overlong line was written");
  if (last_line) {
    const size_t len = strlen(last_line);
    check(len == 4607 && last_line[len - 1] == '\n',
          "overlong line truncated to 4606 chars plus trailing newline");
  }

  // Remove the formatting temp file before reusing path for the empty-message test.
  unlink(path);
  // Empty format string still emits a newline.
  int fd2 = make_temp_file(path, sizeof path, "empty");
  dup2(fd2, 2);
  log_init();
  logf("%s", "");
  read_file_all(path, out, sizeof out);
  check(strcmp(out, "\n") == 0, "empty formatted message emits a single newline");
  close(fd2);
  unlink(path);

  dup2(saved_stderr, 2);
  close(saved_stderr);
  close(fd);
}

static void test_fatal_exits_134() {
  char path[256];
  int fd = make_temp_file(path, sizeof path, "fatal");
  pid_t child = fork();
  if (child == 0) {
    dup2(fd, 2);
    log_init();
    fatal("boom code=%d", 42);
  }
  int status = 0;
  waitpid(child, &status, 0);
  check(WIFEXITED(status) && WEXITSTATUS(status) == 134, "fatal() exits with status 134");

  char out[1024];
  read_file_all(path, out, sizeof out);
  check(strstr(out, "ikernel: fatal:\nboom code=42\n") != nullptr,
        "fatal() writes header and formatted reason");

  close(fd);
  unlink(path);
}

int main() {
  g_diag_fd = dup(2);
  test_log_program_filtering();
  test_log_init_and_is_log_file();
  test_vlogf_and_truncation();
  test_fatal_exits_134();
  if (g_diag_fd >= 0 && g_diag_fd != 2) close(g_diag_fd);

  if (failures) {
    fprintf(stderr, "%d failure(s) out of %d checks\n", failures, checks);
    return 1;
  }
  printf("logtest: %d/%d checks passed\n", checks, checks);
  return 0;
}
