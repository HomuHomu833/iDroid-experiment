// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of kernel/battery.cpp: verifies pre-init safety, enable()/enabled(),
// report()/current() and full-charge estimation edge cases (including 64-bit
// scaling without overflow), wait_for_report_until() timeout and futex wakeup,
// add_interest() error rollback, watcher thread reuse, packed 84-byte
// kIOPMMessageBatteryStatusHasChanged notification delivery, dead-client pruning,
// and before_fork()/after_fork() isolation across a real fork() over shm.
//   scripts/test-host.sh
#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include "../../kernel/battery.h"
#include "../../kernel/ipc.h"
#include "../../kernel/log.h"
#include "../../kernel/shm.h"
#include "../../kernel/signals.h"

namespace {

struct RecordedNotify {
  uint64_t key;
  uint32_t msg_id;
  std::vector<uint8_t> body;
};

std::mutex g_stub_lock;
std::condition_variable g_stub_cv;
bool g_create_fail = false;
uint64_t g_next_notifier = 0x100;
uint32_t g_last_create_port = 0;
uint64_t g_last_create_node = 0;
std::vector<uint64_t> g_cancelled;
uint64_t g_fail_notify_key = 0;
std::vector<RecordedNotify> g_notifies;
int g_thread_fail_errno = 0;
std::atomic<int> g_thread_create_calls{0};
std::atomic<int> g_log_calls{0};

bool wait_notifies(size_t target, std::chrono::milliseconds timeout = std::chrono::milliseconds(2000)) {
  std::unique_lock<std::mutex> lk(g_stub_lock);
  return g_stub_cv.wait_for(lk, timeout, [&] { return g_notifies.size() >= target; });
}

size_t notify_count() {
  std::lock_guard<std::mutex> lk(g_stub_lock);
  return g_notifies.size();
}

void clear_notifies() {
  std::lock_guard<std::mutex> lk(g_stub_lock);
  g_notifies.clear();
}

bool write_all(int fd, const void* buf, size_t len) {
  const auto* p = static_cast<const uint8_t*>(buf);
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

bool read_all(int fd, void* buf, size_t len) {
  auto* p = static_cast<uint8_t*>(buf);
  while (len > 0) {
    ssize_t n = read(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return false;
    p += n;
    len -= static_cast<size_t>(n);
  }
  return true;
}

}  // namespace

namespace idroid {

void logf(const char* fmt, ...) {
  g_log_calls.fetch_add(1, std::memory_order_relaxed);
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

int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*entry)(void*), void* arg) {
  g_thread_create_calls.fetch_add(1, std::memory_order_relaxed);
  int fail = 0;
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    fail = g_thread_fail_errno;
  }
  if (fail) return fail;
  return pthread_create(t, attr, entry, arg);
}

namespace ipc {

uint64_t io_interest_create(uint32_t wake_port, uint64_t service_node) {
  std::lock_guard<std::mutex> lk(g_stub_lock);
  g_last_create_port = wake_port;
  g_last_create_node = service_node;
  if (g_create_fail) return 0;
  return g_next_notifier++;
}

void io_interest_cancel(uint64_t key) {
  std::lock_guard<std::mutex> lk(g_stub_lock);
  g_cancelled.push_back(key);
}

bool io_interest_notify(uint64_t key, uint32_t msg_id, const void* body, uint32_t size) {
  bool alive = true;
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    RecordedNotify rec{};
    rec.key = key;
    rec.msg_id = msg_id;
    const auto* bytes = static_cast<const uint8_t*>(body);
    rec.body.assign(bytes, bytes + size);
    g_notifies.push_back(std::move(rec));
    if (key == g_fail_notify_key) alive = false;
  }
  g_stub_cv.notify_all();
  return alive;
}

}  // namespace ipc
}  // namespace idroid

using namespace idroid;

namespace {

int g_failures = 0;

void check(bool cond, const char* what) {
  if (!cond) {
    fprintf(stderr, "FAIL %s\n", what);
    ++g_failures;
  } else {
    printf("ok %s\n", what);
  }
}

battery::Report make_report(int32_t percent, int32_t charge, int32_t plugged = 0,
                            int32_t status = 3) {
  battery::Report r{};
  r.percent = percent;
  r.status = status;
  r.plugged = plugged;
  r.present = 1;
  r.temperature = 315;
  r.voltage = 4120;
  r.current = plugged ? 1450 : -620;
  r.charge = charge;
  r.cycles = 42;
  return r;
}

bool check_interest_body(const RecordedNotify& rec, uint64_t expected_key,
                         const uint64_t expected_refs[8]) {
  if (rec.key != expected_key) return false;
  if (rec.msg_id != 53) return false;
  if (rec.body.size() != 84) return false;

  uint32_t content_size = 0;
  uint32_t notification_type = 0;
  uint64_t refs[8]{};
  uint32_t message = 0;
  uint64_t argument = 0;

  memcpy(&content_size, rec.body.data() + 0, sizeof content_size);
  memcpy(&notification_type, rec.body.data() + 4, sizeof notification_type);
  memcpy(refs, rec.body.data() + 8, sizeof refs);
  memcpy(&message, rec.body.data() + 72, sizeof message);
  memcpy(&argument, rec.body.data() + 76, sizeof argument);

  return content_size == 12 &&
         notification_type == 160 &&
         memcmp(refs, expected_refs, sizeof refs) == 0 &&
         message == 0xe0024100u &&
         argument == 0;
}

void test_init_enable_and_wait() {
  using Clock = std::chrono::steady_clock;

  check(!battery::enabled(), "enabled() is false before battery::init()");

  shm::init();
  battery::init();

  check(!battery::enabled(), "enabled() is false after init() before enable()");

  battery::Report out = make_report(99, 9999);
  int64_t full = 12345;
  check(!battery::current(&out, &full) && out.percent == 99 && full == 12345,
        "current() returns false and leaves outputs untouched before first report");

  battery::enable();
  check(battery::enabled(), "enabled() is true after enable() before first report");

  // Past deadline returns false immediately without blocking.
  const auto past_start = Clock::now();
  const bool past_ok = battery::wait_for_report_until(past_start - std::chrono::milliseconds(5));
  const auto past_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - past_start).count();
  check(!past_ok && past_ms < 200, "wait_for_report_until returns false promptly for past deadline");

  // Short future deadline times out without a report and does not return early.
  const auto to_start = Clock::now();
  const auto to_deadline = to_start + std::chrono::milliseconds(20);
  const bool to_ok = battery::wait_for_report_until(to_deadline);
  const auto to_end = Clock::now();
  const auto to_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(to_end - to_start).count();
  check(!to_ok && to_end >= to_deadline && to_ms < 500,
        "wait_for_report_until waits until deadline and times out when no report arrives");

  // Background report wakes wait_for_report_until via shared futex well before timeout.
  const auto wake_start = Clock::now();
  const battery::Report first = make_report(50, 2000, 1, battery::kStatusCharging);
  std::thread poster([first] {
    usleep(25000);
    battery::report(first);
  });
  const bool woke = battery::wait_for_report_until(wake_start + std::chrono::milliseconds(2000));
  const auto wake_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - wake_start).count();
  poster.join();
  check(woke && wake_ms < 500, "wait_for_report_until wakes on first report before timeout");

  check(battery::current(&out, &full) &&
            memcmp(&out, &first, sizeof out) == 0 &&
            full == 4000,
        "current() returns first report fields and estimates full_charge");
  check(g_log_calls.load(std::memory_order_relaxed) == 1,
        "first report logs initial battery summary once");

  // Once a report exists, even a past deadline returns true immediately.
  check(battery::wait_for_report_until(Clock::now() - std::chrono::seconds(1)),
        "wait_for_report_until returns true immediately after first report");
  check(battery::wait_for_report(), "wait_for_report returns true once a report exists");
}

void test_full_charge_edge_cases() {
  battery::Report out{};
  int64_t full = 0;

  // Subsequent valid reading updates full_charge and does not re-log the initial summary.
  battery::report(make_report(80, 3600, 0, 3));
  check(battery::current(&out, &full) && out.percent == 80 && out.charge == 3600 && full == 4500,
        "subsequent valid report updates reading and full_charge");
  check(g_log_calls.load(std::memory_order_relaxed) == 1,
        "subsequent reports do not repeat first-report log");

  // Unknown charge (-1) preserves prior full_charge.
  battery::report(make_report(75, -1));
  check(battery::current(&out, &full) && out.percent == 75 && out.charge == -1 && full == 4500,
        "unknown charge (-1) preserves previous full_charge");

  // Zero percent must not divide by zero and must preserve prior full_charge.
  battery::report(make_report(0, 1200));
  check(battery::current(&out, &full) && out.percent == 0 && out.charge == 1200 && full == 4500,
        "zero percent avoids division by zero and preserves previous full_charge");

  // Large charge values use 64-bit multiplication without 32-bit overflow (30000000 * 100 > INT32_MAX).
  battery::report(make_report(50, 30000000));
  check(battery::current(&out, &full) && full == 60000000,
        "full_charge scales in 64 bits without 32-bit overflow");
}

void test_interest_errors_delivery_and_pruning() {
  const uint64_t refs_a[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
  const uint64_t refs_b[8] = {0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8};

  // 1. io_interest_create failure returns 0 without starting watcher thread.
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    g_create_fail = true;
  }
  const uint64_t failed_create = battery::add_interest(0x101, refs_a, 0x201);
  uint32_t last_port = 0;
  uint64_t last_node = 0;
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    g_create_fail = false;
    last_port = g_last_create_port;
    last_node = g_last_create_node;
  }
  check(failed_create == 0 && g_thread_create_calls.load(std::memory_order_relaxed) == 0 &&
            last_port == 0x101 && last_node == 0x201,
        "add_interest returns 0 without spawning watcher when io_interest_create fails");

  // 2. create_host_thread failure cancels notifier, logs once, and leaves watcher unstarted.
  const int logs_before = g_log_calls.load(std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    g_thread_fail_errno = EAGAIN;
    g_cancelled.clear();
  }
  const uint64_t failed_thread = battery::add_interest(0x102, refs_a, 0x202);
  bool cancelled_ok = false;
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    g_thread_fail_errno = 0;
    cancelled_ok = g_cancelled.size() == 1 && g_cancelled[0] == 0x100;
  }
  check(failed_thread == 0 && cancelled_ok &&
            g_log_calls.load(std::memory_order_relaxed) == logs_before + 1,
        "add_interest cancels notifier and logs when watcher thread creation fails");

  // 3. Register two clients: first spawns watch_main, second reuses it.
  g_thread_create_calls.store(0, std::memory_order_relaxed);
  clear_notifies();
  const uint64_t key_a = battery::add_interest(0x103, refs_a, 0x203);
  const uint64_t key_b = battery::add_interest(0x104, refs_b, 0x204);
  check(key_a != 0 && key_b != 0 && key_a != key_b &&
            g_thread_create_calls.load(std::memory_order_relaxed) == 1,
        "two clients get distinct notifiers and share one watcher thread");

  // Existing reading must not spuriously fire notifications before a new report arrives.
  usleep(30000);
  check(notify_count() == 0, "registration at current generation does not spuriously fire");

  // 4. Posting a new report notifies both clients with exact 84-byte InterestBody.
  battery::report(make_report(64, 3200, 0, 3));
  check(wait_notifies(2), "new report wakes watcher and notifies both clients");
  bool body_a_ok = false, body_b_ok = false;
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    if (g_notifies.size() == 2) {
      body_a_ok = check_interest_body(g_notifies[0], key_a, refs_a);
      body_b_ok = check_interest_body(g_notifies[1], key_b, refs_b);
    }
  }
  check(body_a_ok && body_b_ok,
        "notifications carry exact 84-byte packed InterestBody and client refs");

  // 5. Dead client returning false from io_interest_notify is pruned; live client keeps receiving.
  clear_notifies();
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    g_fail_notify_key = key_a;
  }
  battery::report(make_report(63, 3150, 0, 3));
  check(wait_notifies(2), "first report after client A death attempts A and delivers to B");

  clear_notifies();
  battery::report(make_report(62, 3100, 0, 3));
  check(wait_notifies(1), "subsequent report delivers to surviving client B");
  usleep(20000);
  bool pruned_ok = false;
  {
    std::lock_guard<std::mutex> lk(g_stub_lock);
    g_fail_notify_key = 0;
    pruned_ok = g_notifies.size() == 1 && check_interest_body(g_notifies[0], key_b, refs_b);
  }
  check(pruned_ok, "dead client A is pruned and never notified again");

  // 6. Fork safety: before_fork()/after_fork() isolates child clients and preserves parent's.
  int ready_pipe[2]{-1, -1};
  int result_pipe[2]{-1, -1};
  check(pipe(ready_pipe) == 0 && pipe(result_pipe) == 0, "created fork synchronization pipes");
  if (ready_pipe[0] < 0 || result_pipe[0] < 0) return;

  clear_notifies();
  fflush(stdout);
  fflush(stderr);
  battery::before_fork();
  const pid_t pid = fork();
  if (pid == 0) {
    shm::reset_after_fork();
    battery::after_fork(true);
    close(ready_pipe[0]);
    close(result_pipe[0]);

    g_thread_create_calls.store(0, std::memory_order_relaxed);
    clear_notifies();
    const uint64_t refs_c[8] = {0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8};
    const uint64_t key_c = battery::add_interest(0x301, refs_c, 0x401);
    const bool child_spawned =
        (key_c != 0 && g_thread_create_calls.load(std::memory_order_relaxed) == 1);

    // Let parent post a cross-process battery report.
    const char go = 'G';
    if (!write_all(ready_pipe[1], &go, 1)) _exit(2);

    const bool child_notified = wait_notifies(1);
    usleep(20000);
    bool child_only_c = false;
    {
      std::lock_guard<std::mutex> lk(g_stub_lock);
      child_only_c = g_notifies.size() == 1 && check_interest_body(g_notifies[0], key_c, refs_c);
    }

    battery::Report child_out{};
    int64_t child_full = 0;
    const bool child_current_ok = battery::current(&child_out, &child_full) &&
                                  child_out.percent == 91 &&
                                  child_out.charge == 4550 &&
                                  child_full == 5000;

    const uint8_t ok = (child_spawned && child_notified && child_only_c && child_current_ok) ? 1 : 0;
    if (!write_all(result_pipe[1], &ok, 1)) _exit(3);
    close(ready_pipe[1]);
    close(result_pipe[1]);
    _exit(ok ? 0 : 1);
  }

  battery::after_fork(false);
  close(ready_pipe[1]);
  close(result_pipe[1]);

  check(pid > 0, "fork() succeeded");
  if (pid > 0) {
    char go = 0;
    check(read_all(ready_pipe[0], &go, 1) && go == 'G', "child registered fresh interest after fork");

    battery::report(make_report(91, 4550, 1, battery::kStatusCharging));

    // Parent's surviving client B must still be notified after after_fork(false).
    check(wait_notifies(1), "parent watcher continues notifying surviving client after fork");
    bool parent_b_ok = false;
    {
      std::lock_guard<std::mutex> lk(g_stub_lock);
      parent_b_ok = g_notifies.size() == 1 && check_interest_body(g_notifies[0], key_b, refs_b);
    }
    check(parent_b_ok, "parent received intact notification for client B after fork");

    uint8_t child_ok = 0;
    const bool got_result = read_all(result_pipe[0], &child_ok, 1);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    check(got_result && child_ok == 1 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "child cleared inherited clients, restarted watcher, and received cross-process shm report");
  }
  close(ready_pipe[0]);
  close(result_pipe[0]);
}

}  // namespace

int main() {
  test_init_enable_and_wait();
  test_full_charge_edge_cases();
  test_interest_errors_delivery_and_pruning();

  if (g_failures) {
    fprintf(stderr, "%d failed\n", g_failures);
    return 1;
  }
  printf("done\n");
  return 0;
}
