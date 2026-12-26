// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <vector>

// A guest main thread can spend most of a refresh preparing a frame even
// when the host copies the final picture in well under a millisecond. Keep
// the busiest participating app's CPU time as a lower bound for the guest
// session. Never add overlapping work or count time asleep as work.
class GuestWork {
 public:
  using Read = bool (*)(int32_t, uint64_t*, int*);

  GuestWork() = default;
  GuestWork(const GuestWork&) = delete;
  GuestWork& operator=(const GuestWork&) = delete;
  ~GuestWork() { select(0); }

  // Only the first field counts time executing. The other two count time on
  // the run queue and scheduling events. Require the separator even on a short read.
  static bool parse_runtime(const char* buf, size_t n, uint64_t* ns) {
    uint64_t value;
    const auto result = std::from_chars(buf, buf + n, value);
    if (result.ec != std::errc{} || result.ptr == buf + n || *result.ptr != ' ') return false;
    *ns = value;
    return true;
  }

  // Keep just the active thread's descriptor. Steady-state measurement
  // takes one pread and never walks /proc or opens a file per frame.
  static bool runtime(int32_t tid, uint64_t* ns, int* cache = nullptr) {
    int fd = cache ? *cache : -1;
    if (fd < 0) {
      char path[48];
      snprintf(path, sizeof path, "/proc/%d/schedstat", tid);
      fd = open(path, O_RDONLY | O_CLOEXEC);
    }
    if (fd < 0) return false;
    char buf[96];
    const ssize_t n = pread(fd, buf, sizeof buf, 0);
    const bool valid = n > 0 && parse_runtime(buf, static_cast<size_t>(n), ns);
    if (cache && valid)
      *cache = fd;
    else {
      close(fd);
      if (cache) *cache = -1;
    }
    return valid;
  }

  // Only threads actually in the accepted guest session are eligible.
  void members(const std::vector<int32_t>& ids) {
    // Refreshing the roster must not restart a round. At low frame rates
    // the last apps could otherwise wait longer than kStaleNs every time.
    if (std::equal(ids.begin(), ids.end(), apps_.begin(), apps_.end(),
                   [](int32_t id, const Counter& c) { return id == c.id; })) return;
    size_t resume = 0;
    for (size_t i = 0; i < apps_.size(); ++i) {
      auto it = std::find(ids.begin(), ids.end(), apps_[(cursor_ + i) % apps_.size()].id);
      if (it != ids.end()) {
        resume = static_cast<size_t>(it - ids.begin());
        break;
      }
    }
    std::vector<Counter> next;
    next.reserve(ids.size());
    for (int32_t id : ids) {
      auto it = std::find_if(apps_.begin(), apps_.end(), [id](const Counter& c) { return c.id == id; });
      next.push_back(it == apps_.end() ? Counter{id} : *it);
    }
    apps_.swap(next);
    cursor_ = resume;
    if (std::find(ids.begin(), ids.end(), active_) == ids.end()) select(0);
    if (launch_id_ && std::find(ids.begin(), ids.end(), launch_id_) == ids.end()) {
      launch_id_ = 0;
      launch_until_ = -1;
    }
  }

  void forget(int32_t id) {
    for (Counter& c : apps_)
      if (c.id == id) c = Counter{id};
    if (active_ == id) select(0);
    if (launch_id_ == id) {
      launch_id_ = 0;
      launch_until_ = -1;
    }
  }

  int32_t active_id() const { return active_; }

  // Seed a newly launching app's baseline immediately so its cold-launch CPU
  // work can promote it to `active_` after kLaunchScanNs (50 ms) instead of
  // waiting a full round-robin scan across idle apps and kScanNs (500 ms).
  void prioritize(int32_t id, int64_t now, Read read_ns) {
    for (Counter& c : apps_) {
      if (c.id != id) continue;
      c.load = 0;
      launch_id_ = id;
      launch_until_ = now + kLaunchWindowNs;
      if (read_ns) {
        uint64_t count = 0;
        const bool valid = read_ns(c.id, &count, active_ == c.id ? &fd_ : nullptr);
        c.ns = count;
        c.at = now;
        c.valid = valid;
      } else {
        c.ns = 0;
        c.at = -1;
        c.valid = false;
      }
      return;
    }
  }

  // Sample at most one other candidate per report, even after an app
  // switch. A changed thread, missing count or long gap needs a fresh pair.
  int64_t sample(int64_t now, int64_t period, Read read_ns) {
    if (apps_.empty()) return 0;
    Counter* target = nullptr;
    int64_t min_dt = kScanNs;
    if (launch_id_) {
      if (now > launch_until_ || active_ == launch_id_) {
        launch_id_ = 0;
        launch_until_ = -1;
      } else {
        for (Counter& c : apps_) {
          if (c.id == launch_id_) {
            if (c.at < 0 || now - c.at >= kLaunchScanNs) {
              target = &c;
              min_dt = kLaunchScanNs;
            }
            break;
          }
        }
      }
    }
    if (!target) {
      target = &apps_[cursor_];
      cursor_ = (cursor_ + 1) % apps_.size();
    }
    Counter& scan = *target;
    const bool due = scan.at < 0 || now - scan.at >= min_dt;
    uint64_t count = 0;
    bool valid = false;
    if (due) {
      valid = read_ns(scan.id, &count, active_ == scan.id ? &fd_ : nullptr);
      const int64_t dt = now - scan.at;
      scan.load = 0;
      if (valid && scan.valid && count >= scan.ns && dt >= min_dt && dt <= kStaleNs) {
        const uint64_t busy = count - scan.ns;
        if (busy <= uint64_t(dt)) scan.load = int(1024 * busy / dt);
      }
      scan.ns = count;
      scan.at = now;
      scan.valid = valid;
      int best = 127;  // Ignore apps using less than an eighth of one CPU.
      int32_t selected = 0;
      for (const Counter& c : apps_) {
        if (c.load > best && now - c.at <= kStaleNs) {
          selected = c.id;
          best = c.load;
        }
      }
      select(selected);
      if (launch_id_ && active_ == launch_id_) {
        launch_id_ = 0;
        launch_until_ = -1;
      }
    }
    if (!active_) {
      previous_ = 0;
      return 0;
    }
    if ((!due || active_ != scan.id) && !read_ns(active_, &count, &fd_)) {
      // An exited task can still be on the roster until the next rescan.
      // Retry at the candidate scan rate instead of reopening it every frame.
      forget(active_);
      return 0;
    }
    const int64_t gap = now - previous_at_;
    const bool pair = previous_ == active_ && previous_period_ == period &&
                      period > 0 && period <= 50000000 && gap > 0 && gap <= 50000000 &&
                      gap < 4 * period && count > previous_ns_;
    const uint64_t delta = pair ? count - previous_ns_ : 0;
    previous_ = active_;
    previous_ns_ = count;
    previous_at_ = now;
    previous_period_ = period;
    // A counter reset or a delayed accounting update must not request
    // more time than could have been spent by one thread in this interval.
    return pair && delta <= uint64_t(gap) ? static_cast<int64_t>(delta) : 0;
  }

 private:
  void select(int32_t id) {
    if (active_ == id) return;
    if (fd_ >= 0) close(fd_);
    fd_ = -1;
    active_ = id;
    previous_ = 0;
  }

  static constexpr int64_t kScanNs = 500000000, kStaleNs = 2000000000;
  // Slightly below 50 ms so 3 frames at 60 Hz or 6 frames at 120 Hz (49.999998 ms)
  // do not miss the window by nanoseconds of integer division rounding.
  static constexpr int64_t kLaunchScanNs = 48000000, kLaunchWindowNs = 1500000000;
  struct Counter {
    int32_t id;
    uint64_t ns = 0;
    int64_t at = -1;
    int load = 0;
    bool valid = false;
  };
  std::vector<Counter> apps_;
  int fd_ = -1;
  size_t cursor_ = 0;
  int32_t active_ = 0, previous_ = 0;
  int32_t launch_id_ = 0;
  int64_t launch_until_ = -1;
  int64_t previous_at_ = 0, previous_period_ = 0;
  uint64_t previous_ns_ = 0;
};
