# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise async SurfaceBlockRelease and RGFX_BLOCK_RELEASE_UNHELD in gpu-host."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'gpu/host/gpu-host.cpp').read_text()


def methods(first, after):
    start = SOURCE.index(first)
    return SOURCE[start:SOURCE.index(after, start)]


HARNESS = r'''
#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#define VERBOSE(...) ((void)0)
#ifdef __APPLE__
#define pthread_setname_np(th, name) pthread_setname_np(name)
#endif

constexpr int32_t kIOReturnSuccess = 0;
constexpr int32_t kIOReturnBadArgument = -536870206;
constexpr uint32_t RGFX_CMD_BLOCK_UNSHARE = 1;
constexpr uint32_t RGFX_CMD_BLOCK_RELEASE = 2;
constexpr uint32_t RGFX_EVT_COMPLETE = 3;
constexpr uint32_t RGFX_STATUS_OK = 0;
constexpr uint32_t RGFX_STATUS_REFUSED = 1;
constexpr uint32_t RGFX_BLOCK_RELEASE_NO_CLIENT = 1u << 0;
constexpr uint32_t RGFX_BLOCK_RELEASE_UNHELD = 1u << 1;
constexpr uint64_t kSurfaceTotal = 65536;
constexpr uint64_t kSurfaceTaken = 65536;
constexpr uint64_t kSurfaceClientsAt = 16;

struct RgfxMsgHeader { uint32_t type = 0; };
struct RgfxBlockGrant {
  RgfxMsgHeader header;
  uint32_t context = 0;
  uint64_t offset = 0, size = 0;
};
struct RgfxBlockRelease {
  RgfxMsgHeader header;
  uint32_t context = 0;
  uint32_t flags = 0;
  uint64_t offset = 0, size = 0;
};
struct ControlMessage { const void* data; size_t size; };
template <typename T>
ControlMessage bytes_of(const T& v) { return {&v, sizeof v}; }

struct Client {
  uint64_t id = 1;
  uint32_t context = 7;
  int calls = 0;
  std::atomic<bool> closed{false};
  std::condition_variable wakes_changed;
};

struct SurfaceWrites {
  using List = std::vector<std::pair<uint64_t, uint64_t>>;
  void forget(List& w) { w.clear(); }
};

struct SurfaceBlock {
  uint32_t surface = 0;
  uint64_t offset = 0, size = 0, length = 4096;
  std::map<uint64_t, int> holds;
  bool making = false;
  bool releasing = false;
  bool idle = false;
  bool idle_short = false;
  bool presented = false;
  bool release_refused = false;
  bool unheld = false;
  uint32_t last_context = 0;
  std::chrono::steady_clock::time_point idle_since{};
  bool syncing = false;
  int warm_pins = 0;
  SurfaceWrites::List writes;
};

struct Host {
  struct BlockReturn {
    Client* owner;
    uint64_t seqno, offset, bytes;
  };
  static constexpr size_t kReturnSlots = 8;
  static constexpr size_t kMaxSurfaceReturns = 32;
  struct PendingSurfaceBlock {
    const Client* owner;
    uint64_t seqno, offset, bytes;
  };
  struct SurfaceReturn {
    Client* owner;
    uint32_t context;
    uint32_t surface;
    uint64_t offset;
    uint64_t seqno;
  };
  static constexpr size_t kMaxIdlePresentedBlocks = 2;
  static constexpr uint64_t kMaxIdlePresentedBytes = 256ull << 20;
  static constexpr auto kIdlePresentedTtl = std::chrono::seconds(3);
  static constexpr size_t kMaxIdleOtherBlocks = 4;
  static constexpr uint64_t kMaxIdleOtherBytes = 56ull << 20;
  static constexpr auto kIdleOtherTtl = std::chrono::milliseconds(50);
  uint8_t region_buf_[40 * kSurfaceTotal]{};
  volatile uint8_t* region_ = region_buf_;

  std::mutex blocks_lock_;
  std::condition_variable blocks_changed_;
  uint32_t reclaiming_ = 0;
  uint64_t surface_return_seqno_ = 0;
  std::array<BlockReturn, kReturnSlots> returns_{};
  size_t returns_count_ = 0;
  std::vector<PendingSurfaceBlock> pending_surface_blocks_;
  std::map<uint64_t, uint64_t> free_;

  std::mutex lock_;
  std::mutex surface_lock_;
  std::condition_variable surface_changed_;
  std::map<uint32_t, SurfaceBlock> surfaces_;
  std::unordered_map<uint64_t, SurfaceBlock*> surfaces_by_offset_;
  SurfaceWrites surface_writes_;
  std::thread surface_worker_;
  std::deque<SurfaceReturn> surface_returns_;
  std::condition_variable surface_returns_changed_;
  std::atomic<size_t> idle_surfaces_{0};
  std::atomic<size_t> idle_short_surfaces_{0};
  std::atomic<bool> idle_evict_pending_{false};
  uint64_t surface_unheld_releases_ = 0;

  std::mutex mock_lock_;
  std::condition_variable mock_cv_;
  bool block_release_ = false;
  bool release_entered_ = false;
  uint32_t next_status_ = RGFX_STATUS_OK;
  uint32_t last_flags_ = 0;
  uint32_t last_clients_at_ = 0;
  int unshare_count_ = 0;
  uint64_t reclaimed_offset_ = 0;
  int reclaimed_count_ = 0;

  static void store32(volatile uint8_t* p, uint32_t v) {
    memcpy(const_cast<uint8_t*>(p), &v, sizeof v);
  }
  uint32_t load32(uint64_t off) const {
    uint32_t v = 0;
    memcpy(&v, region_buf_ + off, sizeof v);
    return v;
  }
  bool present_none(const char*, uint64_t) { return false; }
  uint32_t status_of(const std::vector<uint8_t>& r) {
    return r.empty() ? RGFX_STATUS_REFUSED : r[0];
  }
  void zero_block(uint64_t offset, uint64_t bytes) {
    memset(region_buf_ + offset, 0, bytes);
  }
  void reclaim_block(uint64_t offset, uint64_t bytes) {
    {
      std::lock_guard<std::mutex> hold(blocks_lock_);
      ++reclaiming_;
    }
    zero_block(offset, bytes);
    {
      std::lock_guard<std::mutex> hold(blocks_lock_);
      give_block(offset, bytes);
      --reclaiming_;
    }
    blocks_changed_.notify_all();
    {
      std::lock_guard<std::mutex> g(mock_lock_);
      reclaimed_offset_ = offset;
      ++reclaimed_count_;
      mock_cv_.notify_all();
    }
  }
  int32_t post(ControlMessage msg) {
    if (msg.size == sizeof(RgfxBlockGrant)) {
      RgfxBlockGrant grant{};
      memcpy(&grant, msg.data, sizeof grant);
      if (grant.header.type == RGFX_CMD_BLOCK_UNSHARE) {
        std::lock_guard<std::mutex> g(mock_lock_);
        ++unshare_count_;
      }
    }
    return kIOReturnSuccess;
  }
  template <typename Gone>
  int32_t post(ControlMessage msg, uint32_t, std::vector<uint8_t>* reply, std::nullptr_t, Gone) {
    RgfxBlockRelease rel{};
    assert(msg.size == sizeof rel);
    memcpy(&rel, msg.data, sizeof rel);
    std::unique_lock<std::mutex> g(mock_lock_);
    last_flags_ = rel.flags;
    last_clients_at_ = load32(rel.offset + kSurfaceClientsAt);
    release_entered_ = true;
    mock_cv_.notify_all();
    mock_cv_.wait(g, [&] { return !block_release_; });
    reply->assign(1, static_cast<uint8_t>(next_status_));
    return kIOReturnSuccess;
  }
''' + methods('  struct BlockDeadline {', '  // Reclaim detached pages') + methods('  // Returns an already-zeroed block to free_', '  // Whether [offset, offset + length)') + methods('  // The kext\'s selector 8:', '  // After the close of `c`\'s context') + r'''
};

int main() {
  // 1. Async SurfaceBlockRelease returns immediately while BLOCK_RELEASE is blocked,
  //    pins c.calls through completion, and propagates RGFX_BLOCK_RELEASE_UNHELD.
  {
    auto& h = *new Host();
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;  // active kMethod call
    const uint64_t off = kSurfaceTotal;
    auto& b = h.surfaces_[42];
    b.surface = 42;
    b.offset = off;
    b.size = 4096;
    b.holds[c.id] = 1;
    b.unheld = true;
    Host::store32(h.region_ + off + kSurfaceClientsAt, 1);
    h.surfaces_by_offset_[off] = &b;

    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      h.block_release_ = true;
    }
    const auto t0 = std::chrono::steady_clock::now();
    assert(h.surface_let_go(c, off) == kIOReturnSuccess);
    assert(h.surface_let_go(c, off) == kIOReturnBadArgument);  // duplicate release rejected
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    assert(elapsed_ms < 50);

    // Wait until background worker actually enters post(RGFX_CMD_BLOCK_RELEASE).
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.release_entered_; }));
      assert(h.last_flags_ == (RGFX_BLOCK_RELEASE_NO_CLIENT | RGFX_BLOCK_RELEASE_UNHELD));
    }
    assert(h.load32(off + kSurfaceClientsAt) == 0);
    // Client is pinned (+1) and surface remains releasing until device answers.
    {
      std::lock_guard<std::mutex> g(h.lock_);
      assert(c.calls == 2);
    }
    {
      std::lock_guard<std::mutex> g(h.surface_lock_);
      assert(h.surfaces_.count(42) == 1 && h.surfaces_.at(42).releasing);
    }

    // Unblock device reply; verify surface erased, block reclaimed, and client unpinned.
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      h.block_release_ = false;
    }
    h.mock_cv_.notify_all();
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;  // kMethod returned
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    assert(h.reclaimed_count_ == 1 && h.reclaimed_offset_ == off);
    assert(h.surface_unheld_releases_ == 1);
    assert(h.surfaces_.empty() && h.surfaces_by_offset_.empty());
    h.surface_worker_.detach();
  }

  // 2. Live surface (unheld == false) stays warm in the idle cache without immediate
  //    BLOCK_RELEASE (sends BLOCK_UNSHARE, does not pin c.calls), and evicts LRU past
  //    kMaxIdleSurfaceBlocks while waiting for b.syncing and preserving writeback (flags == 0).
  {
    auto& h = *new Host();
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;
    for (uint32_t i = 0; i < 3; ++i) {
      const uint32_t id = 100 + i;
      const uint64_t off = (i + 1) * kSurfaceTotal;
      auto& b = h.surfaces_[id];
      b.surface = id;
      b.offset = off;
      b.size = 4096;
      b.length = 4096;
      b.holds[c.id] = 1;
      b.presented = true;
      b.syncing = (i == 0);
      b.unheld = false;
      Host::store32(h.region_ + off + kSurfaceClientsAt, 1);
      h.surfaces_by_offset_[off] = &b;
    }

    // First two live surfaces enter idle cache without sending BLOCK_RELEASE.
    assert(h.surface_let_go(c, kSurfaceTotal) == kIOReturnSuccess);
    assert(h.surface_let_go(c, 2 * kSurfaceTotal) == kIOReturnSuccess);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      assert(h.unshare_count_ == 2);
      assert(!h.release_entered_);
    }
    assert(h.idle_surfaces_.load() == 2);
    assert(h.surfaces_.at(100).idle && h.surfaces_.at(101).idle);
    assert(c.calls == 1);  // idle cache does not pin client lifetime

    // Third live surface exceeds kMaxIdleSurfaceBlocks (2), evicting oldest (surface 100).
    // Surface 100 has b.syncing == true, so worker waits until syncing clears.
    assert(h.surface_let_go(c, 3 * kSurfaceTotal) == kIOReturnSuccess);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      assert(!h.release_entered_);
    }
    {
      std::lock_guard<std::mutex> g(h.surface_lock_);
      h.surfaces_.at(100).syncing = false;
    }
    h.surface_changed_.notify_all();
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.reclaimed_count_ == 1; }));
      assert(h.reclaimed_offset_ == kSurfaceTotal);
      assert(h.last_flags_ == 0);  // live eviction keeps writeback
    }
    assert(h.idle_surfaces_.load() == 2);
    assert(h.surfaces_.count(100) == 0 && h.surfaces_.at(101).idle && h.surfaces_.at(102).idle);

    // Promoting an idle surface to unheld (as kSurfacePoll/surface_gone does) releases
    // it with RGFX_BLOCK_RELEASE_UNHELD.
    std::vector<Host::SurfaceReturn> unheld_evict;
    {
      std::lock_guard<std::mutex> g(h.surface_lock_);
      h.surfaces_.at(101).unheld = true;
      unheld_evict = h.collect_idle_evictions_locked(
          Host::kMaxIdlePresentedBlocks, Host::kMaxIdlePresentedBytes,
          std::chrono::steady_clock::now(), false);
    }
    assert(unheld_evict.size() == 1 && unheld_evict[0].surface == 101);
    h.enqueue_surface_releases(std::move(unheld_evict));
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.reclaimed_count_ == 2; }));
      assert(h.reclaimed_offset_ == 2 * kSurfaceTotal);
      assert(h.last_flags_ == (RGFX_BLOCK_RELEASE_NO_CLIENT | RGFX_BLOCK_RELEASE_UNHELD));
    }
    assert(h.surface_unheld_releases_ == 1);
    // Non-presented surface gets short grace window (50 ms) and auto-reaps via worker.
    {
      const uint32_t id = 109;
      const uint64_t off = 4 * kSurfaceTotal;
      auto& b = h.surfaces_[id];
      b.surface = id;
      b.offset = off;
      b.size = 4096;
      b.length = 4096;
      b.holds[c.id] = 1;
      b.presented = false;
      b.unheld = false;
      Host::store32(h.region_ + off + kSurfaceClientsAt, 1);
      h.surfaces_by_offset_[off] = &b;
      assert(h.surface_let_go(c, off) == kIOReturnSuccess);
      assert(h.idle_short_surfaces_.load() == 1);
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.reclaimed_count_ == 3; }));
      assert(h.reclaimed_offset_ == off);
      assert(h.idle_short_surfaces_.load() == 0);
    }
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    h.surface_worker_.detach();
  }

  // 3. Refused async release clears b.releasing, sets b.release_refused, and keeps the block.
  {
    auto& h = *new Host();
    h.next_status_ = RGFX_STATUS_REFUSED;
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;
    const uint64_t off = 3 * kSurfaceTotal;
    auto& b = h.surfaces_[77];
    b.surface = 77;
    b.offset = off;
    b.size = 4096;
    b.holds[c.id] = 1;
    b.unheld = true;  // trigger immediate async release path
    h.surfaces_by_offset_[off] = &b;

    assert(h.surface_let_go(c, off) == kIOReturnSuccess);
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    assert(h.reclaimed_count_ == 0);
    assert(h.surfaces_.count(77) == 1 && !h.surfaces_.at(77).releasing &&
           h.surfaces_.at(77).release_refused);
    h.surface_worker_.detach();
  }

  // 4. Full GPU region: a client's delayed async surface release supplies space for an
  //    immediate replacement allocation even when the device reply exceeds the 200 ms interval.
  {
    auto& h = *new Host();
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;
    const uint64_t off = kSurfaceTotal;
    auto& b = h.surfaces_[104];
    b.surface = 104;
    b.offset = off;
    b.size = 4096;
    b.holds[c.id] = 1;
    b.unheld = true;  // direct async surface release path
    Host::store32(h.region_ + off + kSurfaceClientsAt, 1);
    h.surfaces_by_offset_[off] = &b;
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      h.block_release_ = true;
    }

    assert(h.surface_let_go(c, off) == kIOReturnSuccess);
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.release_entered_; }));
    }

    // Release device reply after 260 ms (> 200 ms wait_for_blocks interval).
    std::thread unblocker([&] {
      std::this_thread::sleep_for(std::chrono::milliseconds(260));
      {
        std::lock_guard<std::mutex> g(h.mock_lock_);
        h.block_release_ = false;
      }
      h.mock_cv_.notify_all();
    });

    uint64_t got = 0;
    bool allocated = false;
    Host::BlockDeadline deadline{};
    {
      std::unique_lock<std::mutex> blocks(h.blocks_lock_);
      for (;;) {
        if (h.take_block(kSurfaceTaken, 4096, &got, &c, deadline.through, deadline.surface_through)) {
          allocated = true;
          break;
        }
        if (!h.wait_for_blocks(blocks, deadline, &c, kSurfaceTaken, 4096)) break;
      }
    }
    unblocker.join();
    assert(allocated && got == off);
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    h.surface_worker_.detach();
  }

  // 5. Full GPU region: a refused async surface release wakes the waiting allocator promptly.
  {
    auto& h = *new Host();
    h.next_status_ = RGFX_STATUS_REFUSED;
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;
    const uint64_t off = kSurfaceTotal;
    auto& b = h.surfaces_[105];
    b.surface = 105;
    b.offset = off;
    b.size = 4096;
    b.holds[c.id] = 1;
    b.unheld = true;  // direct async surface release path
    Host::store32(h.region_ + off + kSurfaceClientsAt, 1);
    h.surfaces_by_offset_[off] = &b;
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      h.block_release_ = true;
    }

    assert(h.surface_let_go(c, off) == kIOReturnSuccess);
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.release_entered_; }));
    }

    std::thread refuser([&] {
      std::this_thread::sleep_for(std::chrono::milliseconds(40));
      {
        std::lock_guard<std::mutex> g(h.mock_lock_);
        h.block_release_ = false;
      }
      h.mock_cv_.notify_all();
    });

    uint64_t got = 0;
    bool allocated = false;
    Host::BlockDeadline deadline{};
    const auto t0 = std::chrono::steady_clock::now();
    {
      std::unique_lock<std::mutex> blocks(h.blocks_lock_);
      for (;;) {
        if (h.take_block(kSurfaceTaken, 4096, &got, &c, deadline.through, deadline.surface_through)) {
          allocated = true;
          break;
        }
        if (!h.wait_for_blocks(blocks, deadline, &c, kSurfaceTaken, 4096)) break;
      }
    }
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    refuser.join();
    assert(!allocated && elapsed_ms < 500);
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    h.surface_worker_.detach();
  }

  // 6. Drop-before-first-present: promoting an idle non-presented block via
  //    mark_surface_presented_locked decrements idle_short_surfaces_, enforces
  //    presented-tier limits immediately, and never leaks or underflows counters.
  {
    auto& h = *new Host();
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;
    // Fill presented tier to kMaxIdlePresentedBlocks (2).
    for (uint32_t i = 0; i < 2; ++i) {
      const uint32_t id = 200 + i;
      const uint64_t off = (i + 1) * kSurfaceTotal;
      auto& b = h.surfaces_[id];
      b.surface = id;
      b.offset = off;
      b.size = 4096;
      b.length = 4096;
      b.holds[c.id] = 1;
      b.presented = true;
      h.surfaces_by_offset_[off] = &b;
      assert(h.surface_let_go(c, off) == kIOReturnSuccess);
    }
    // Drop a non-presented surface (enters idle short tier).
    const uint64_t off3 = 3 * kSurfaceTotal;
    auto& b3 = h.surfaces_[202];
    b3.surface = 202;
    b3.offset = off3;
    b3.size = 4096;
    b3.length = 4096;
    b3.holds[c.id] = 1;
    b3.presented = false;
    h.surfaces_by_offset_[off3] = &b3;
    assert(h.surface_let_go(c, off3) == kIOReturnSuccess);
    assert(h.idle_surfaces_.load() == 3 && h.idle_short_surfaces_.load() == 1);

    // Promote b3 while idle: short counter drops to 0 and oldest presented (200) evicts.
    std::vector<Host::SurfaceReturn> evict;
    {
      std::lock_guard<std::mutex> g(h.surface_lock_);
      h.mark_surface_presented_locked(h.surfaces_.at(202), &evict);
    }
    assert(h.idle_short_surfaces_.load() == 0);
    assert(evict.size() == 1 && evict[0].surface == 200);
    h.enqueue_surface_releases(std::move(evict), /*allow_sync_fallback=*/false);
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.reclaimed_count_ == 1; }));
      assert(h.reclaimed_offset_ == kSurfaceTotal);
    }
    // Clearing b3 later must not underflow idle_short_surfaces_.
    {
      std::lock_guard<std::mutex> g(h.surface_lock_);
      h.clear_idle_locked(h.surfaces_.at(202));
      h.clear_idle_locked(h.surfaces_.at(201));
    }
    assert(h.idle_surfaces_.load() == 0 && h.idle_short_surfaces_.load() == 0);
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    h.surface_worker_.detach();
  }

  // 7. Full-region pressure evicts live idle surface, tracks it in pending_surface_blocks_,
  //    and wait_for_blocks() waits until reclamation returns the block.
  {
    auto& h = *new Host();
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;
    const uint64_t off = kSurfaceTotal;
    auto& b = h.surfaces_[300];
    b.surface = 300;
    b.offset = off;
    b.size = 4096;
    b.length = 4096;
    b.holds[c.id] = 1;
    b.presented = true;
    h.surfaces_by_offset_[off] = &b;
    assert(h.surface_let_go(c, off) == kIOReturnSuccess);
    assert(h.idle_surfaces_.load() == 1 && h.free_.empty());
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      h.block_release_ = true;
    }
    std::vector<Host::SurfaceReturn> evict;
    {
      std::lock_guard<std::mutex> g(h.surface_lock_);
      evict = h.collect_idle_evictions_locked(0, 0, std::chrono::steady_clock::now(), false);
    }
    assert(evict.size() == 1);
    h.enqueue_surface_releases(std::move(evict), /*allow_sync_fallback=*/true);
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.release_entered_; }));
      assert(h.last_flags_ == 0);  // live surface eviction preserves normal writeback
    }
    std::thread unblocker([&] {
      std::this_thread::sleep_for(std::chrono::milliseconds(40));
      {
        std::lock_guard<std::mutex> g(h.mock_lock_);
        h.block_release_ = false;
      }
      h.mock_cv_.notify_all();
    });
    uint64_t got = 0;
    bool allocated = false;
    Host::BlockDeadline deadline{};
    {
      std::unique_lock<std::mutex> blocks(h.blocks_lock_);
      for (;;) {
        if (h.take_block(kSurfaceTaken, 4096, &got, &c, deadline.through, deadline.surface_through)) {
          allocated = true;
          break;
        }
        if (!h.wait_for_blocks(blocks, deadline, &c, kSurfaceTaken, 4096)) break;
      }
    }
    unblocker.join();
    assert(allocated && got == off);
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    h.surface_worker_.detach();
  }

  // 8. Queue bound: enqueue_surface_releases enforces kMaxSurfaceReturns; nonblocking
  //    overflow re-parks as idle and drains automatically once worker unblocks.
  {
    auto& h = *new Host();
    h.surface_worker_ = std::thread([&] { h.surface_release_loop(); });
    Client c;
    c.calls = 1;
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      h.block_release_ = true;
    }
    const uint32_t total = static_cast<uint32_t>(Host::kMaxSurfaceReturns) + 2;
    std::vector<Host::SurfaceReturn> items;
    for (uint32_t i = 0; i < total; ++i) {
      const uint32_t id = 400 + i;
      const uint64_t off = (i + 1) * kSurfaceTotal;
      auto& b = h.surfaces_[id];
      b.surface = id;
      b.offset = off;
      b.size = 4096;
      b.length = 4096;
      b.presented = true;
      b.unheld = true;
      b.releasing = true;
      h.surfaces_by_offset_[off] = &b;
      items.push_back({nullptr, c.context, id, off, 0});
    }
    // Enqueue first item and wait for worker to pop it and block inside post().
    h.enqueue_surface_releases({items[0]}, /*allow_sync_fallback=*/false);
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2), [&] { return h.release_entered_; }));
    }
    // Enqueue kMaxSurfaceReturns + 1 more nonblocking items: at most kMaxSurfaceReturns stay queued,
    // overflow re-parks without blocking.
    std::vector<Host::SurfaceReturn> rest(items.begin() + 1, items.end());
    const auto t0 = std::chrono::steady_clock::now();
    h.enqueue_surface_releases(std::move(rest), /*allow_sync_fallback=*/false);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    assert(elapsed_ms < 50);
    {
      std::lock_guard<std::mutex> g(h.lock_);
      assert(h.surface_returns_.size() == Host::kMaxSurfaceReturns);
    }
    assert(h.idle_surfaces_.load() == 1);
    // Unblock worker: all total items (including re-parked overflow) must reclaim.
    {
      std::lock_guard<std::mutex> g(h.mock_lock_);
      h.block_release_ = false;
    }
    h.mock_cv_.notify_all();
    {
      std::unique_lock<std::mutex> g(h.mock_lock_);
      assert(h.mock_cv_.wait_for(g, std::chrono::seconds(2),
                                 [&] { return h.reclaimed_count_ == static_cast<int>(total); }));
    }
    assert(h.idle_surfaces_.load() == 0 && h.surfaces_.empty());
    {
      std::unique_lock<std::mutex> g(h.lock_);
      c.closed = true;
      --c.calls;
      assert(c.wakes_changed.wait_for(g, std::chrono::seconds(2), [&] { return c.calls == 0; }));
    }
    h.surface_worker_.detach();
  }

  return 0;
}
'''


class SurfaceReleaseTest(unittest.TestCase):
    def test_async_and_unheld_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'surface-release'
            subprocess.run(
                [os.environ.get('CXX', 'c++'), '-std=c++17', '-O1', '-UNDEBUG',
                 '-pthread', '-Wall', '-Wextra', '-Werror', '-x', 'c++', '-', '-o', str(output)],
                input=HARNESS, text=True, check=True, timeout=60)
            subprocess.run([str(output)], timeout=10, check=True)


if __name__ == '__main__':
    unittest.main()
