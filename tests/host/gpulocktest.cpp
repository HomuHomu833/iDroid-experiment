// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the GPU client's lock around a connection handshake (kernel/gpu.cpp): a
// call that has to make a connection waits for the host's reply, and the client's close
// must not wait behind it, nor leave that connection unseen: the close is what shuts it
// down. Against an in-process AF_UNIX SOCK_SEQPACKET mock gpu-host whose open reply is
// held, a close from another thread returns at once and the waiting call ends.
//   scripts/test-host.sh
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "../../kernel/gpu.h"
#include "../../kernel/gpu_link.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

namespace idroid {
bool thread_ending() { return false; }
char g_exe_path[1024] = "gpulocktest";
uint32_t g_log_mask = 0;
std::atomic<int> gone_lines{0};
void logf(const char* fmt, ...) {
  if (strstr(fmt, "the GPU's host at")) ++gone_lines;
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
  abort();
}
namespace identity {
bool mac() { return false; }
}  // namespace identity
namespace gpu::gl {
bool takes(uint32_t) { return false; }
void reset() {}
}  // namespace gpu::gl
namespace path {
const char* root() { return ""; }
const char* shm_dir() { return "/tmp"; }
}  // namespace path
namespace vm {
uint64_t allocate(uint64_t len, uint64_t, uint64_t, bool) {
  void* p = mmap(nullptr, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? 0 : reinterpret_cast<uint64_t>(p);
}
void release(uint64_t addr, uint64_t len) { munmap(reinterpret_cast<void*>(addr), len); }
}  // namespace vm
namespace iosurface {
std::atomic<uint64_t> unconfirmed{0};
bool pages_for_gpu(uint32_t id, uint64_t, uint64_t, uint64_t* at, uint64_t* bytes) {
  *at = *bytes = 16384;
  return id == 11;
}
void registration_done(uint32_t id, uint64_t client) {
  if (id == 11) unconfirmed = client;
}
}  // namespace iosurface
namespace shm {
void* alloc(size_t n) {
  // As in the kernel arena, processes see the same GPU host state after fork.
  void* p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) abort();
  return p;
}
void* alloc_raw(size_t n) { return calloc(1, n); }
void free(void*) {}
void zero(void*, size_t) {}
void Lock::lock() {
  while (s_.exchange(1, std::memory_order_acquire) != 0) {
  }
}
void Lock::unlock() { s_.store(0, std::memory_order_release); }
void wake_all(std::atomic<uint32_t>* word) { word->fetch_add(1, std::memory_order_release); }
void futex_wake_one(std::atomic<uint32_t>*) {}
void futex_wake_all(std::atomic<uint32_t>*) {}
bool wait(std::atomic<uint32_t>*, uint32_t, int64_t, bool*) { return true; }
void quiesce_others() {}
void reset_after_fork() {}
QuiesceGuard::QuiesceGuard() {}
QuiesceGuard::~QuiesceGuard() {}
}  // namespace shm
}  // namespace idroid

using namespace idroid;

namespace {

int failures;
void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

int64_t now_ms() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

bool send_reply(int fd, const gpulink::Reply& rp, const void* extra, size_t extra_len, int pass_fd = -1) {
  iovec iov[2] = {{const_cast<gpulink::Reply*>(&rp), sizeof rp}, {const_cast<void*>(extra), extra_len}};
  msghdr msg{};
  msg.msg_iov = iov;
  msg.msg_iovlen = extra_len ? 2 : 1;
  alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))];
  if (pass_fd >= 0) {
    memset(cbuf, 0, sizeof cbuf);
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    cmsghdr* cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &pass_fd, sizeof pass_fd);
  }
  ssize_t n;
  do n = sendmsg(fd, &msg, MSG_NOSIGNAL);
  while (n < 0 && errno == EINTR);
  return n == static_cast<ssize_t>(sizeof rp + extra_len);
}

// The device record (kernel/gpu.cpp's Record), then device info version 3 with the GPU
// host's row alignment, and no video caps.
struct Record {
  uint32_t magic, wire_version;
  uint64_t region_size, features, taken;
  uint32_t features_ext, device_info_size, video_caps_size, reserved;
};
static_assert(sizeof(Record) == 48);

struct MockHost {
  int listen_fd = -1;
  int region_fd = -1;
  std::string name;
  std::atomic<bool> open_seen{false};
  std::atomic<bool> registering{false}, complete{false}, drained{false};
  std::atomic<bool> stop{false};
  std::thread thread;
  std::vector<std::thread> workers;

  void serve() {
    while (!stop.load()) {
      pollfd ready{listen_fd, POLLIN, 0};
      if (poll(&ready, 1, 50) <= 0) continue;
      int fd = accept4(listen_fd, nullptr, nullptr, SOCK_CLOEXEC);
      if (fd < 0) continue;
      workers.emplace_back([this, fd] { connection(fd); });
    }
  }

  void connection(int fd) {
    std::vector<uint8_t> buf(sizeof(gpulink::Request) + gpulink::kStructMax);
    while (true) {
      ssize_t n;
      do n = recv(fd, buf.data(), buf.size(), 0);
      while (n < 0 && errno == EINTR);
      if (n < static_cast<ssize_t>(sizeof(gpulink::Request))) break;
      gpulink::Request rq{};
      memcpy(&rq, buf.data(), sizeof rq);
      gpulink::Reply rp{};
      std::vector<uint8_t> payload;
      int pass_fd = -1;
      switch (rq.op) {
        case gpulink::kHello: {
          Record r{};
          r.magic = 0x56444749;  // IGDV
          r.wire_version = 3;
          r.region_size = 4ull << 20;
          r.device_info_size = 0x598;  // covers architecture_name[64] at 0x558..0x598
          payload.assign(sizeof r + r.device_info_size, 0);
          memcpy(payload.data(), &r, sizeof r);
          const char* arch = "vulkan_5143_44050a31_deadbeef";
          uint32_t version = 3, arch_len = static_cast<uint32_t>(strlen(arch)), rows = 64;
          memcpy(payload.data() + sizeof r, &version, sizeof version);
          memcpy(payload.data() + sizeof r + 8, &arch_len, sizeof arch_len);
          memcpy(payload.data() + sizeof r + 0x454, &rows, sizeof rows);
          memcpy(payload.data() + sizeof r + 0x558, arch, arch_len);
          rp.struct_out_size = static_cast<uint32_t>(payload.size());
          break;
        }
        case gpulink::kSurfaceRam:
          rp.scalars_out = 2;
          rp.out[0] = 4ull << 20;
          rp.out[1] = gpulink::kSurfacePolling;
          pass_fd = region_fd;
          break;
        case gpulink::kSurfacePoll:
          rp.scalars_out = 1;
          rp.out[0] = 5;  // invalid for a one-surface call
          if (rq.scalars_in == 3 && rq.in[1] != 17) rp.result = -1;
          if (rq.in[0] == 99) rp.scalars_out = 0;
          break;
        case gpulink::kMethod:
          if (rq.selector == 0x109 && rq.scalars_in == 8 && rq.in[4] == 11) {
            registering = true;
            const auto deadline = now_ms() + 3000;
            while (!complete && !stop && now_ms() < deadline) usleep(1000);
            drained = true;
          }
          break;
        case gpulink::kSurfaceClientGone:
          rp.scalars_out = 1;
          if (rq.in[0] == 1 && drained) rp.out[0] = 1;
          if (rq.in[0] == 3) {
            rp.out[0] = 3;
            rp.scalars_out = 0;
          }
          break;
        case gpulink::kOpen: {
          open_seen.store(true, std::memory_order_release);
          // Held until the test has measured its close: a handshake in flight.
          while (!stop.load() && !release_open.load(std::memory_order_acquire)) usleep(1000);
          rp.client = 1;
          rp.key = 2;
          pass_fd = region_fd;
          break;
        }
        default:
          break;
      }
      if (!send_reply(fd, rp, payload.data(), payload.size(), pass_fd)) break;
    }
    close(fd);
  }

  std::atomic<bool> release_open{false};
};

}  // namespace

int main() {
  MockHost host;
  host.region_fd = memfd_create("gpulocktest-region", MFD_CLOEXEC);
  if (host.region_fd < 0 || ftruncate(host.region_fd, 4ull << 20) != 0) return 1;
  host.listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  char name[64];
  snprintf(name, sizeof name, "@yd7-gpulocktest-%d", static_cast<int>(getpid()));
  host.name = name;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  memcpy(addr.sun_path, name, strlen(name));
  addr.sun_path[0] = 0;  // the abstract namespace
  const socklen_t len = offsetof(sockaddr_un, sun_path) + strlen(name);
  if (host.listen_fd < 0 || bind(host.listen_fd, reinterpret_cast<sockaddr*>(&addr), len) != 0 ||
      listen(host.listen_fd, 8) != 0)
    return 1;
  host.thread = std::thread([&] { host.serve(); });

  const uint64_t trap_args[6] = {};
  constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xE00002C7);
  check(gpu::trap(1, 13, trap_args) == kIOReturnUnsupported,
        "gpu::trap returns unsupported before a device is adopted");

  check(gpu::use_host(host.name.c_str()), "use_host adopts the mock device");
  check(gpu::trap(1, 13, trap_args) == 0, "IOGPU device client trap 13 succeeds");
  check(gpu::trap(0x00020001u, 13, trap_args) == 0,
        "IOGPU device client with options mask trap 13 succeeds");
  check(gpu::trap(1, 12, trap_args) == kIOReturnUnsupported,
        "IOGPU device client unknown trap index is unsupported");
  check(gpu::trap(gpu::kBundleClient, 13, trap_args) == kIOReturnUnsupported,
        "RGFX bundle client rejects trap 13");
  check(gpu::trap(5, 13, trap_args) == kIOReturnUnsupported,
        "non-device IOGPU client type 5 rejects trap 13");
  uint32_t vendor_id = 0, device_id = 0;
  check(gpu::pci_ids(&vendor_id, &device_id) && vendor_id == 0x5143u && device_id == 0x44050a31u,
        "pci_ids parses vendor and device from architecture_name");
  check(gpu::open(gpu::kBundleClient) == 0, "open of the accelerator client");

  int32_t call_result = 0;
  std::atomic<int64_t> call_done{0};
  std::thread call([&] {
    std::vector<uint64_t> out;
    std::vector<uint8_t> struct_out;
    const uint64_t in[] = {0};
    call_result = gpu::method(gpu::kBundleClient, 0x102 /* free */, in, "", 0, out, struct_out);
    call_done = now_ms();
  });
  // Lets the held handshake finish if the checks below cannot: a failure is a wrong
  // answer, not a test that hangs.
  std::atomic<bool> done{false};
  std::thread watchdog([&] {
    for (int i = 0; i < 2000 && !done.load(std::memory_order_acquire); ++i) usleep(1000);
    if (!done.load(std::memory_order_acquire)) host.release_open.store(true, std::memory_order_release);
  });
  const int64_t start = now_ms();
  while (!host.open_seen.load(std::memory_order_acquire) && now_ms() - start < 2000) usleep(1000);
  check(host.open_seen.load(), "the call is in its connection handshake");

  const int64_t before_close = now_ms();
  gpu::close(gpu::kBundleClient);
  const int64_t close_ms = now_ms() - before_close;
  check(close_ms < 500, "close is not held behind the handshake");

  // The close shut the handshake's connection down, so the call ends with it.
  while (!call_done && now_ms() - before_close < 1500) usleep(1000);
  check(call_done != 0 && call_done - before_close < 1200, "the call ends with the client's close");

  done.store(true, std::memory_order_release);
  host.release_open.store(true, std::memory_order_release);
  watchdog.join();
  call.join();
  check(call_result == static_cast<int32_t>(0xE00002D8) /* NotReady */ ||
            call_result == static_cast<int32_t>(0xE00002CD) /* NotOpen */,
        "the call reports the closed client");
  int ram = -1;
  uint64_t size = 0;
  bool polling = false;
  check(gpu::surface_ram(&ram, &size, &polling) && ram >= 0 && polling,
        "the host advertises surface polling with the RAM descriptor");
  const uint32_t ids[] = {11, 17, 21}, bad[] = {99, 17, 21};
  check(gpu::released_surfaces(ids) == 5, "the surface poll preserves the order of the request");
  check(!gpu::released_surfaces({ids, 1}) && !gpu::released_surfaces(bad),
        "an invalid release mask or missing scalar cannot free pixels");
  // Hold the request before the mock worker registers the block. A separate
  // poll can already see it as absent, but the lost reply must retain a pin.
  check(gpu::open(gpu::kBundleClient) == 0, "reopen for delayed registration");
  std::thread registering([&] {
    const uint64_t in[] = {0x4000, 16384, 16384, 1, 11, 1};
    std::vector<uint64_t> out(5);
    std::vector<uint8_t> bytes;
    call_result = gpu::method(gpu::kBundleClient, 0x109, in, "", 0, out, bytes);
  });
  const auto started = now_ms();
  while (!host.registering && now_ms() - started < 2000) usleep(1000);
  check(host.registering, "the host received the surface registration");
  gpu::close(gpu::kBundleClient);
  registering.join();
  check(call_result == static_cast<int32_t>(0xe00002eb) && iosurface::unconfirmed == 1 &&
            (gpu::released_surfaces(ids) & 1) && !gpu::surface_client_gone(1),
        "a close during registration pins the old client despite a premature absence");
  host.complete = true;
  const auto finishing = now_ms();
  while (!host.drained && now_ms() - finishing < 2000) usleep(1000);
  check(gpu::surface_client_gone(1) && !gpu::surface_client_gone(2) && !gpu::surface_client_gone(3),
        "only the drained client releases its registration pin");
  gpu::reset_after_fork();  // close cached idle plain connection
  host.stop.store(true, std::memory_order_release);
  host.thread.join();
  for (auto& worker : host.workers) worker.join();
  close(host.listen_fd);

  // A dead host can draw enough retries from many clients to evict the crash
  // from the previous boot's 64 KiB tail. Every call should still reach dial().
  auto request = [] {
    std::vector<uint64_t> out;
    std::vector<uint8_t> bytes;
    const uint64_t in[] = {0};
    return gpu::method(gpu::kBundleClient, 0x102, in, "", 0, out, bytes);
  };
  constexpr auto not_ready = static_cast<int32_t>(0xE00002D8);
  check(gpu::open(gpu::kBundleClient) == 0, "open with the host absent");
  bool refused = true;
  int expected = 0;
  for (int i = 1; i <= 1024; ++i) {
    if (i == 1 << expected) ++expected;
    refused &= request() == not_ready;
    refused &= gone_lines == expected;
  }
  check(refused && gone_lines == 11, "1024 refused calls report NotReady and log at powers of two");
  pid_t child = fork();
  if (child == 0) {
    gpu::reset_after_fork();
    gone_lines = 0;
    gpu::open(gpu::kBundleClient);
    for (int i = 0; i < 1023; ++i)
      if (request() != not_ready || gone_lines != 0) _exit(1);
    _exit(0);
  }
  int status = 0;
  check(child > 0 && waitpid(child, &status, 0) == child && status == 0,
        "a new process shares the same outage");
  check(request() == not_ready && gone_lines == 12,
        "the parent logs refusal 2048 including the child's 1023 calls");
  host.workers.clear();
  host.listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  if (host.listen_fd < 0 || bind(host.listen_fd, reinterpret_cast<sockaddr*>(&addr), len) != 0 ||
      listen(host.listen_fd, 8) != 0)
    return 1;
  host.stop = false;
  host.thread = std::thread([&] { host.serve(); });
  check(request() == 0, "the first call after the host returns succeeds");
  gpu::close(gpu::kBundleClient);
  host.stop = true;
  host.thread.join();
  for (auto& worker : host.workers) worker.join();
  close(host.listen_fd);
  gone_lines = 0;
  gpu::open(gpu::kBundleClient);
  check(request() == not_ready && gone_lines == 1, "a second outage immediately reports its first refusal");
  gpu::close(gpu::kBundleClient);
  close(host.region_fd);
  // Check malformed architecture names leave pci_ids() false without failing use_record().
  auto check_bad_arch = [&](const char* arch, const char* label) {
    pid_t pid = fork();
    if (pid == 0) {
      const char* tmp = getenv("TMPDIR");
      if (!tmp || !tmp[0]) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
      char path[256];
      snprintf(path, sizeof path, "%s/gpulock-rec-XXXXXX", tmp);
      int fd = mkstemp(path);
      if (fd < 0) _exit(2);
      Record r{};
      r.magic = 0x56444749;
      r.wire_version = 3;
      r.region_size = 4ull << 20;
      r.device_info_size = 0x598;
      std::vector<uint8_t> rec(sizeof r + r.device_info_size, 0);
      memcpy(rec.data(), &r, sizeof r);
      uint32_t version = 3, arch_len = static_cast<uint32_t>(strlen(arch));
      memcpy(rec.data() + sizeof r, &version, sizeof version);
      memcpy(rec.data() + sizeof r + 8, &arch_len, sizeof arch_len);
      memcpy(rec.data() + sizeof r + 0x558, arch, arch_len);
      ssize_t wn = write(fd, rec.data(), rec.size());
      close(fd);
      bool ok = wn == static_cast<ssize_t>(rec.size()) && gpu::use_record(path);
      unlink(path);
      uint32_t v = 1, d = 1;
      bool has_ids = gpu::pci_ids(&v, &d);
      _exit(ok && !has_ids ? 0 : 1);
    }
    int status = 0;
    check(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0, label);
  };
  check_bad_arch("metal_apple", "malformed non-vulkan architecture_name yields no pci_ids");
  check_bad_arch("vulkan_0_1234", "zero vendor in architecture_name yields no pci_ids");
  printf("gpulocktest: %s\n", failures ? "FAILED" : "all ok");
  return failures ? 1 : 0;
}
