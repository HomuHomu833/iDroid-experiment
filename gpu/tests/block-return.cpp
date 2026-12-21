// SPDX-License-Identifier: GPL-3.0-or-later
// Stress asynchronous GPU block return against a dedicated, otherwise idle GPU host.
// Build for Android with clang++ -std=c++17 -I kernel -static-libstdc++.
// Start a separate gpu-host --surface-ram 128 @dev.idroid.panel.gpu-test.UNIQUE
// with its own cache. Pass that socket name as this program's only argument.
// There is no display, guest or firmware in this test.
#ifdef NDEBUG
#error "This standalone test needs assertions enabled"
#endif

#include "gpu_link.h"
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <set>
#include <thread>
#include <vector>

using namespace idroid::gpulink;
static const char* endpoint;
constexpr char prefix[] = "@dev.idroid.panel.gpu-test.";
// Rgfx accelerator methods used by gpu-host.
constexpr uint32_t open_context = 0x100, allocate = 0x101, release = 0x102;

static int link_to_host() {
  int sock = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  assert(sock >= 0);
  timeval tv = {6, 0};
  assert(!setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)));
  assert(!setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)));
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  size_t len = strlen(endpoint);
  assert(len < sizeof addr.sun_path && endpoint[0] == '@');
  memcpy(addr.sun_path + 1, endpoint + 1, len - 1);
  assert(!connect(sock, reinterpret_cast<sockaddr*>(&addr), offsetof(sockaddr_un, sun_path) + len));
  return sock;
}

static Reply ask(int fd, Request req, int* region = nullptr) {
  req.magic = kMagic;
  assert(send(fd, &req, sizeof req, MSG_NOSIGNAL) == sizeof req);
  Reply reply{};
  iovec io{&reply, sizeof reply};
  alignas(struct cmsghdr) char rights[CMSG_SPACE(sizeof(int))]{};
  msghdr msg{};
  msg.msg_iov = &io;
  msg.msg_iovlen = 1;
  msg.msg_control = rights;
  msg.msg_controllen = sizeof rights;
  assert(recvmsg(fd, &msg, 0) == sizeof reply);
  assert(!(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)));
  assert(!reply.result);
  if (region) {
    auto* h = CMSG_FIRSTHDR(&msg);
    assert(h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS);
    assert(h->cmsg_len == CMSG_LEN(sizeof(int)));
    memcpy(region, CMSG_DATA(h), sizeof(int));
  }
  return reply;
}

static std::atomic<unsigned> checks{0}, reused{0}, closed{0};
static std::atomic<uint64_t> mapped{0};
constexpr size_t page = 16384;
struct Block {
  uint64_t offset;
  size_t bytes;
  unsigned char* p;
};

static void exercise(unsigned worker) {
  std::set<uint64_t> seen;
  for (unsigned turn = 0; turn < 10; ++turn) {
    const int fd = link_to_host();
    Request rq{};
    rq.op = kOpen;
    int region = -1;
    const auto owner = ask(fd, rq, &region);
    assert(region >= 0);
    // Some processes have multiple connections. Close alternating connections
    // first, while their last frees may still be queued for device completion.
    int other = link_to_host();
    Request attach{};
    attach.op = kAttach;
    attach.client = owner.client;
    attach.key = owner.key;
    ask(other, attach);
    rq.op = kMethod;
    rq.selector = open_context;
    rq.scalars_out = 6;
    auto context = ask(fd, rq);
    assert(context.out[0] && context.out[4]);
    for (unsigned run = 0; run < 6; ++run) {
      std::vector<Block> blocks;
      for (unsigned i = 0; i < 13; ++i) {
        size_t size = i < 10 ? page * (i + 1) : (i < 12 ? 4 << 20 : (4 << 20) + page);
        rq.selector = allocate;
        rq.scalars_in = 2;
        rq.scalars_out = 1;
        rq.in[0] = size;
        rq.in[1] = page;
        auto r = ask(fd, rq);
        assert(r.map_size == size && r.map_offset == r.out[0] && r.map_offset % page == 0);
        assert(size <= context.out[4] && r.map_offset <= context.out[4] - size);
        if (!seen.insert(r.map_offset).second) ++reused;
        auto p = static_cast<unsigned char*>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED,
                                                  region, static_cast<off_t>(r.map_offset)));
        assert(p != MAP_FAILED);
        for (size_t j = 0; j < size; j += page) {
          assert(p[j] == 0 && p[j + page - 1] == 0);
          p[j] = worker + 1;
          p[j + page - 1] = i + 1;
        }
        blocks.push_back({r.map_offset, size, p});
        ++checks;
        mapped += size;
      }
      // Leave some live blocks to close_context in the last round. Also close with
      // small asynchronous releases freshly submitted, after the large synchronous one.
      for (size_t i = blocks.size(); i-- > 0;) {
        Block& b = blocks[i];
        for (size_t j = 0; j < b.bytes; j += page) {
          assert(b.p[j] == worker + 1 && b.p[j + page - 1] == i + 1);
        }
        assert(!munmap(b.p, b.bytes));
        if (run == 5 && i % 5 == 0) continue;
        rq.selector = release;
        rq.scalars_out = 0;
        rq.scalars_in = 1;
        rq.in[0] = b.offset;
        ask(i % 2 ? fd : other, rq);
      }
    }
    close(region);
    // The host closes its socket after detach. Observe both EOFs before
    // counting a close, including the final iteration with no later Open.
    const int first = turn % 2 ? fd : other;
    const int second = turn % 2 ? other : fd;
    assert(shutdown(first, SHUT_WR) == 0);
    assert(shutdown(second, SHUT_WR) == 0);
    char byte;
    assert(recv(first, &byte, 1, 0) == 0);
    assert(recv(second, &byte, 1, 0) == 0);
    close(first);
    close(second);
    ++closed;
  }
}

int main(int argc, char** argv) {
  assert(argc == 2 && strncmp(argv[1], prefix, sizeof(prefix) - 1) == 0 && argv[1][sizeof(prefix) - 1]);
  endpoint = argv[1];
  std::vector<std::thread> workers;
  for (unsigned i = 0; i < 4; ++i) workers.emplace_back(exercise, i);
  for (auto& t : workers) t.join();
  assert(checks == 3120 && closed == 40 && reused > 0);
  printf("PASS %u grants, %llu MiB, %u reused offsets, %u closes\n", checks.load(),
         (unsigned long long)(mapped.load() >> 20), reused.load(), closed.load());
}
