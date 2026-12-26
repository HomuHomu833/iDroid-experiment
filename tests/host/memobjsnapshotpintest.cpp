// SPDX-License-Identifier: GPL-3.0-or-later

// Reuse the host test's IPC/VM stubs, then exercise the real lookup's lifetime
// contract while another thread removes its last mapping and collects entries.
#define main existing_memobjtest_main
#include "memobjtest.cpp"
#undef main
#ifndef MEMOBJ_SNAPSHOT_SOURCE
#define MEMOBJ_SNAPSHOT_SOURCE "../../kernel/memobj.cpp"
#endif
#include MEMOBJ_SNAPSHOT_SOURCE

int main() {
  const char* base = getenv("TMPDIR");
  if (!base || !*base) base = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char root[256];
  snprintf(root, sizeof root, "%s/memobj-pin.XXXXXX", base);
  if (!mkdtemp(root)) fatal("make snapshot pin directory");
  snprintf(path::g_shm_dir, sizeof path::g_shm_dir, "%s/shm", root);
  shm::init();
  memobj::init();
  constexpr uint64_t src = 0x402000000ull, dst = 0x402100000ull, len = 128 * 1024;
  for (bool split : {false, true}) {
    if (mmap(reinterpret_cast<void*>(src), len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
      fatal("map snapshot pin source");
    memset(reinterpret_cast<void*>(src), 0x69, len);
    uint64_t size = len, root_id = 0;
    uint32_t port = 0;
    if (memobj::make_entry(&size, src, PROT_READ | 0x200000u, 0, &port) ||
        entry_of(port, &root_id) != mig::Kobj::kMemEntry)
      fatal("create snapshot pin source");
    ipc::port_deallocate(port);
    if (split) memobj::on_protect(src + len / 2, len / 2, PROT_READ);
    int replacement = 0;
    {
      memobj::SnapshotBacking snap{};
      if (!memobj::find_local_snapshot(src, len, &snap)) fatal("find snapshot before unmap");
      // Force the entire old lookup-to-retain window, with no scheduler timing guess.
      pthread_t worker;
      if (pthread_create(&worker, nullptr, +[](void* arg) -> void* {
            vm::release(src, len);
            memobj::collect_unlocked();
            int fd = memobj::new_backing(len, static_cast<int*>(arg), true);
            const uint8_t byte = 0xa7;
            if (fd < 0 || pwrite(fd, &byte, 1, 0) != 1) fatal("create replacement snapshot");
            close(fd);
            return nullptr;
          }, &replacement)) fatal("start snapshot unmapper");
      pthread_join(worker, nullptr);

      bool immutable = false;
      const bool retained = memobj::retain(snap.entry_id, &immutable);
      int fd = retained ? memobj::fd_for(snap.entry_id, true) : -1;
      uint8_t byte = 0;
      const bool original = fd >= 0 && pread(fd, &byte, 1, snap.file_off) == 1 && byte == 0x69;
      if (fd >= 0) close(fd);
      char label[128];
      snprintf(label, sizeof label, "%s lookup pins original bytes across unmap and collection",
               split ? "split" : "single");
      check(retained && immutable && original && replacement != static_cast<int>(root_id), label);

      int view = memobj::new_view(snap.entry_id, snap.file_off, len, 1);
      uint64_t mapped = dst;
      const bool mapped_ok = view > 0 && !memobj::map_entry(view, &mapped, len, 0, 0, 0, true, PROT_READ);
      snprintf(label, sizeof label, "%s lookup transfers the original snapshot to a view",
               split ? "split" : "single");
      check(mapped_ok && *reinterpret_cast<const uint8_t*>(dst) == 0x69, label);
      vm::release(dst, len);
      if (view > 0) memobj::port_gone(view);
      if (retained) memobj::port_gone(snap.entry_id);
    }
    memobj::collect_unlocked();
    bool released = false;
    {
      shm::Hold guard(memobj::g->lock);
      released = !memobj::g->entries[root_id].used;
    }
    check(released, split ? "split lookup releases its pin at scope exit"
                          : "single lookup releases its pin at scope exit");
    memobj::port_gone(replacement);
    memobj::collect_unlocked();
  }
  // Concurrent or overlapping VM_COPY must not clobber an active CoW guard's orig_prot.
  {
    if (mmap(reinterpret_cast<void*>(src), len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
      fatal("map cow guard overlap source");
    memset(reinterpret_cast<void*>(src), 0x42, len);
    check(memobj::begin_cow_guard(src, len, PROT_READ | PROT_WRITE),
          "install initial writable cow guard");
    check(memobj::logical_prot(src, PROT_READ) == (PROT_READ | PROT_WRITE),
          "initial cow guard preserves writable logical prot");

    // Simulate a second thread calling make_entry(VM_COPY) while the guard is in flight
    // (find_local_snapshot misses entry_id == 0 and /proc/self/maps reports PROT_READ).
    uint64_t size = len, second_id = 0;
    uint32_t port = 0;
    int kr = memobj::make_entry(&size, src, PROT_READ | 0x200000u, 0, &port);
    check(kr == 0, "second make_entry(VM_COPY) succeeds during active cow guard");
    if (kr == 0 && entry_of(port, &second_id) == mig::Kobj::kMemEntry) {
      int sfd = memobj::fd_for(static_cast<int>(second_id), true);
      uint8_t byte = 0;
      check(sfd >= 0 && pread(sfd, &byte, 1, 0) == 1 && byte == 0x42,
            "second make_entry(VM_COPY) captures original bytes");
      if (sfd >= 0) close(sfd);
      ipc::port_deallocate(port);
    }
    check(memobj::logical_prot(src, PROT_READ) == (PROT_READ | PROT_WRITE),
          "second make_entry(VM_COPY) preserves active cow guard writable orig_prot");
    check(!memobj::begin_cow_guard(src, len, PROT_READ),
          "begin_cow_guard rejects full overlap with active cow guard");
    check(!memobj::begin_cow_guard(src + len / 2, len / 2, PROT_READ),
          "begin_cow_guard rejects partial overlap with active cow guard");

    int idx = -1;
    int fd = memobj::new_backing(len, &idx, true);
    if (fd < 0) fatal("create backing for initial cow guard commit");
    uint8_t fill = 0x42;
    if (pwrite(fd, &fill, 1, 0) != 1) fatal("seed backing");
    check(memobj::commit_cow_guard(src, len, idx, fd, PROT_READ | PROT_WRITE),
          "initial cow guard still commits without being stolen");
    close(fd);
    check(memobj::logical_prot(src, PROT_READ) == (PROT_READ | PROT_WRITE),
          "committed cow guard keeps writable logical prot");
    check(!memobj::begin_cow_guard(src, len, PROT_READ),
          "begin_cow_guard rejects overlap with committed writable cow snapshot");
    check(memobj::on_write_fault(src),
          "write fault restores write permission after overlapping VM_COPY");
    *reinterpret_cast<uint8_t*>(src) = 0x99;
    check(*reinterpret_cast<const uint8_t*>(src) == 0x99,
          "guest write succeeds after write fault recovery");
    memobj::port_gone(idx);
    vm::release(src, len);
    memobj::collect_unlocked();
  }
  cleanup_dir(path::g_shm_dir);
  if (rmdir(root)) fatal("remove snapshot pin directory");
  printf("memobjsnapshotpintest: %d passed, %d failed\n", g_pass, g_fail);
  return g_fail ? 1 : 0;
}
