// SPDX-License-Identifier: GPL-3.0-or-later

#include "path.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <mutex>
#include <optional>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#include <string>
#include <string_view>
#include <vector>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <cstdlib>
#include <vector>

#include <cstring>
#include <sys/stat.h>
#include <unistd.h>

#include "darwin.h"
#include "fold_names.h"
#include "log.h"
#include "macho.h"
#include "open_guard.h"
#include "unicode_name.h"

namespace idroid::path {
namespace {

char g_root[kMax];
char g_shm[kMax + 32];
size_t g_root_len;
char g_cwd[kMax] = "/";
// A thread's own working directory (__pthread_chdir, __pthread_fchdir), or empty: the
// process's. Relative paths the thread names are taken from it while it has one.
thread_local std::string t_cwd;
// The process's root directory once chroot(2) moved it (a resolved guest path, never
// ending in a slash), or null while it is the guest's own "/". Absolute names, ".." and
// absolute symbolic link targets stop there. A root is never changed or freed once it is
// published, so a lookup on another thread keeps the one it began with.
std::atomic<const std::string*> g_chroot{nullptr};

// Appends component c (length n) to the guest path buffer p (length *len).
bool append(char* p, size_t* len, const char* c, size_t n) {
  if (*len + 1 + n + 1 > kMax) return false;
  if (*len == 0 || p[*len - 1] != '/') p[(*len)++] = '/';
  memcpy(p + *len, c, n);
  *len += n;
  p[*len] = 0;
  return true;
}

void pop(char* p, size_t* len) {
  while (*len > 1 && p[*len - 1] != '/') --*len;
  if (*len > 1) --*len;
  p[*len] = 0;
}

bool to_host(const char* guest, char* host) {
  size_t n = strlen(guest);
  if (g_root_len + n + 1 > kMax) return false;
  memcpy(host, g_root, g_root_len);
  memcpy(host + g_root_len, guest, n + 1);
  return true;
}

// APFS finds a file by any spelling of its name that is canonically the same (Apple File
// System Guide, FAQ: "normalization-insensitive"), and keeps the one it was made with. The
// host's filesystem takes a name's bytes. Foundation asks for every name decomposed, so a
// file made with a composed "é" (an app's package, a file from Android) is found only here.
// The last component of guest (from start on), when it is not there as spelled, becomes the
// first of its usual spellings that is. Each is looked up, not the directory read: that
// would cost every new name in a large directory a pass over all of it. A name that mixes
// them is found by its own bytes alone.
void find_name_variant(char* guest, size_t* len, size_t start) {
  const char* name = guest + start;
  const size_t n = *len - start;
  if (std::all_of(name, name + n, [](unsigned char c) { return c < 0x80; })) return;
  constexpr unicode::Form kForms[] = {unicode::Form::kNfc, unicode::Form::kNfd, unicode::Form::kToneMarks,
                                      unicode::Form::kComposed};
  char host[kMax], tried[std::size(kForms)][NAME_MAX + 1];
  struct stat st;
  if (!to_host(guest, host) || lstat(host, &st) == 0 || (errno != ENOENT && errno != ENAMETOOLONG)) return;
  const unicode::Name spellings(name, n);
  char* at = host + strlen(host) - n;
  size_t count = 0;
  for (auto form : kForms) {
    char* other = tried[count];
    const size_t size = spellings.spell(form, other, sizeof tried[0]);
    if (!size || start + size >= kMax || at + size >= host + kMax || !strcmp(other, name)) continue;
    if (std::any_of(tried, tried + count, [&](const char* t) { return !strcmp(t, other); })) continue;
    ++count;
    memcpy(at, other, size + 1);
    if (lstat(host, &st) != 0) continue;
    memcpy(guest + start, other, size + 1);
    *len = start + size;
    return;
  }
}

constexpr size_t kSysCacheSlots = 1024;
struct alignas(64) SysCacheSlot {
  std::atomic_flag busy{};
  bool valid{false};
  uint8_t kind{0};  // 1 = dir, 2 = symlink, 3 = nothing there (a Mac's sealed volume only)
  uint16_t klen{0};
  uint16_t tlen{0};
  uint32_t gen{0};
  uint64_t hash{0};
  uint64_t dir_ino{0};
  char key[256];
  char target[256];
};
SysCacheSlot g_sys_cache[kSysCacheSlots];
std::atomic<uint32_t> g_local_sys_cache_gen{1};
std::atomic<uint32_t>* g_sys_cache_gen = &g_local_sys_cache_gen;
void* g_sys_cache_gen_map = nullptr;

inline uint32_t current_sys_cache_gen() {
  return g_sys_cache_gen->load(std::memory_order_acquire);
}

uint64_t fnv1a(const char* s, size_t n) {
  uint64_t h = 14695981039346656037ull;
  for (size_t i = 0; i < n; ++i) {
    h ^= static_cast<uint8_t>(s[i]);
    h *= 1099511628211ull;
  }
  return h;
}

bool has_prefix(const char* s, size_t len, const char* p, size_t plen) {
  return len >= plen && memcmp(s, p, plen) == 0 && (len == plen || s[plen] == '/');
}

bool is_cacheable_system_prefix(const char* guest, size_t len) {
  if (len < 4 || len >= 256 || guest[0] != '/') return false;
  if (has_prefix(guest, len, "/System", 7)) {
    if (has_prefix(guest, len, "/System/Library/Caches", 22)) return false;
    if (has_prefix(guest, len, "/System/Volumes", 15)) return false;
    return true;
  }
  if (has_prefix(guest, len, "/usr", 4)) {
    if (has_prefix(guest, len, "/usr/local", 10)) return false;
    return true;
  }
  return has_prefix(guest, len, "/bin", 4) || has_prefix(guest, len, "/sbin", 5);
}

bool is_cacheable_system_path(const char* guest, size_t len) {
  // Of what is mounted under /System/Volumes only the cryptexes are sealed too, with the two
  // folders that lead to them. dyld looks there for each library of the shared cache.
  if (darwin::g_macos_ssv && len < 256 && has_prefix(guest, len, "/System/Volumes", 15) &&
      (len == 15 || has_prefix(guest, len, "/System/Volumes/Preboot/Cryptexes", 33) ||
       (len == 23 && !memcmp(guest, "/System/Volumes/Preboot", 23))))
    return darwin::is_macos_sealed_guest_path(guest);
  if (!is_cacheable_system_prefix(guest, len)) return false;
  return !darwin::g_macos_ssv || darwin::is_macos_sealed_guest_path(guest);
}

bool sys_cache_lookup(const char* key, size_t klen, uint64_t h, uint32_t gen, uint8_t* kind_out,
                      char* target_out, size_t* tlen_out, uint64_t* dir_ino = nullptr) {
  SysCacheSlot& slot = g_sys_cache[h & (kSysCacheSlots - 1)];
  if (slot.busy.test_and_set(std::memory_order_acquire)) return false;
  bool hit = false;
  if (slot.valid && slot.gen == gen && slot.hash == h && slot.klen == klen &&
      memcmp(slot.key, key, klen) == 0) {
    if (slot.kind == 1 || slot.kind == 3) {
      *kind_out = slot.kind;
      if (dir_ino && slot.kind == 1) *dir_ino = slot.dir_ino;
      hit = true;
    } else if (slot.kind == 2 && target_out && slot.tlen < 256) {
      *kind_out = 2;
      if (tlen_out) *tlen_out = slot.tlen;
      memcpy(target_out, slot.target, slot.tlen + 1);
      hit = true;
    }
  }
  slot.busy.clear(std::memory_order_release);
  return hit;
}

void sys_cache_insert(const char* key, size_t klen, uint64_t h, uint32_t gen, uint8_t kind,
                      const char* target, size_t tlen, uint64_t dir_ino = 0) {
  if (klen >= 256 || (kind == 2 && tlen >= 256)) return;
  SysCacheSlot& slot = g_sys_cache[h & (kSysCacheSlots - 1)];
  if (slot.busy.test_and_set(std::memory_order_acquire)) return;
  slot.valid = false;
  slot.gen = gen;
  slot.hash = h;
  slot.klen = static_cast<uint16_t>(klen);
  slot.kind = kind;
  slot.dir_ino = dir_ino;
  memcpy(slot.key, key, klen + 1);
  if (kind == 2) {
    slot.tlen = static_cast<uint16_t>(tlen);
    memcpy(slot.target, target, tlen + 1);
  } else {
    slot.tlen = 0;
  }
  slot.valid = true;
  slot.busy.clear(std::memory_order_release);
}

// ---- names in another case -----------------------------------------------------------------------

// A Mac's volume finds "name" where there is "Name" (fold_names.h). The host's does not, so a name that is
// not there as it is spelled is looked for among those that are. Most lookups that fail are for names that
// are there in no spelling: a filter of what each directory has, kept for as long as the directory stays the
// same, answers those without reading it.
// shortcut: two spellings made at the same instant by two threads both stay; hold the directory if seen.
struct alignas(64) FoldSlot {
  std::atomic_flag busy;
  uint32_t part, parts;  // a directory of many names has a slot for each part of them, by their hash
  uint64_t dev, ino;
  int64_t changed;  // the directory's ctime, which no program can set back
  uint64_t bits[64];
};
constexpr size_t kFoldSlots = 4096, kFoldNames = 512;  // eight bits a name: one in thirty is read for nothing
FoldSlot* g_fold_slots = nullptr;
thread_local char t_spelled[256];

int64_t changed_at(const struct stat& st) { return st.st_ctim.tv_sec * 1000000000ll + st.st_ctim.tv_nsec; }

// Calls f with the slot of a part of a directory, or gives false where another is at it.
template <typename F>
bool with_slot(const struct stat& dir, uint32_t part, F f) {
  const uint64_t key[] = {dir.st_dev, dir.st_ino, part};
  FoldSlot& s = g_fold_slots[fnv1a(reinterpret_cast<const char*>(key), sizeof key) & (kFoldSlots - 1)];
  if (s.busy.test_and_set(std::memory_order_acquire)) return false;
  f(s);
  s.busy.clear(std::memory_order_release);
  return true;
}
bool slot_is(const FoldSlot& s, const struct stat& dir, uint32_t part) {
  return s.parts && s.part == part && s.dev == dir.st_dev && s.ino == dir.st_ino && s.changed == changed_at(dir);
}
template <typename F>
bool each_bit(uint64_t h, F f) {
  for (int i = 0; i < 3; ++i, h >>= 12)
    if (!f((h >> 6) & 63, uint64_t{1} << (h & 63))) return false;
  return true;
}

// Whether a directory may have a name of this hash: false only where it is known to have none.
bool may_have(const struct stat& dir, uint64_t h) {
  if (!g_fold_slots) return true;
  uint32_t parts = 0;
  bool may = true;
  auto look = [&](uint32_t part) {
    return with_slot(dir, part, [&](const FoldSlot& s) {
      if (!slot_is(s, dir, part)) return;
      parts = s.parts;
      if (h % parts == part) may = each_bit(h >> 24, [&](size_t w, uint64_t b) { return (s.bits[w] & b) != 0; });
    });
  };
  if (!look(0) || !parts) return true;
  const uint32_t part = h % parts;
  return part ? (!look(part) || may) : may;
}

void keep_names(const struct stat& dir, const std::vector<uint64_t>& hashes) {
  // A change in the same tick as this reading would leave the directory's time as it is.
  timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  if (!g_fold_slots || now.tv_sec * 1000000000ll + now.tv_nsec - changed_at(dir) < 50'000'000) return;
  const uint32_t parts = static_cast<uint32_t>(hashes.size() / kFoldNames + 1);
  if (parts > 64) return;
  for (uint32_t part = 0; part < parts; ++part)
    with_slot(dir, part, [&](FoldSlot& s) {
      s.part = part, s.parts = parts, s.dev = dir.st_dev, s.ino = dir.st_ino, s.changed = changed_at(dir);
      memset(s.bits, 0, sizeof s.bits);
      for (const uint64_t h : hashes)
        if (h % parts == part) each_bit(h >> 24, [&](size_t w, uint64_t b) { return s.bits[w] |= b, true; });
    });
}

// The host path of a name that is not there: true with the name put as the directory spells it, if it has it.
bool as_there(char* host) {
  char* const name = strrchr(host, '/') + 1;
  const size_t asked = strlen(name);
  uint32_t want[fold::kMaxKey], other[fold::kMaxKey];
  size_t n, m;
  if (!asked || asked > 765 || !fold::key(name, want, &n)) return false;
  const uint64_t h = fold::hash(want, n);
  const std::string dir(host, static_cast<size_t>(name - host));
  struct stat before, after;
  if (stat(dir.c_str(), &before) || !may_have(before, h)) return false;

  // A child forked meanwhile must not get the descriptor; a caller may hold a lock that fork takes after
  // this one, so it is not waited for without end.
  std::unique_lock guard(trap::g_open_lock, std::defer_lock);
  for (int i = 0; i < 200 && !guard.try_lock(); ++i) usleep(5);
  const int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return false;
  struct Entry { uint64_t ino; int64_t off; uint16_t size; uint8_t type; char name[]; };  // linux_dirent64
  constexpr size_t kBuffer = 32768;
  auto buffer = std::make_unique<char[]>(kBuffer);
  std::vector<uint64_t> hashes;
  char found[256] = "";
  long got = 0;
  while (!found[0] && (got = syscall(SYS_getdents64, fd, buffer.get(), kBuffer)) > 0) {
    for (long at = 0; at < got;) {
      const auto* e = reinterpret_cast<const Entry*>(buffer.get() + at);
      at += e->size;
      if (!fold::key(e->name, other, &m)) continue;
      const uint64_t eh = fold::hash(other, m);
      hashes.push_back(eh);
      if (eh != h || m != n || memcmp(other, want, n * sizeof *want)) continue;
      snprintf(found, sizeof found, "%s", e->name);
      break;
    }
  }
  if (!found[0] && !got && !fstat(fd, &after) && changed_at(after) == changed_at(before)) keep_names(before, hashes);
  close(fd);
  if (!found[0] || static_cast<size_t>(name - host) + strlen(found) >= kMax) return false;
  strcpy(name, found);
  return true;
}

// The same for the last name of a guest path, whose host path is `host`.
bool as_there(char* out, size_t* len, char* host) {
  if (!folds() || !strncmp(out, "/dev/", 5) || !as_there(host)) return false;
  *len = strlen(host) - g_root_len;
  memcpy(out, host + g_root_len, *len + 1);
  return true;
}

}  // namespace

bool folds() { return darwin::g_macos_ssv; }

bool may_make(const char* host) {
  uint32_t key[fold::kMaxKey];
  size_t n;
  const char* name = strrchr(host, '/');
  return !folds() || !name || strlen(name) > 765 || fold::key(name + 1, key, &n);
}

const char* spelled() { return t_spelled; }

size_t fold_cache_size() { return sizeof(FoldSlot) * kFoldSlots; }

void init_fold_cache(void* zeroed) { g_fold_slots = static_cast<FoldSlot*>(zeroed); }

uint64_t cached_sealed_directory_inode(const char* guest) {
  if (!darwin::g_macos_ssv) return 0;
  const size_t len = strlen(guest);
  if (!is_cacheable_system_path(guest, len)) return 0;
  uint8_t kind;
  uint64_t ino = 0;
  sys_cache_lookup(guest, len, fnv1a(guest, len), current_sys_cache_gen(), &kind, nullptr, nullptr, &ino);
  return ino;
}

void set_root(const char* r_in) {
  // Absolute: host paths read back from /proc/self/fd are matched against it.
  char abs[kMax];
  const char* r = realpath(r_in, abs) ? abs : r_in;
  g_root_len = strlen(r);
  while (g_root_len > 1 && r[g_root_len - 1] == '/') --g_root_len;
  memcpy(g_root, r, g_root_len);
  g_root[g_root_len] = 0;
  if (!g_shm[0]) snprintf(g_shm, sizeof g_shm, "%s/../.ikernel-shm", g_root);
  if (g_sys_cache_gen_map) {
    g_sys_cache_gen = &g_local_sys_cache_gen;
    munmap(g_sys_cache_gen_map, 4096);
    g_sys_cache_gen_map = nullptr;
  }
  for (SysCacheSlot& slot : g_sys_cache) slot.valid = false;
  invalidate_sys_cache();
}

void init_shared_cache_gen(std::atomic<uint32_t>* shared_gen) {
  if (!shared_gen) return;
  uint32_t zero = 0;
  shared_gen->compare_exchange_strong(zero, 1u, std::memory_order_acq_rel, std::memory_order_acquire);
  g_sys_cache_gen = shared_gen;
}

bool init_root_cache_gen(std::atomic<uint32_t>* fallback_gen) {
  if (g_sys_cache_gen_map) {
    g_sys_cache_gen = &g_local_sys_cache_gen;
    munmap(g_sys_cache_gen_map, 4096);
    g_sys_cache_gen_map = nullptr;
  }
  if (g_root_len > 1) {
    const char* slash = strrchr(g_root, '/');
    if (slash && slash > g_root) {
      const size_t plen = static_cast<size_t>(slash - g_root);
      const uint64_t rh = fnv1a(g_root, g_root_len);
      char gen_path[kMax + 64];
      if (plen + 40 < sizeof gen_path) {
        snprintf(gen_path, sizeof gen_path, "%.*s/.ikernel-pathgen-%016llx",
                 static_cast<int>(plen), g_root, static_cast<unsigned long long>(rh));
        int fd = open(gen_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0) {
          struct stat st{};
          bool sized = fstat(fd, &st) == 0;
          if (sized && st.st_size < 4096) {
            uint32_t z = 0;
            sized = pwrite(fd, &z, sizeof z, 4092) == static_cast<ssize_t>(sizeof z);
          }
          void* map = sized ? mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
          close(fd);
          if (map != MAP_FAILED) {
            g_sys_cache_gen_map = map;
            init_shared_cache_gen(reinterpret_cast<std::atomic<uint32_t>*>(map));
            return true;
          }
        }
      }
    }
  }
  init_shared_cache_gen(fallback_gen);
  return false;
}

void invalidate_sys_cache() {
  uint32_t next = g_sys_cache_gen->fetch_add(1, std::memory_order_acq_rel) + 1;
  if (next == 0) g_sys_cache_gen->fetch_add(1, std::memory_order_acq_rel);
}

void maybe_invalidate_sys_cache_host(const char* host_path) {
  if (darwin::g_macos_ssv || !host_path) return;
  char guest[kMax];
  if (strip_root(host_path, guest) && is_cacheable_system_prefix(guest, strlen(guest))) {
    invalidate_sys_cache();
  }
}

const char* root() { return g_root; }
size_t root_len() { return g_root_len; }

void set_shm_parent(const char* dir) {
  char abs[kMax];
  snprintf(g_shm, sizeof g_shm, "%s/.ikernel-shm", realpath(dir, abs) ? abs : dir);
}

const char* shm_dir() { return g_shm; }
const char* cwd() { return t_cwd.empty() ? g_cwd : t_cwd.c_str(); }
const char* process_cwd() { return g_cwd; }

void thread_cwd_clear() { t_cwd.clear(); }

void fork_child() {
  // XNU's fdcopy: a child forked by a thread with a directory of its own starts there.
  if (t_cwd.empty()) return;
  strcpy(g_cwd, t_cwd.c_str());
  t_cwd.clear();
}

// Use only on hosts known to allow openat2 (some Android syscall filters
// predate it). Check the entire spelling on every lookup. In particular, no
// cached assumption about a writable directory survives a rename or symlink
// replacement. Resolving symlinks still requires the guest-root rules below.
static bool direct_lookup(const char* path, size_t n, bool follow_last, char* host,
                          struct stat* st_out, bool* have_st) {
#if defined(SYS_openat2) && defined(RESOLVE_NO_SYMLINKS)
  if (!darwin::g_macos_ssv || path[0] != '/' || n < 10 || path[n - 1] == '/') return false;
  if (strncmp(path, "/Users/", 7) && strncmp(path, "/Applications/", 14) &&
      strncmp(path, "/Library/", 9) && strncmp(path, "/private/var/", 13)) return false;
  for (size_t i = 0; i < n; ++i) {
    if (path[i] == 0) return false;
    if (path[i] != '/') continue;
    const char* s = path + i + 1;
    if (*s == '/' || (*s == '.' && (!s[1] || s[1] == '/' ||
        (s[1] == '.' && (!s[2] || s[2] == '/'))))) return false;
  }
  if (!to_host(path, host)) return false;
  struct open_how how{};
  how.flags = O_PATH | O_CLOEXEC;
  // O_PATH | O_NOFOLLOW may pin a final symlink itself, never its target.
  if (!follow_last) how.flags |= O_NOFOLLOW;
  how.resolve = RESOLVE_NO_SYMLINKS;
  // change_fd and fork may neither replace nor inherit the temporary
  // descriptor. Never wait here: the caller can already hold a lock that
  // fork takes after the open guard. The walker needs no descriptor.
  std::unique_lock guard(trap::g_open_lock, std::try_to_lock);
  if (!guard || trap::g_execing) return false;
  int fd = static_cast<int>(syscall(SYS_openat2, AT_FDCWD, host, &how, sizeof how));
  if (fd < 0) return false;
  if (follow_last && st_out && have_st) *have_st = fstat(fd, st_out) == 0;
  close(fd);
  return true;
#else
  return false;
#endif
}

// ---- MoltenVK of a program's own ----------------------------------------------------------------

static char g_moltenvk[kMax];
static char g_program_dir[kMax];  // what a program carries is under this, which ends in a slash

void set_moltenvk(const char* guest) { snprintf(g_moltenvk, sizeof g_moltenvk, "%s", guest); }

const char* moltenvk() { return g_moltenvk; }

// Which programs' own copy is meant: one inside the same .app, or below the program's directory, which is
// this long in its path. 0 for one of the system's.
static size_t own_dir(std::string_view path) {
  size_t end = path.find(".app/");  // the outermost bundle, whose helpers are of the same program
  if (end != path.npos) {
    end += 5;
  } else {
    // A program without one: its directory, but where many share it.
    end = path.rfind('/') + 1;
    for (std::string_view shared : {"/usr/", "/bin/", "/sbin/", "/opt/", "/System/", "/Library/", "/private/"})
      if (path.starts_with(shared)) return 0;
  }
  return end > 1 && end < kMax ? end : 0;
}

void set_program(const char* guest) {
  g_program_dir[0] = 0;
  if (!g_moltenvk[0]) return;
  if (const size_t end = own_dir(guest))
    snprintf(g_program_dir, sizeof g_program_dir, "%.*s", static_cast<int>(end), guest);
}

// Whether a file (its host path) names a function that only MoltenVK has.
static bool names_moltenvk(const char* host) {
  const int fd = open(host, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  bool found = false;
  uint8_t head[macho::kHeaderSize + 65536];
  uint64_t base = 0;
  ssize_t n = pread(fd, head, sizeof head, 0);
  auto be32 = [&](size_t at) { return __builtin_bswap32(*reinterpret_cast<const uint32_t*>(head + at)); };
  if (n >= 8 && be32(0) == 0xCAFEBABE) {  // a universal file: its arm64 part
    const uint32_t parts = std::min(be32(4), 16u);
    for (uint32_t i = 0; i < parts && !base && n >= static_cast<ssize_t>(8 + (i + 1) * 20); ++i)
      if (be32(8 + i * 20) == macho::kCpuTypeArm64) base = be32(16 + i * 20);
    n = base ? pread(fd, head, sizeof head, static_cast<off_t>(base)) : 0;
  }
  const macho::Header h = n >= static_cast<ssize_t>(macho::kHeaderSize) ? macho::parse_header(head) : macho::Header{};
  if (h.magic == macho::kMagic64) {
    const uint64_t end = std::min<uint64_t>(n, macho::kHeaderSize + uint64_t{h.sizeofcmds});
    uint64_t at = macho::kHeaderSize;
    for (uint32_t i = 0; i < h.ncmds && at + 24 <= end; ++i) {
      uint32_t c[6];
      memcpy(c, head + at, sizeof c);
      if (c[1] < 8) break;
      if (c[0] == 2 /*LC_SYMTAB*/ && c[5]) {
        // Where its names are, in pages of the file.
        const uint64_t names = base + c[4], page = names & ~uint64_t{0xffff};
        const size_t size = static_cast<size_t>(names - page + c[5]);
        struct stat st;
        if (!fstat(fd, &st) && page + size <= static_cast<uint64_t>(st.st_size)) {
          void* map = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, static_cast<off_t>(page));
          if (map != MAP_FAILED) {
            static constexpr char kName[] = "_vkGetMoltenVKConfiguration";
            found = memmem(static_cast<char*>(map) + (names - page), c[5], kName, sizeof kName - 1) != nullptr;
            munmap(map, size);
          }
        }
        break;
      }
      at += c[1];
    }
  }
  close(fd);
  return found;
}

// Whether a library in this directory (a host path) does, or a framework's.
// shortcut: these directories and not those inside them; look deeper when an app keeps its libraries there.
static bool library_names_moltenvk(const std::string& dir) {
  DIR* d = opendir(dir.c_str());
  if (!d) return false;
  bool found = false;
  while (const dirent* e = found ? nullptr : readdir(d)) {
    const std::string_view name = e->d_name;
    if (name == "libMoltenVK.dylib" || name == "MoltenVK.framework") continue;  // it opens the other in its place
    if (name.ends_with(".framework"))
      found = names_moltenvk((dir + "/" + e->d_name + "/" + std::string(name.substr(0, name.size() - 10))).c_str());
    else if (name.ends_with(".dylib") || name.ends_with(".ndll") || name.ends_with(".so"))
      found = names_moltenvk((dir + "/" + e->d_name).c_str());
  }
  closedir(d);
  return found;
}

bool has_moltenvk(const char* program) {
  if (!g_moltenvk[0] || !program || std::string_view(program).starts_with("/System/") || !own_dir(program)) return false;
  char host[kMax];
  if (resolve(program, true, host)) return false;
  if (names_moltenvk(host)) return true;
  // The libraries of an app's program: beside it, and in Frameworks, which iOS's app has beside it too.
  const std::string dir(host, strrchr(host, '/') - host);
  const bool mac = dir.ends_with(".app/Contents/MacOS");
  return (mac || dir.ends_with(".app")) &&
         (library_names_moltenvk(dir) || library_names_moltenvk(dir + (mac ? "/../Frameworks" : "/Frameworks")));
}

static bool own_moltenvk(std::string_view guest) {
  return g_program_dir[0] && guest.starts_with(g_program_dir) &&
         (guest.ends_with("/libMoltenVK.dylib") || guest.ends_with("/MoltenVK.framework/MoltenVK") ||
          guest.ends_with("/MoltenVK.framework/Versions/A/MoltenVK"));
}

const char* firmlink_root(const char* guest) {
  // The same names as macFirmlinkRoots in tools/fwprep/macos.go. Whole components only.
  for (const char* root : {
           "/Users",
           "/private",
           "/Applications",
           "/Library",
           "/opt",
           "/AppleInternal",
           "/cores",
           "/pkg",
           "/System/Library/Caches",
           "/System/Library/Assets",
           "/System/Library/PreinstalledAssets",
           "/System/Library/AssetsV2",
           "/System/Library/PreinstalledAssetsV2",
           "/System/Library/CoreServices/CoreTypes.bundle/Contents/Library",
           "/System/Library/Speech",
           "/usr/local",
           "/usr/libexec/cups",
           "/usr/share/snmp",
       }) {
    if (guest[0] != '/' || guest[1] != root[1]) continue;
    const size_t len = strlen(root);
    if (!strncmp(guest, root, len) && (!guest[len] || guest[len] == '/')) return root;
  }
  return nullptr;
}

bool (*g_path_of_id)(int32_t, uint64_t, char*, size_t) = nullptr;

// `real` as seen from the root `croot`; see to_process_name().
static bool below_root(const std::string* croot, char* real) {
  if (!croot) return true;
  const size_t n = croot->size();
  if (strncmp(real, croot->c_str(), n) != 0 || (real[n] && real[n] != '/')) return false;
  if (real[n]) memmove(real, real + n, strlen(real + n) + 1);
  else strcpy(real, "/");
  return true;
}

// XNU takes no volume 0 and none above INT_MAX.
bool volfs_name(const char* guest, int32_t* fsid, uint64_t* ino, const char** rest) {
  static constexpr char kVol[] = "/.vol/";
  if (strncmp(guest, kVol, sizeof kVol - 1)) return false;
  const char* s = guest + sizeof kVol - 1;
  auto number = [&s](uint64_t max, uint64_t* out) {
    const char* const first = s;
    for (*out = 0; *s >= '0' && *s <= '9'; ++s) {
      const uint64_t digit = static_cast<uint64_t>(*s - '0');
      if (*out > (max - digit) / 10) return false;
      *out = *out * 10 + digit;
    }
    return s != first;
  };
  uint64_t volume;
  if (!number(INT32_MAX, &volume) || !volume || *s != '/') return false;
  while (*s == '/') ++s;
  if (s[0] == '@' && !s[1]) {  // the volume's root
    *ino = 2;
    ++s;
  } else if (!number(UINT64_MAX, ino) || (*s && *s != '/')) {
    return false;
  }
  *fsid = static_cast<int32_t>(volume);
  *rest = s;
  return true;
}

static int resolve_impl(const char* guest, bool follow_last, char* host_out, char* guest_out,
                        const char* base, bool no_link_anywhere,
                        struct stat* st_out, bool* have_st, bool* missing,
                        const std::string* croot, bool by_id = true) {
  if (have_st) *have_st = false;
  t_spelled[0] = 0;
  if (missing) *missing = false;
  if (!guest) return darwin::EFAULT_;
  // pending: the rest of the path still to walk; out: the resolved guest prefix.
  char pending[kMax], out[kMax], link[kMax], tmp[kMax];
  size_t plen = strlen(guest);
  if (plen >= kMax) return darwin::ENAMETOOLONG_;
  if (plen == 0) return darwin::ENOENT_;
  memcpy(pending, guest, plen);
  pending[plen] = 0;
  if (g_direct_lookup && !no_link_anywhere && !croot &&
      direct_lookup(pending, plen, follow_last, tmp, st_out, have_st)) {
    if (guest_out) memcpy(guest_out, pending, plen + 1);
    memcpy(host_out, tmp, g_root_len + plen + 1);
    ILOG(kPath, "path %s -> %s", pending, host_out);
    return 0;
  }
  // "/.nofollow/" (XNU vfs_lookup.c lookup_check_for_resolve_prefix) strips the prefix
  // and sets CN_NOFOLLOW_ANY: any symlink encountered during traversal fails with ELOOP
  // (including the final component when follow_last is true), while calls that do not
  // follow the final component (lstat, unlink, rename, open(O_SYMLINK), ...) still
  // address a final symlink itself. Bare "/.nofollow/" resolves to "/".
  static constexpr char kNoFollow[] = "/.nofollow/";
  bool prefixed = false;
  if (plen >= sizeof kNoFollow - 1 && !memcmp(pending, kNoFollow, sizeof kNoFollow - 1)) {
    memmove(pending + 1, pending + sizeof kNoFollow - 1, plen - (sizeof kNoFollow - 1) + 1);
    pending[0] = '/';
    prefixed = true;
  }
  // As in XNU, the object's name takes the place of its id and is looked up like any other,
  // and the path is looked up as it is where the id names nothing in the process's root.
  // A real name (resolve_real) is never an id: g_path_of_id checks the names it finds that way.
  int32_t fsid;
  uint64_t ino;
  const char* rest;
  if (by_id && volfs_name(pending, &fsid, &ino, &rest) && g_path_of_id && g_path_of_id(fsid, ino, tmp, sizeof tmp) &&
      below_root(croot, tmp)) {
    const size_t name = strcmp(tmp, "/") || !*rest ? strlen(tmp) : 0;
    if (name + strlen(rest) >= kMax) return darwin::ENAMETOOLONG_;
    memmove(pending + name, rest, strlen(rest) + 1);
    memcpy(pending, tmp, name);
  }
  size_t olen;
  const auto start_at_root = [&] {
    olen = croot ? croot->size() : 1;
    memcpy(out, croot ? croot->c_str() : "/", olen + 1);
  };
  if (guest[0] == '/') {
    start_at_root();
  } else {
    const char* b = base ? base : cwd();
    olen = strlen(b);
    memcpy(out, b, olen + 1);
  }
  int links = 0;
  size_t pos = 0;
  while (true) {
    while (pending[pos] == '/') ++pos;
    if (!pending[pos]) break;
    size_t end = pos;
    while (pending[end] && pending[end] != '/') ++end;
    size_t n = end - pos;
    bool last = true;
    for (size_t k = end; pending[k]; ++k)
      if (pending[k] != '/') { last = false; break; }
    // "." and ".." are entries of a directory: what they follow has to be one. A file
    // before them is ENOTDIR, as XNU's namei answers, and one that is not there ENOENT.
    if ((n == 1 && pending[pos] == '.') || (n == 2 && pending[pos] == '.' && pending[pos + 1] == '.')) {
      if (!to_host(out, tmp)) return darwin::ENAMETOOLONG_;
      struct stat st;
      if (lstat(tmp, &st) != 0) return darwin::err(errno);
      if (!S_ISDIR(st.st_mode)) return darwin::ENOTDIR_;
      // ".." of the chroot root is the root itself.
      if (n == 2 && !(croot && *croot == std::string_view(out, olen))) pop(out, &olen);
      pos = end;
      continue;
    }
    size_t saved = olen;
    if (!append(out, &olen, pending + pos, n)) return darwin::ENAMETOOLONG_;
    if (!folds()) find_name_variant(out, &olen, olen - n);  // as_there finds these too
    pos = end;
    if (last && !follow_last) {
      struct stat st;
      if (folds() && to_host(out, tmp) && lstat(tmp, &st) && errno == ENOENT && as_there(out, &olen, tmp))
        snprintf(t_spelled, sizeof t_spelled, "%.*s", static_cast<int>(n), pending + end - n);
    }
    bool firmlink = is_data_firmlink(out);
    if (last && !follow_last && !firmlink) break;
    // A lookup that may pass through no link is left to the walk below, which answers it.
    bool cacheable = !prefixed && !no_link_anywhere && is_cacheable_system_path(out, olen);
    uint64_t ch = 0;
    uint32_t cgen = 0;
    ssize_t ln = 0;
    bool gone = false;
    if (cacheable) {
      ch = fnv1a(out, olen);
      // Sample generation before any lookup or lstat so a concurrent mutation that bumps
      // the generation invalidates an in-flight insertion rather than publishing stale state.
      cgen = current_sys_cache_gen();
      uint8_t ckind = 0;
      size_t clen = 0;
      if (sys_cache_lookup(out, olen, ch, cgen, &ckind, link, &clen)) {
        if (ckind == 1 && (!last || !st_out)) continue;
        gone = ckind == 3;
        if (ckind == 2) {
          ln = static_cast<ssize_t>(clen);
          link[ln] = 0;
          goto follow_link;
        }
      }
    }
    if (!to_host(out, tmp)) return darwin::ENAMETOOLONG_;
    struct stat st;
    int err;  // set below: follow_link is jumped to past it
    err = gone ? ENOENT : lstat(tmp, &st) ? errno : 0;
    if (err == ENOENT && !gone && as_there(out, &olen, tmp)) {
      cacheable = false;  // kept by the spelling that is there
      firmlink = is_data_firmlink(out);
      err = lstat(tmp, &st) ? errno : 0;
    }
    if (err) {
      // Nothing can appear on a Mac's sealed volume, so what is missing there stays so: dyld
      // asks for every library of the shared cache by name, at each launch.
      if (!gone && err == ENOENT) {
        gone = true;
        if (cacheable && darwin::g_macos_ssv) sys_cache_insert(out, olen, ch, cgen, 3, nullptr, 0);
      }
      if (last && missing) *missing = gone;
      // Once an intermediate component does not exist (ENOENT), none of its
      // descendants can be symlinks. Append the remaining normalized components
      // without issuing redundant lstat() calls unless "." or ".." appears,
      // which keeps existing traversal semantics intact.
      if (!last && gone) {
        size_t rp = pos;
        bool has_dot = false;
        while (pending[rp]) {
          while (pending[rp] == '/') ++rp;
          if (!pending[rp]) break;
          size_t re = rp;
          while (pending[re] && pending[re] != '/') ++re;
          size_t rn = re - rp;
          if ((rn == 1 && pending[rp] == '.') ||
              (rn == 2 && pending[rp] == '.' && pending[rp + 1] == '.')) {
            has_dot = true;
            break;
          }
          rp = re;
        }
        if (!has_dot) {
          while (pending[pos]) {
            while (pending[pos] == '/') ++pos;
            if (!pending[pos]) break;
            size_t re = pos;
            while (pending[re] && pending[re] != '/') ++re;
            if (!append(out, &olen, pending + pos, re - pos)) return darwin::ENAMETOOLONG_;
            pos = re;
          }
          if (missing) *missing = true;
          break;
        }
      }
      continue;
    }
    if (!S_ISLNK(st.st_mode)) {
      if (cacheable && S_ISDIR(st.st_mode))
        sys_cache_insert(out, olen, ch, cgen, 1, nullptr, 0, st.st_ino);
      if (last && follow_last && st_out && have_st) {
        *st_out = st;
        *have_st = true;
      }
      continue;
    }
    // A lookup that may not pass through a link at all stops at the first one it meets in
    // the middle of the path, the way XNU's namei answers FSOPT_NOFOLLOW_ANY. A path
    // under "/.nofollow/" (that prefix taken off above) passes through none: that is
    // XNU's own rule (vfs_lookup.c), and the one main's resolver keeps as well.
    if (last && (prefixed || no_link_anywhere) && link_body(tmp, link)) {
      pop(out, &olen);
      const char* name = strrchr(link, '/') + 1;
      if (!append(out, &olen, name, strlen(name))) return darwin::ENAMETOOLONG_;
      continue;
    }
    if ((prefixed || no_link_anywhere) && !firmlink) return darwin::ELOOP_;
    ln = readlink(tmp, link, sizeof link - 1);
    if (ln <= 0) continue;
    link[ln] = 0;
    if (cacheable) sys_cache_insert(out, olen, ch, cgen, 2, link, static_cast<size_t>(ln));
  follow_link:
    if (!firmlink || strcmp(link, out + sizeof kMacData - 1) != 0) {
      if (last && !follow_last) break;
      if (prefixed || no_link_anywhere || ++links > 32) return darwin::ELOOP_;
    }
    // New pending = link target + rest of the old pending.
    size_t rest = strlen(pending + pos);
    if (static_cast<size_t>(ln) + rest + 1 >= kMax) return darwin::ENAMETOOLONG_;
    memmove(pending + ln, pending + pos, rest + 1);
    memcpy(pending, link, ln);
    pos = 0;
    if (link[0] == '/') {
      start_at_root();
    } else {
      olen = saved; out[olen] = 0;
      if (olen == 0) { out[0] = '/'; out[1] = 0; olen = 1; }
    }
  }
  if (guest_out) memcpy(guest_out, out, olen + 1);
  // Device nodes are the host's (null, zero, random, urandom, tty, ...).
  if (strncmp(out, "/dev/", 5) == 0 && olen < kMax) {
    if (have_st) *have_st = false;
    if (missing) *missing = false;
    // Darwin names a PTY slave /dev/ttysNNN; the host's is /dev/pts/N.
    // (The master, /dev/ptmx, and a slave named /dev/pts/N already pass
    // through unchanged.) The guest name stays /dev/ttysNNN.
    if (strncmp(out, "/dev/ttys", 9) == 0 && out[9]) {
      unsigned ptn = 0;
      bool digits = true;
      for (const char* p = out + 9; *p; ++p) {
        if (*p < '0' || *p > '9' || ptn > 1000000u) { digits = false; break; }
        ptn = ptn * 10 + static_cast<unsigned>(*p - '0');
      }
      if (digits) {
        snprintf(host_out, kMax, "/dev/pts/%u", ptn);
        return 0;
      }
    }
    memcpy(host_out, out, olen + 1);
    return 0;
  }
  if (follow_last && g_moltenvk[0] && own_moltenvk({out, olen})) {
    if (have_st) *have_st = false;
    ILOG(kPath, "path %s -> %s", guest, g_moltenvk);
    return to_host(g_moltenvk, host_out) ? 0 : darwin::ENAMETOOLONG_;
  }
  if (!to_host(out, host_out)) return darwin::ENAMETOOLONG_;
  ILOG(kPath, "path %s -> %s", guest, host_out);
  return 0;
}

static int resolve_impl(const char* guest, bool follow_last, char* host_out, char* guest_out,
                        const char* base, bool no_link_anywhere,
                        struct stat* st_out, bool* have_st, bool* missing) {
  return resolve_impl(guest, follow_last, host_out, guest_out, base, no_link_anywhere,
                      st_out, have_st, missing, g_chroot.load(std::memory_order_acquire));
}

int fd_guest_path(int fd, char* out, char* sealed_host) {
  char proc[64], host[kMax];
  format_proc_self_fd(proc, sizeof proc, fd);
  ssize_t n = readlink(proc, host, sizeof host);
  if (n <= 0) return darwin::EBADF_;
  if (n == sizeof host) return darwin::ENAMETOOLONG_;
  host[n] = 0;
  const bool rooted = strip_root(host, out);
  if (!rooted) strcpy(out, host);
  if (sealed_host) {
    // The kernel's path to an open directory is already canonical. Keep
    // mutable paths, virtual devices, unlinked directories, and non-directory
    // descriptors (such as O_SYMLINK / O_PATH|O_NOFOLLOW links) on the walk.
    struct stat st{};
    if (rooted && is_cacheable_system_path(out, strlen(out)) &&
        !std::string_view(host).ends_with(" (deleted)") &&
        fstat(fd, &st) == 0 && S_ISDIR(st.st_mode))
      memcpy(sealed_host, host, n + 1);
    else
      sealed_host[0] = 0;
  }
  return 0;
}

int resolve_real(const char* real, bool follow_last, char* host_out, char* guest_out) {
  const std::string* const croot = g_chroot.load(std::memory_order_acquire);
  if (!real || real[0] != '/' || !croot)
    return resolve_impl(real, follow_last, host_out, guest_out, nullptr, false, nullptr, nullptr,
                        nullptr, croot, false);
  while (*real == '/') ++real;
  return resolve_impl(*real ? real : ".", follow_last, host_out, guest_out, "/", false, nullptr,
                      nullptr, nullptr, croot, false);
}

bool to_process_name(char* real) { return below_root(g_chroot.load(std::memory_order_acquire), real); }

bool chrooted() { return g_chroot.load(std::memory_order_acquire) != nullptr; }

const char* process_root() {
  const std::string* const croot = g_chroot.load(std::memory_order_acquire);
  return croot ? croot->c_str() : "/";
}

static int set_cwd(const char* resolved, const struct stat& st, bool thread) {
  if (!S_ISDIR(st.st_mode)) return darwin::ENOTDIR_;
  if (thread) t_cwd = resolved;
  else strcpy(g_cwd, resolved);
  return 0;
}

int chdir_fd(int fd, bool thread) {
  char guest[kMax], sealed[kMax];
  if (int e = fd_guest_path(fd, guest, sealed)) return e;
  struct stat st;
  if (!sealed[0]) {
    char host[kMax], resolved[kMax];
    if (int e = resolve_real(guest, true, host, resolved)) return e;
    if (stat(host, &st) != 0) return darwin::err(errno);
    return set_cwd(resolved, st, thread);
  }
  // The caller can replace fd after the path read. Check that same sealed path.
  if (stat(sealed, &st) != 0) return darwin::err(errno);
  return set_cwd(guest, st, thread);
}

int chdir(const char* guest, bool thread) {
  char host[kMax], resolved[kMax];
  struct stat st;
  bool have_st;
  if (int e = resolve_impl(guest, true, host, resolved, nullptr, false, &st, &have_st, nullptr))
    return e;
  if (!have_st && stat(host, &st) != 0) return darwin::err(errno);
  return set_cwd(resolved, st, thread);
}

// A second name is no link to the guest: a lookup that stops at one is at the file.
static void at_file(char* host) {
  char body[kMax];
  if (!darwin::is_immutable_system_path(host) && link_body(host, body)) strcpy(host, body);
}

// chroot(2): moves the process's root to the directory guest names paths from now on.
// The working directory stays where it was, as XNU leaves it (and a relative name can
// still walk out of the root from there, as on any system). The caller's privilege is
// the syscall's check.
int chroot(const char* guest) {
  char host[kMax], resolved[kMax];
  struct stat st{};
  bool have_st = false;
  if (int e = resolve_impl(guest, true, host, resolved, nullptr, false, &st, &have_st, nullptr))
    return e;
  if (!have_st && stat(host, &st) != 0) return darwin::err(errno);
  if (!S_ISDIR(st.st_mode)) return darwin::ENOTDIR_;
  size_t n = strlen(resolved);
  while (n > 1 && resolved[n - 1] == '/') --n;
  // "/" is the guest's own root: no root of the process's own to keep.
  g_chroot.store(n == 1 ? nullptr : new std::string(resolved, n), std::memory_order_release);
  return 0;
}

int resolve(const char* guest, bool follow_last, char* host_out, char* guest_out,
            const char* base, bool no_link_anywhere) {
  int e = resolve_impl(guest, follow_last, host_out, guest_out, base, no_link_anywhere,
                       nullptr, nullptr, nullptr);
  if (!e && !follow_last) at_file(host_out);
  return e;
}

int resolve_stat(const char* guest, bool follow_last, char* host_out, struct stat* st_out,
                 bool* have_st, const char* base, char* guest_out, bool* missing) {
  int e = resolve_impl(guest, follow_last, host_out, guest_out, base, false, st_out, have_st, missing);
  if (!e && !follow_last) at_file(host_out);
  return e;
}

namespace {

constexpr std::string_view kSecondName = "././";  // begins the target of a second name

std::string_view folder_of(const char* path) {
  const char* slash = strrchr(path, '/');
  return {path, slash ? static_cast<size_t>(slash - path + 1) : 0};
}
const char* name_of(const char* path) { return path + folder_of(path).size(); }

bool sibling(const char* path, const char* name, char* out) {
  const std::string_view folder = folder_of(path);
  return snprintf(out, kMax, "%.*s%s", static_cast<int>(folder.size()), folder.data(), name) < static_cast<int>(kMax);
}

// The name a second name points at, or false.
bool second_name_target(const char* path, char (&name)[256]) {
  char target[sizeof name + kSecondName.size()];
  const ssize_t n = readlink(path, target, sizeof target);
  if (n <= static_cast<ssize_t>(kSecondName.size()) || n >= static_cast<ssize_t>(sizeof target) ||
      memcmp(target, kSecondName.data(), kSecondName.size())) return false;
  const size_t len = n - kSecondName.size();
  memcpy(name, target + kSecondName.size(), len);
  name[len] = 0;
  return !strchr(name, '/');
}

// Two names change together: whoever changes a pair holds its folder.
class FolderLock {
 public:
  explicit FolderLock(const char* path)
      : fd_(open(std::string(folder_of(path)).c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)) {
    // Not forever: a guest may hold a lock of its own on the folder.
    for (int tries = 0; fd_ >= 0 && !(held_ = !flock(fd_, LOCK_EX | LOCK_NB)) && tries < 1000; ++tries) usleep(1000);
  }
  ~FolderLock() {
    if (held_) flock(fd_, LOCK_UN);  // a child forked meanwhile has the descriptor too
    if (fd_ >= 0) close(fd_);
  }
  FolderLock(const FolderLock&) = delete;
  FolderLock& operator=(const FolderLock&) = delete;
  explicit operator bool() const { return held_; }

 private:
  int fd_;
  bool held_ = false;
};

void forget_second_name(const char* body) {
  struct stat st;
  removexattr(body, darwin::kLinkName);
  if (!lstat(body, &st) && S_ISREG(st.st_mode)) chmod(body, st.st_mode & 07777 & ~S_ISVTX);
}

int add_second_name(const char* src, const char* dst, int denied) {
  struct stat st;
  if (folder_of(src) != folder_of(dst) || lstat(src, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1) return denied;
  FolderLock lock(src);
  if (!lock) return EBUSY;
  if (!lstat(dst, &st)) return EEXIST;
  if (lstat(src, &st)) return errno;
  char other[kMax];
  if (link_partner(src, other)) return EMLINK;
  const char* name = name_of(dst);
  if (setxattr(src, darwin::kLinkName, name, strlen(name), 0)) return errno;
  const std::string target = std::string(kSecondName) + name_of(src);
  if (!chmod(src, (st.st_mode & 07777) | S_ISVTX) && !symlink(target.c_str(), dst)) return 0;
  const int error = errno;
  forget_second_name(src);
  return error;
}

const char* webkit_cache_dir(const char* guest) {
  if (const char* c = strstr(guest, "/NetworkCache/")) return c;
  return strstr(guest, "/WebKitCache/");
}

bool network_cache_link(const char* src, const char* dst) {
  const char* cache = webkit_cache_dir(src + g_root_len);
  const char* blobs = cache ? strstr(cache, "/Blobs/") : nullptr;
  if (!blobs || strncmp(src, dst, blobs - src)) return false;
  std::string_view record(dst + (blobs - src));
  return record.starts_with("/Records/") && record.ends_with("-blob");
}

// WebKit counts each immutable body once via Blobs and deletes it when only
// that name remains. Android can deny hard links, so give the hash and records
// aliases to one file outside WebKit's non-recursive scan of Blobs.
int publish_blob(int fd, const char* src, const char* dst) {
  std::string body = src;
  uint32_t links = 1;
  if (body.find("/Blobs/.idroid/") != std::string::npos) {
    if (fgetxattr(fd, darwin::kBlobLinks, &links, sizeof links) != sizeof links) return EIO;
  } else {
    struct stat st;
    if (fstat(fd, &st)) return errno;
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) return EACCES;
    std::string parent = body.substr(0, body.rfind('/') + 1);
    std::string dir = parent + ".idroid";
    std::string target = ".idroid/" + std::to_string(st.st_ino);
    body = parent + target;
    if (mkdir(dir.c_str(), 0700) && errno != EEXIST) return errno;
    if (lstat(dir.c_str(), &st) || !S_ISDIR(st.st_mode)) return ENOTDIR;
    if (fsetxattr(fd, darwin::kBlobLinks, &links, sizeof links, 0)) return errno;
    // Exchange the file and its alias without a window where the hash is missing.
    if (symlink(target.c_str(), body.c_str())) return errno;
    if (syscall(SYS_renameat2, AT_FDCWD, src, AT_FDCWD, body.c_str(), 2 /*RENAME_EXCHANGE*/)) {
      int error = errno;
      unlink(body.c_str());
      return error;
    }
  }
  if (symlink(body.c_str() + g_root_len, dst)) return errno;
  ++links;
  if (!fsetxattr(fd, darwin::kBlobLinks, &links, sizeof links, 0)) return 0;
  int error = errno;
  unlink(dst);
  return error;
}

bool in_guest_root(const char* p) {
  return g_root_len && strncmp(p, g_root, g_root_len) == 0 && p[g_root_len] == '/';
}

}  // namespace

bool link_partner(const char* body, char* name) {
  char second[256], first[256];
  const ssize_t n = lgetxattr(body, darwin::kLinkName, second, sizeof second - 1);
  if (n <= 0) return false;
  second[n] = 0;
  return !strchr(second, '/') && sibling(body, second, name) && second_name_target(name, first) &&
         !strcmp(first, name_of(body));
}

bool link_body(const char* name, char* body) {
  char first[256], back[kMax];
  return second_name_target(name, first) && sibling(name, first, body) && link_partner(body, back) &&
         !strcmp(name_of(back), name_of(name));
}

bool has_second_name(const char* host_path, int fd) {
  char proc[64], file[kMax], name[kMax];
  if (fd >= 0) format_proc_self_fd(proc, sizeof proc, fd);
  if (fd >= 0 || !strncmp(host_path, "/proc/self/fd/", 14)) {
    const ssize_t n = readlink(fd >= 0 ? proc : host_path, file, sizeof file - 1);
    if (n <= 0) return false;
    file[n] = 0;
    host_path = file;
  }
  return link_partner(host_path, name);
}

void name_itself(char* host, const char* guest) {
  char name[kMax], body[kMax];
  if (sibling(host, name_of(guest), name) && strcmp(name, host) && link_body(name, body) && !strcmp(body, host))
    strcpy(host, name);
}

int rename_linked(const char* from, const char* to, unsigned flags) {
  char f[kMax], t[kMax];
  auto paired = [](const char* name, char* other) { return link_body(name, other) || link_partner(name, other); };
  if (!paired(from, f) && !paired(to, t)) return -1;
  if (flags & 2u /*RENAME_EXCHANGE*/) return EOPNOTSUPP;
  const bool one_folder = folder_of(from) == folder_of(to), ordered = strcmp(from, to) < 0;
  FolderLock lock(ordered ? from : to);
  if (!lock) return EBUSY;
  std::optional<FolderLock> second;
  if (!one_folder && !second.emplace(ordered ? to : from)) return EBUSY;
  struct stat st;
  if (lstat(from, &st)) return errno;
  const bool moves_pair = paired(from, f);
  if (paired(to, t)) {
    if (flags & 1u /*RENAME_NOREPLACE*/) return EEXIST;
    if (!strcmp(t, from) || !strcmp(to, from)) return 0;  // two names of one file: XNU does nothing
    if (S_ISDIR(st.st_mode)) return ENOTDIR;
  } else {
    t[0] = 0;
  }
  // As between volumes: mv copies the file and removes this name.
  if (moves_pair && !one_folder) return EXDEV;
  // The replaced file lives on under its other name.
  // shortcut: replacing a first name leaves it missing for an instant; exchange the two if seen.
  char at[kMax];
  if (t[0] && link_partner(to, at) && rename(to, t)) return errno;
  auto move = [&] { return syscall(SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, flags) ? errno : 0; };
  int error;
  if (moves_pair && link_partner(from, at)) {
    char next[kMax], name[64];
    snprintf(name, sizeof name, ".idroid-link-%d", static_cast<int>(syscall(SYS_gettid)));
    const std::string target = std::string(kSecondName) + name_of(to);
    if (!sibling(from, name, next)) return ENAMETOOLONG;
    if (symlink(target.c_str(), next)) return errno;
    if ((error = move())) unlink(next);
    else if (rename(next, f)) error = errno;
  } else if (!(error = move()) && moves_pair && setxattr(f, darwin::kLinkName, name_of(to), strlen(name_of(to)), 0)) {
    error = errno;
  }
  if (t[0] && !error) forget_second_name(t);
  return error;
}

namespace {
bool is_hex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool is_roothide_root_name(std::string_view name) {
  if (name.size() != 24 || name.substr(0, 8) != ".jbroot-") return false;
  uint64_t val = 0;
  for (size_t i = 8; i < 24; ++i) {
    char c = name[i];
    uint8_t nib = 0;
    if (c >= '0' && c <= '9') nib = static_cast<uint8_t>(c - '0');
    else if (c >= 'a' && c <= 'f') nib = static_cast<uint8_t>(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') nib = static_cast<uint8_t>(c - 'A' + 10);
    else return false;
    val = (val << 4) | nib;
  }
  uint8_t check = 0;
  for (int b = 1; b <= 7; ++b) check ^= static_cast<uint8_t>(val >> (b * 8));
  return check == static_cast<uint8_t>(val);
}

bool jb_bootstrap_path(const char* p) {
  if (!in_guest_root(p)) return false;
  const char* rel = p + g_root_len;
  if (strncmp(rel, "/private/var/jb", 15) == 0 && (rel[15] == 0 || rel[15] == '/')) return true;
  static constexpr std::string_view kRhParent = "/private/var/containers/Bundle/Application/";
  std::string_view sv(rel);
  if (sv.size() < kRhParent.size() + 24 || sv.substr(0, kRhParent.size()) != kRhParent) return false;
  std::string_view rest = sv.substr(kRhParent.size());
  if (!is_roothide_root_name(rest.substr(0, 24))) return false;
  return rest.size() == 24 || rest[24] == '/';
}

bool is_uuid_suffix(std::string_view s) {
  if (s.size() != 36) return false;
  for (size_t i = 0; i < 36; ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (s[i] != '-') return false;
    } else if (!is_hex(s[i])) {
      return false;
    }
  }
  return true;
}

// Matches target-derived sibling temp filenames used for atomic no-clobber publication
// (`<dst>.tmp`, `<dst>.<suffix>.tmp`, `.<dst>.tmp`, `.<dst>.<suffix>.tmp`, `<dst>.<uuid>`,
// or `<dst>_partial` -> `<dst>`).
bool target_derived_tmp_name(std::string_view src_name, std::string_view dst_name) {
  if (dst_name.empty() || dst_name == "." || dst_name == "..") return false;
  if (!dst_name.ends_with(".tmp") && src_name.ends_with(".tmp")) {
    std::string_view stem = src_name.substr(0, src_name.size() - 4);
    auto matches = [&](std::string_view candidate) {
      if (candidate == dst_name) return true;
      if (candidate.size() <= dst_name.size() + 1) return false;
      if (!candidate.starts_with(dst_name) || candidate[dst_name.size()] != '.') return false;
      std::string_view suffix = candidate.substr(dst_name.size() + 1);
      return !suffix.empty() && suffix.front() != '.' && suffix.back() != '.';
    };
    if (matches(stem)) return true;
    return dst_name.front() != '.' && stem.starts_with('.') && matches(stem.substr(1));
  }
  // Same-directory `<dst>.<uuid>` atomic publication (e.g. ChatGPT Local Work executor).
  if (src_name.size() == dst_name.size() + 1 + 36 &&
      src_name.starts_with(dst_name) &&
      src_name[dst_name.size()] == '.' &&
      is_uuid_suffix(src_name.substr(dst_name.size() + 1))) {
    return true;
  }
  // Same-directory `<dst>_partial` atomic publication (e.g. Telegram Postbox MediaBox).
  static constexpr std::string_view kPartial = "_partial";
  if (!dst_name.ends_with(kPartial) &&
      src_name.size() == dst_name.size() + kPartial.size() &&
      src_name.starts_with(dst_name) &&
      src_name.ends_with(kPartial)) {
    return true;
  }
  return false;
}

bool staged_tmp_publish_link(const char* src, const char* dst) {
  if (!in_guest_root(src) || !in_guest_root(dst)) return false;
  if (webkit_cache_dir(src + g_root_len)) return false;
  const char* src_slash = strrchr(src, '/');
  const char* dst_slash = strrchr(dst, '/');
  if (!src_slash || !dst_slash) return false;
  const size_t dir_len = static_cast<size_t>(src_slash - src);
  if (dir_len != static_cast<size_t>(dst_slash - dst) || memcmp(src, dst, dir_len) != 0)
    return false;
  return target_derived_tmp_name(src_slash + 1, dst_slash + 1);
}

// Where a guest path sits inside one of the mobile Containers directories:
// /private/var/mobile/Containers/<kind><uuid>/... Returns the slash after the UUID, or
// null when the path is not inside that container kind.
const char* container_rest(const char* p, const char* kind) {
  if (!in_guest_root(p)) return nullptr;
  const char* rel = p + g_root_len;
  static constexpr char kPrefix[] = "/private/var/mobile/Containers/";
  const size_t prefix_len = sizeof kPrefix - 1;
  if (strncmp(rel, kPrefix, prefix_len) != 0) return nullptr;
  rel += prefix_len;
  const size_t kind_len = strlen(kind);
  if (strncmp(rel, kind, kind_len) != 0) return nullptr;
  rel += kind_len;
  const std::string_view sv(rel);
  if (sv.size() < 36 || !is_uuid_suffix(sv.substr(0, 36))) return nullptr;
  rel += 36;
  return *rel == '/' ? rel : nullptr;
}

const char* app_data_container_rest(const char* p) {
  if (const char* rest = container_rest(p, "Data/Application/")) return rest;
  return container_rest(p, "Data/PluginKitPlugin/");
}

// An app stages a completed file in its own data container's tmp/ and publishes it into a
// Shared/AppGroup container with a hard link (WhatsApp media sending and downloading, #4336).
// Android SELinux denies link on app_data_file, so copy that cross-container publication.
// Only a source inside the app container's tmp/ and a destination inside Shared/AppGroup
// match; links between AppGroups or from a non-tmp source keep the original error, because
// nothing there says the source is a finished file to dispose of.
bool app_tmp_appgroup_publish_link(const char* src, const char* dst) {
  const char* src_rest = app_data_container_rest(src);
  const char* dst_rest = container_rest(dst, "Shared/AppGroup/");
  if (!src_rest || !dst_rest) return false;
  if (webkit_cache_dir(src + g_root_len) || webkit_cache_dir(dst + g_root_len)) return false;
  if (strncmp(src_rest, "/tmp/", 5) != 0 || src_rest[5] == '\0') return false;
  if (dst_rest[1] == '\0' || dst[strlen(dst) - 1] == '/') return false;
  return true;
}

// WhatsApp also stages outgoing media inside its own app container's tmp/ (from
// tmp/documents/<uuid>/ into tmp/documents/ChatMediaSend/) and materialises sticker `.was`
// files with same-directory links in tmp/documents/. Both ends are temporary staging paths in
// the same container, so copy those same-container publications too; links from tmp/ into the
// rest of the container or across containers still keep the original error.
bool app_tmp_same_container_publish_link(const char* src, const char* dst) {
  const char* src_rest = app_data_container_rest(src);
  const char* dst_rest = app_data_container_rest(dst);
  if (!src_rest || !dst_rest) return false;
  if (webkit_cache_dir(src + g_root_len) || webkit_cache_dir(dst + g_root_len)) return false;
  const size_t src_prefix = static_cast<size_t>(src_rest - src);
  if (src_prefix != static_cast<size_t>(dst_rest - dst) || memcmp(src, dst, src_prefix) != 0)
    return false;
  if (strncmp(src_rest, "/tmp/", 5) != 0 || src_rest[5] == '\0') return false;
  if (strncmp(dst_rest, "/tmp/", 5) != 0 || dst_rest[5] == '\0') return false;
  return dst[strlen(dst) - 1] != '/';
}

// On macOS, BOMCopier (installd / ditto) stages framework symlinks (.BC.D_*) and payload
// files (.BC.T_*) under a temporary ".BC.*" name in the destination directory and publishes
// them with linkat(2) followed by unlink(2), which Android SELinux denies with EACCES.
bool macos_bomcopier_link(const char* src, const char* dst) {
  if (!darwin::g_macos_ssv || !in_guest_root(src) || !in_guest_root(dst)) return false;
  if (webkit_cache_dir(src + g_root_len) || webkit_cache_dir(dst + g_root_len)) return false;
  const char* src_slash = strrchr(src, '/');
  const char* dst_slash = strrchr(dst, '/');
  if (!src_slash || !dst_slash) return false;
  const size_t dir_len = static_cast<size_t>(src_slash - src);
  if (dir_len != static_cast<size_t>(dst_slash - dst) || memcmp(src, dst, dir_len) != 0)
    return false;
  return strncmp(src_slash + 1, ".BC.", 4) == 0;
}

int darwin_to_linux_errno(int de) {
  if (de >= 1 && de <= 34 && de != darwin::EDEADLK_) return de;
  switch (de) {
    case darwin::EDEADLK_: return EDEADLK;
    case darwin::EAGAIN_: return EAGAIN;
    case darwin::ENOTSUP_:
    case darwin::EOPNOTSUPP_: return EOPNOTSUPP;
    case darwin::ELOOP_: return ELOOP;
    case darwin::ENAMETOOLONG_: return ENAMETOOLONG;
    case 69: return EDQUOT;
    case 70: return ESTALE;
    case darwin::EOVERFLOW_: return EOVERFLOW;
    case darwin::ENOATTR_: return ENODATA;
    default: return EIO;
  }
}

// Copies guest-visible `user.*` xattrs (excluding internal `user.idroid.*`
// bookkeeping) directly across the opened descriptors so staged publication
// never drops attributes such as quarantine metadata or resource forks.
int copy_guest_xattrs(int in, int out) {
  std::vector<char> names;
  ssize_t list_len = 0;
  for (int attempt = 0; attempt < 4; ++attempt) {
    ssize_t need = flistxattr(in, nullptr, 0);
    if (need < 0) return (errno == ENOTSUP || errno == EOPNOTSUPP) ? 0 : errno;
    if (need == 0) return 0;
    names.resize(static_cast<size_t>(need));
    list_len = flistxattr(in, names.data(), names.size());
    if (list_len >= 0) break;
    if (errno != ERANGE) return errno;
  }
  if (list_len < 0) return ERANGE;

  std::vector<char> value;
  for (ssize_t i = 0; i < list_len;) {
    const char* key = names.data() + i;
    const size_t avail = static_cast<size_t>(list_len - i);
    const size_t key_len = strnlen(key, avail);
    if (key_len == avail) break;
    i += static_cast<ssize_t>(key_len) + 1;
    if (key_len < 5 || strncmp(key, "user.", 5) != 0 ||
        (key_len >= 12 && strncmp(key, "user.idroid.", 12) == 0)) {
      continue;
    }
    ssize_t val_len = -1;
    bool missing = false;
    for (int attempt = 0; attempt < 4; ++attempt) {
      ssize_t need = fgetxattr(in, key, nullptr, 0);
      if (need < 0) {
        if (errno == ENODATA) {
          missing = true;
          break;
        }
        return errno;
      }
      if (need == 0) {
        val_len = 0;
        break;
      }
      value.resize(static_cast<size_t>(need));
      val_len = fgetxattr(in, key, value.data(), value.size());
      if (val_len >= 0) break;
      if (errno == ENODATA) {
        missing = true;
        break;
      }
      if (errno != ERANGE) return errno;
    }
    if (missing) continue;
    if (val_len < 0) return ERANGE;
    const void* data = val_len > 0 ? value.data() : "";
    if (fsetxattr(out, key, data, static_cast<size_t>(val_len), 0) != 0) return errno;
  }
  return 0;
}

// Android SELinux denies file:link / lnk_file:link on app_data_file (EACCES), which breaks
// dpkg's status-old and .dpkg-tmp backup hard links under /private/var/jb, same-directory
// staged `.tmp` atomic publication, an app publishing a tmp/ file into a Shared/AppGroup
// container or within its own tmp/, and macOS BOMCopier `.BC.*` symlink/file publication.

// Materialize an atomic sibling copy (or symlink) with preserved guest metadata/xattrs
// and publish via RENAME_NOREPLACE so EEXIST semantics stay intact.
int copy_file_link(const char* src, const char* dst, bool allow_symlink, bool single_link_only,
                   int fallback_error) {
  struct stat st;
  if (lstat(src, &st) != 0) return errno;
  if (S_ISLNK(st.st_mode)) {
    if (!allow_symlink) return fallback_error;
  } else if (!S_ISREG(st.st_mode)) {
    return (allow_symlink || S_ISDIR(st.st_mode)) ? EPERM : fallback_error;
  } else if (single_link_only && st.st_nlink != 1) {
    return fallback_error;
  }
  struct stat dst_st;
  if (lstat(dst, &dst_st) == 0) return EEXIST;

  static std::atomic<uint64_t> seq{0};
  const char* slash = strrchr(dst, '/');
  std::string dir = slash ? std::string(dst, static_cast<size_t>(slash - dst + 1)) : std::string();
  char suffix[64];
  snprintf(suffix, sizeof suffix, ".idroid-link-%d-%llu",
           static_cast<int>(syscall(SYS_gettid)),
           static_cast<unsigned long long>(seq.fetch_add(1, std::memory_order_relaxed)));
  std::string tmp = dir + suffix;

  if (S_ISLNK(st.st_mode)) {
    char target[kMax];
    ssize_t len = readlink(src, target, sizeof target - 1);
    if (len < 0) return errno;
    target[len] = '\0';
    if (symlink(target, tmp.c_str()) != 0) return errno;
    struct timespec ts[2] = {st.st_atim, st.st_mtim};
    (void)utimensat(AT_FDCWD, tmp.c_str(), ts, AT_SYMLINK_NOFOLLOW);
    if (syscall(SYS_renameat2, AT_FDCWD, tmp.c_str(), AT_FDCWD, dst, 1u /*RENAME_NOREPLACE*/) != 0) {
      int e = errno;
      unlink(tmp.c_str());
      return e;
    }
    return 0;
  }

  int in = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (in < 0) return (!allow_symlink && errno == ELOOP) ? fallback_error : errno;
  if (fstat(in, &st) != 0) {
    int e = errno;
    close(in);
    return e;
  }
  if (!S_ISREG(st.st_mode)) {
    close(in);
    return (allow_symlink || S_ISDIR(st.st_mode)) ? EPERM : fallback_error;
  }
  if (single_link_only && st.st_nlink != 1) {
    close(in);
    return fallback_error;
  }
  darwin::apply_guest_mode(st, src, in, false);
  int out = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (out < 0) {
    int e = errno;
    close(in);
    return e;
  }
  // Ensure owner rw even under a restrictive umask (e.g. 0222), since Linux requires
  // owner write permission on the inode to write user.* extended attributes.
  int copy_err = fchmod(out, 0600) != 0 ? errno : 0;
  char buf[65536];
  while (!copy_err) {
    ssize_t n = read(in, buf, sizeof buf);
    if (n < 0) {
      if (errno == EINTR) continue;
      copy_err = errno;
      break;
    }
    if (n == 0) break;
    for (ssize_t w = 0; w < n;) {
      ssize_t k = write(out, buf + w, static_cast<size_t>(n - w));
      if (k < 0) {
        if (errno == EINTR) continue;
        copy_err = errno;
        break;
      }
      w += k;
    }
    if (copy_err) break;
  }
  if (!copy_err) copy_err = copy_guest_xattrs(in, out);
  if (!copy_err) {
    int64_t cr_sec = st.st_ctim.tv_sec, cr_nsec = st.st_ctim.tv_nsec;
    (void)darwin::get_guest_crtime(src, in, false, &cr_sec, &cr_nsec);
    if (int de = darwin::set_guest_crtime(tmp.c_str(), out, cr_sec, cr_nsec, false))
      copy_err = darwin_to_linux_errno(de);
  }
  if (!copy_err) {
    uint32_t flags = 0;
    int de = darwin::read_guest_flags(src, in, false, &flags, nullptr);
    if (de == 0) {
      if (darwin::g_macos_ssv) flags &= ~darwin::UF_TRACKED_;
      if (flags) {
        if (int sde = darwin::set_guest_flags(tmp.c_str(), out, flags, false))
          copy_err = darwin_to_linux_errno(sde);
      }
    } else if (de != darwin::ENOTSUP_ && de != darwin::EOPNOTSUPP_) {
      copy_err = darwin_to_linux_errno(de);
    }
  }
  if (!copy_err) {
    if (int de = darwin::set_owner(tmp.c_str(), out, st.st_uid, st.st_gid, false, true))
      copy_err = darwin_to_linux_errno(de);
  }
  if (!copy_err) {
    const uint32_t perms = st.st_mode & 07777;
    if (int de = darwin::set_guest_mode(tmp.c_str(), out, perms, false)) {
      copy_err = darwin_to_linux_errno(de);
    } else if (((perms & 0777) | 0600) != perms) {
      uint16_t v = static_cast<uint16_t>(perms);
      if (fsetxattr(out, darwin::kModeAttr, &v, sizeof v, 0) != 0 &&
          errno != ENOTSUP && errno != EOPNOTSUPP) {
        copy_err = errno;
      }
    }
  }
  if (!copy_err) {
    const struct timespec times[2] = {st.st_atim, st.st_mtim};
    if (futimens(out, times) != 0) copy_err = errno;
  }
  close(in);
  if (close(out) != 0 && !copy_err) copy_err = errno;
  if (copy_err) {
    unlink(tmp.c_str());
    return copy_err;
  }
  if (syscall(SYS_renameat2, AT_FDCWD, tmp.c_str(), AT_FDCWD, dst, 1u /*RENAME_NOREPLACE*/) != 0) {
    int e = errno;
    unlink(tmp.c_str());
    return e;
  }
  return 0;
}

bool same_cache_blob_alias(const char* name, const char* body, const char* backing) {
  const size_t prefix = static_cast<size_t>(backing - body);
  if (strncmp(body, name, prefix) != 0) return false;
  const char* tail = name + prefix;
  if (strncmp(tail, "/Blobs/", 7) == 0) return strchr(tail + 7, '/') == nullptr;
  return strncmp(tail, "/Records/", 9) == 0 && std::string_view(tail).ends_with("-blob");
}

}  // namespace

int link_fallback(const char* src, const char* dst, int error) {
  if (error != EACCES && error != EPERM) return error;
  if (!in_guest_root(src) || !in_guest_root(dst)) return error;
  if (network_cache_link(src, dst)) {
    struct stat st;
    if (!lstat(dst, &st)) return EEXIST;
    int fd = open(src, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno;
    error = flock(fd, LOCK_EX) ? errno : publish_blob(fd, src, dst);
    close(fd);
    return error;
  }
  if (jb_bootstrap_path(src) && jb_bootstrap_path(dst)) {
    return copy_file_link(src, dst, /*allow_symlink=*/true, /*single_link_only=*/false, error);
  }
  // shortcut: a file published under its final name is a copy, so while both names are there they
  // are two files; use add_second_name for these too if a program compares them.
  if (staged_tmp_publish_link(src, dst)) {
    return copy_file_link(src, dst, /*allow_symlink=*/false, /*single_link_only=*/true, error);
  }
  if (app_tmp_appgroup_publish_link(src, dst)) {
    return copy_file_link(src, dst, /*allow_symlink=*/false, /*single_link_only=*/true, error);
  }
  if (app_tmp_same_container_publish_link(src, dst)) {
    return copy_file_link(src, dst, /*allow_symlink=*/false, /*single_link_only=*/true, error);
  }
  if (macos_bomcopier_link(src, dst)) {
    return copy_file_link(src, dst, /*allow_symlink=*/true, /*single_link_only=*/true, error);
  }
  // shortcut: XIP archive entries receive independent copies until guest hard links are available.
  if (darwin::g_macos_ssv) {
    constexpr std::string_view staging =
        "/Library/Group Containers/group.com.apple.xip.PKSignedContainer/PKSignedContainer-UnarchiveOperations/";
    const std::string_view source = std::string_view(src).substr(g_root_len);
    const size_t start = source.find(staging);
    if (start != source.npos && source.starts_with("/Users/") &&
        start == source.find('/', sizeof("/Users/") - 1)) {
      const size_t operation_end = source.find('/', start + staging.size());
      if (operation_end != source.npos && std::string_view(dst).starts_with(
              std::string_view(src, g_root_len + operation_end + 1)))
        return copy_file_link(src, dst, /*allow_symlink=*/true, /*single_link_only=*/false, error);
    }
  }
  return add_second_name(src, dst, error);
}

bool blob_alias(const char* name, char* body) {
  if (strncmp(name, g_root, g_root_len) || name[g_root_len] != '/' || !webkit_cache_dir(name + g_root_len))
    return false;
  // The link's own target, in one of the two forms publish_blob writes: the hash's
  // ".idroid/INODE" beside it in Blobs, or a record's guest path to that file. A guest's link
  // that only leads through one of them is the guest's, and stays a link.
  char target[kMax];
  const ssize_t n = readlink(name, target, sizeof target - 1);
  if (n <= 0) return false;
  target[n] = 0;
  const char* slash = strrchr(name, '/');
  int len;
  if (!strncmp(target, ".idroid/", 8)) {
    if (slash - name < 6 || strncmp(slash - 6, "/Blobs", 6)) return false;
    len = snprintf(body, kMax, "%.*s/%s", static_cast<int>(slash - name), name, target);
  } else if (target[0] == '/') {
    len = snprintf(body, kMax, "%s%s", g_root, target);
  } else {
    return false;
  }
  if (len < 0 || static_cast<size_t>(len) >= kMax) return false;
  // The body is in the same cache's Blobs/.idroid, named by its inode, and counts its links.
  const char* backing = strstr(body, "/Blobs/.idroid/");
  if (!backing || !same_cache_blob_alias(name, body, backing)) return false;
  const char* inode = backing + strlen("/Blobs/.idroid/");
  if (!*inode || strspn(inode, "0123456789") != strlen(inode)) return false;
  struct stat st;
  uint32_t links;
  return !lstat(body, &st) && S_ISREG(st.st_mode) &&
         lgetxattr(body, darwin::kBlobLinks, &links, sizeof links) == sizeof links;
}

int unlink_file(const char* name) {
  char other[kMax];
  if (link_body(name, other) || link_partner(name, other)) {
    FolderLock lock(name);
    if (!lock) { errno = EBUSY; return -1; }
    const bool second = link_body(name, other);
    if (second || link_partner(name, other)) {
      const int r = second ? unlink(name) : rename(name, other);
      if (!r) forget_second_name(other);
      return r;
    }
  }
  if (strncmp(name, g_root, g_root_len) || name[g_root_len] != '/' ||
      !webkit_cache_dir(name + g_root_len) ||
      (!strstr(name + g_root_len, "/Blobs/") && !std::string_view(name).ends_with("-blob")))
    return unlink(name);
  char body[kMax];
  if (resolve(name + g_root_len, true, body) || !strcmp(body, name)) return unlink(name);
  const char* backing = strstr(body, "/Blobs/.idroid/");
  if (!backing || !same_cache_blob_alias(name, body, backing)) return unlink(name);
  int fd = open(body, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return errno == ENOENT ? unlink(name) : -1;
  uint32_t links;
  int error = 0;
  if (flock(fd, LOCK_EX)) error = errno;
  else if (fgetxattr(fd, darwin::kBlobLinks, &links, sizeof links) != sizeof links || !links) {
    error = unlink(name) ? errno : 0;
  } else {
    --links;
    if (fsetxattr(fd, darwin::kBlobLinks, &links, sizeof links, 0)) error = errno;
    else if (unlink(name)) {
      error = errno;
      ++links;
      fsetxattr(fd, darwin::kBlobLinks, &links, sizeof links, 0);
    } else if (!links && unlink(body)) error = errno;
  }
  close(fd);
  if (!error) return 0;
  errno = error;
  return -1;
}

}  // namespace idroid::path
