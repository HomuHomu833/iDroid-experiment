// SPDX-License-Identifier: GPL-3.0-or-later
// The host's GPU from a guest program, as a Vulkan or OpenGL driver of the guest's own would use it:
// a Linux DRM node opened, asked and mapped. The requests and structures are Linux's
// include/uapi/drm/drm.h and amdgpu_drm.h (the Radeon in Samsung's Xclipse phones), the numbers
// made by Darwin's _IOWR. A host with no such GPU passes.
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static int failures;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  fflush(stdout);
  if (!ok) failures++;
}

#define IOC(dir, nr, type) ((unsigned long)(dir) << 28 | sizeof(type) << 16 | 'd' << 8 | (nr))
#define IOWR(nr, type) IOC(0xc, nr, type)
#define IOW(nr, type) IOC(0x8, nr, type)

struct version {
  int major, minor, patch;
  size_t name_len;
  char* name;
  size_t date_len;
  char* date;
  size_t desc_len;
  char* desc;
};
union ctx { struct { uint32_t op, flags, id; int32_t priority; } in; struct { uint32_t id, pad[3]; } out; };
union create { struct { uint64_t size, alignment, domains, flags; } in; struct { uint32_t handle, pad; } out; };
union map { struct { uint32_t handle, pad; } in; struct { uint64_t offset; } out; };
struct info { uint64_t to; uint32_t size, query, rest[4]; };
struct gem_close { uint32_t handle, pad; };
struct syncobj { uint32_t handle, flags; };
struct syncobj_wait { uint64_t handles; int64_t end; uint32_t count, flags, first, pad; uint64_t deadline; };

static int64_t now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000ll + t.tv_nsec;
}

int main(void) {
  int fd = -1;
  char name[32] = {0};
  for (int i = 128; i < 136 && fd < 0; i++) {
    char node[32];
    snprintf(node, sizeof node, "/dev/dri/renderD%d", i);
    fd = open(node, O_RDWR | O_CLOEXEC);
    struct version v = {.name_len = sizeof name - 1, .name = name};
    memset(name, 0, sizeof name);
    if (fd >= 0) check("a node says its driver's name", ioctl(fd, IOWR(0x00, struct version), &v) == 0 && name[0]);
    if (fd >= 0) printf("%s: %s %d.%d\n", node, name, v.major, v.minor);
    if (fd >= 0 && strcmp(name, "amdgpu")) close(fd), fd = -1;
  }
  if (fd < 0) return printf("no Radeon here\n"), failures ? 1 : (printf("done\n"), 0);

  uint32_t dev[64] = {0};
  struct info ask = {(uint64_t)dev, sizeof dev, 0x16 /*AMDGPU_INFO_DEV_INFO*/, {0}};
  check("the device's description", ioctl(fd, IOW(0x45, struct info), &ask) == 0 && dev[0]);
  printf("device %#x, family %u\n", dev[0], dev[4]);
  ask.query = 0xffff;
  check("a question it does not know is EINVAL", ioctl(fd, IOW(0x45, struct info), &ask) == -1 && errno == EINVAL);
  union ctx c = {.in = {.op = 1 /*AMDGPU_CTX_OP_ALLOC_CTX*/}};
  check("a context", ioctl(fd, IOWR(0x42, union ctx), &c) == 0 && c.out.id);

  // One of the host's pages, which is less than one of the guest's, and a larger one.
  for (size_t size = 4096; size <= 69632; size += 65536) {
    union create g = {.in = {size, 4096, 2 /*AMDGPU_GEM_DOMAIN_GTT*/, 0}};
    check("a buffer", ioctl(fd, IOWR(0x40, union create), &g) == 0);
    const uint32_t handle = g.out.handle;
    union map m = {.in = {handle, 0}};
    check("a place to map it by", ioctl(fd, IOWR(0x41, union map), &m) == 0);
    const uint64_t offset = m.out.offset;
    uint32_t* p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, offset);
    uint32_t* q = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, offset);
    check("it is mapped, twice", p != MAP_FAILED && q != MAP_FAILED && p != q);
    if (p != MAP_FAILED && q != MAP_FAILED) {
      for (size_t i = 0; i < size / 4; i++) p[i] = (uint32_t)i * 2654435761u;
      size_t same = 0;
      for (size_t i = 0; i < size / 4; i++) same += q[i] == (uint32_t)i * 2654435761u;
      check("what is written by one is read by the other", same == size / 4);
      check("and both go", munmap(p, size) == 0 && munmap(q, size) == 0);
    }
    struct gem_close end = {handle, 0};
    check("the buffer goes", ioctl(fd, IOW(0x09, struct gem_close), &end) == 0);
  }
  // A wait ends at a time of the guest's own clock: 200 ms from now is neither past nor hours away.
  struct syncobj s = {0};
  check("a syncobj", ioctl(fd, IOWR(0xbf, struct syncobj), &s) == 0 && s.handle);
  const int64_t start = now(), end = start + 200000000;
  struct syncobj_wait w = {(uint64_t)&s.handle, end, 1, 2 /*DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT*/, 0, 0, 0};
  const int r = ioctl(fd, IOWR(0xc3, struct syncobj_wait), &w), e = errno;
  const int64_t ms = (now() - start) / 1000000;
  printf("waited %lld ms: %d (%d)\n", (long long)ms, r, e);
  check("a wait for what never comes ends when it was asked to", r == -1 && e == ETIME && ms >= 190 && ms < 2000);
  check("and leaves that time as it was", w.end == end);
  check("the syncobj goes", ioctl(fd, IOWR(0xc0, struct syncobj), &s) == 0);

  union ctx f = {.in = {.op = 2 /*AMDGPU_CTX_OP_FREE_CTX*/, .id = c.out.id}};
  check("the context goes", ioctl(fd, IOWR(0x42, union ctx), &f) == 0);
  close(fd);
  if (!failures) printf("done\n");
  return failures != 0;
}
