// SPDX-License-Identifier: GPL-3.0-or-later

// The rules here (the modes taken, the slots a mode asks for, when a slot is made again) are those
// of reims-vgpu's guest kext, guest/kext/src/RgfxGLSurfaces.hpp and RgfxGLUserClients.cpp at
// 3bb272c3 (https://github.com/steelbrain/reims-vgpu, GPL-2.0-or-later OR LGPL-3.0-or-later), which
// wrote them from what IOGPU answers on macOS 26. Its kext holds every task's surfaces.
// shortcut: a drawable finds only its own process's surfaces, which is where CGLSetSurface binds
// them; share the table when a program sets another's.
#include "gl_surface.h"

#include <bit>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <utility>

#include "iosurface.h"
#include "log.h"

namespace idroid::gpu::gl {
namespace {

constexpr uint32_t kDrawable = 7, kSurface = 0x20;  // IOGPU's connect types

constexpr int32_t kIOReturnError = static_cast<int32_t>(0xE00002BC);
constexpr int32_t kIOReturnBadArgument = static_cast<int32_t>(0xE00002C2);
constexpr int32_t kIOReturnUnsupported = static_cast<int32_t>(0xE00002C7);

constexpr uint32_t kSlots = 11, kNoId = 0xffffffe0;
constexpr int kMaxSize = 16384;
constexpr uint64_t kModeBuffers = 0xc00, kModeWindowed = 0x20, kModeKept = 0x7f8c3f;

struct Surface {
  uint64_t conn;
  uint32_t id = kNoId;
  uint64_t mode = 0;
  bool shaped = false;
  uint16_t width = 0, height = 0;
  // The size its drawable draws at where that is not the shape's (a fixed source), or 0.
  uint16_t source_width = 0, source_height = 0;
  // The slots its drawables ask for, the colour slots kept since the last reset, and those made
  // at the last reshape, with the mode and size they were made for.
  uint32_t requested = 0, kept = 0, made = 0;
  uint64_t made_mode = 0;
  uint16_t made_width = 0, made_height = 0;
  uint32_t slots[kSlots] = {};  // IOSurface ids, 0 for none

  uint16_t buffer_width() const { return source_width ? source_width : width; }
  uint16_t buffer_height() const { return source_height ? source_height : height; }
};

struct Drawable {
  uint64_t conn;
  Surface* on = nullptr;
  uint32_t requested = 0;
};

// IOGPUGLDrawableClientSetSurfaceData and IOGPUGLDrawableClientGetConfigStatus.
struct SetSurface {
  uint64_t mode;
  uint32_t surface, colour_depth, face, level, is_volatile, fixed_source, scale_options, scaled_width,
      scaled_height, pad;
};
struct Config {
  uint64_t mode;
  uint32_t width, height, surface_width, surface_height;
  uint64_t unknown[2];
};
static_assert(sizeof(SetSurface) == 0x30 && sizeof(Config) == 0x28);

std::mutex g_lock;
std::vector<std::unique_ptr<Surface>> g_surfaces;
std::vector<std::unique_ptr<Drawable>> g_drawables;

template <class T>
T& of(std::vector<std::unique_ptr<T>>& all, uint64_t conn) {
  for (auto& x : all)
    if (x->conn == conn) return *x;
  all.push_back(std::make_unique<T>(T{.conn = conn}));
  return *all.back();
}

Surface* find(uint32_t id) {
  for (auto& s : g_surfaces)
    if (s->id == id && id != kNoId) return s.get();
  return nullptr;
}

uint32_t drawables_on(const Surface& s, uint32_t* requests = nullptr) {
  uint32_t n = 0;
  for (const auto& d : g_drawables)
    if (d->on == &s) {
      ++n;
      if (requests) *requests |= d->requested;
    }
  return n;
}

// ---- a surface's buffers -------------------------------------------------------------------------

void release(Surface& s, uint32_t mask) {
  for (uint32_t i = 0; i < kSlots; ++i)
    if ((mask >> i & 1) && s.slots[i]) iosurface::unhold(std::exchange(s.slots[i], 0));
}

// Slots 0-3 are pictures of the surface's size in its colour depth; 4-6 (depth, stencil) and 7-9
// have no pixel format, 4 bytes and 1 an element, and sides of a power of two. 10 is never made.
void make(Surface& s, uint32_t slot) {
  if (slot >= 10) return;
  iosurface::Props p{};
  p.width = s.buffer_width(), p.height = s.buffer_height();
  p.element_width = p.element_height = 1;
  if (slot >= 4) {
    p.width = std::bit_ceil(p.width), p.height = std::bit_ceil(p.height);
    p.bytes_per_element = slot < 7 ? 4 : 1;
  } else {
    switch (s.mode & 0xf) {  // kIOAccelSurfaceModeColorDepthBits
      case 3: p.bytes_per_element = 2, p.pixel_format = 0x35353531; break;    // '5551'
      case 4: p.bytes_per_element = 4, p.pixel_format = 0x42475241; break;    // 'BGRA'
      case 11: p.bytes_per_element = 8, p.pixel_format = 0x6c363472; break;   // 'l64r'
      case 12: p.bytes_per_element = 8, p.pixel_format = 0x52476841; break;   // 'RGhA'
      case 13: p.bytes_per_element = 16, p.pixel_format = 0x52476641; break;  // 'RGfA'
      case 15: p.bytes_per_element = 4, p.pixel_format = 0x6c313072; break;   // 'l10r'
      default: return;
    }
  }
  std::vector<uint64_t> out;
  std::vector<uint8_t> reply;
  if (iosurface::method(0, {}, std::string(), &p, out, reply) || reply.size() < 0x1c) return;  // it logs why
  memcpy(&s.slots[slot], reply.data() + 0x18, 4);
}

void reset_requests(Surface& s) {
  uint32_t requests = 0;
  drawables_on(s, &requests);
  s.kept = 0;
  s.requested = ((s.mode & 0x400) ? 3 : s.requested & 3) | requests;
}

// Drops the slots no longer asked for.
void prune(Surface& s) {
  const uint32_t kept = s.kept;  // a surface is always windowed (set_id_mode)
  s.kept = (s.requested & 3) | kept;
  s.requested |= kept | ((s.mode & 0x8000) ? 1 : 0);
  s.made &= s.requested;
  release(s, ~s.requested);
}

// Makes the slots asked for that are missing, or of another size or colour depth.
void reshape(Surface& s) {
  if (!s.shaped) return;
  const uint16_t width = s.buffer_width(), height = s.buffer_height();
  const uint64_t diff = s.mode ^ s.made_mode;
  uint32_t remake = s.requested & ~s.made;
  if (diff & 0x7f000f) remake |= 3;
  if (width != s.made_width || height != s.made_height || (diff & 0x7f0000)) remake |= s.requested;
  remake &= s.requested;
  s.made_mode = s.mode, s.made = s.requested;
  s.made_width = width, s.made_height = height;
  release(s, remake);
  for (uint32_t i = 0; i < kSlots; ++i)
    if (remake >> i & 1) make(s, i);
}

// The picture of an index, handed over as the IOSurface's port.
int32_t look_up(const Surface* s, uint64_t index, uint64_t* name) {
  int slot = -1;
  switch (index) {
    case 0: slot = 1; break;
    case 1: case 0x7fffffff: slot = 0; break;
    case 3: slot = 2; break;
    case 4: slot = 3; break;
    case 6: slot = 5; break;
    case 7: slot = 6; break;
    case 13: slot = 4; break;
    case 14: slot = 7; break;
  }
  if (!s || slot < 0 || !s->slots[slot]) return kIOReturnBadArgument;
  std::vector<uint64_t> out(1);
  std::vector<uint8_t> none;
  if (int32_t r = iosurface::method(35, {s->slots[slot], 0}, std::string(), nullptr, out, none)) return r;
  *name = out[0];
  return 0;
}

// ---- the surface's methods -----------------------------------------------------------------------

int32_t set_id_mode(Surface& s, uint32_t id, uint32_t asked) {
  uint64_t m = asked & ~0x4000u;  // which chose this client
  if (m & 0xff8033c0) return kIOReturnBadArgument;
  if ((m & kModeBuffers) == kModeBuffers) return kIOReturnError;
  if (m & 0x700000) return kIOReturnUnsupported;  // buffers shared between slots
  if (drawables_on(s)) {
    if ((s.mode & kModeKept) != m) return kIOReturnError;
    m |= s.mode & 0xff8073c0;
  }
  if (!(m & kModeWindowed)) return kIOReturnError;
  if (s.id != kNoId && s.id != id) return kIOReturnBadArgument;
  s.mode = m, s.id = id;
  reset_requests(s);
  prune(s);
  reshape(s);
  return 0;
}

// The region (IOAccelDeviceRegion): a u32 count of rectangles, the bounds, then the rectangles,
// each four i16s: x, y, width, height. The buffers follow at the next set surface.
int32_t set_shape(Surface& s, uint32_t options, uint32_t framebuffer, const std::string& region) {
  if (region.size() < 12) return kIOReturnBadArgument;
  if (options & 0x3000) return kIOReturnUnsupported;
  uint32_t rects;
  int16_t bounds[4];
  memcpy(&rects, region.data(), 4);
  memcpy(bounds, region.data() + 4, 8);
  const int16_t w = bounds[2], h = bounds[3];
  if (framebuffer || region.size() != 12 + 8 * uint64_t{rects} || w < 0 || h < 0 || w > kMaxSize ||
      h > kMaxSize)
    return kIOReturnError;
  s.shaped = true;
  s.width = static_cast<uint16_t>(w && h ? w : 1);
  s.height = static_cast<uint16_t>(w && h ? h : 1);
  return 0;
}

// ---- the drawable's methods ----------------------------------------------------------------------

void detach(Drawable& d, bool drop_buffers) {
  Surface* s = std::exchange(d.on, nullptr);
  if (!s) return;
  reset_requests(*s);
  if (drop_buffers) prune(*s);
}

uint32_t slots_for(uint32_t mode) {
  const uint32_t base = (mode >> 9 & 2) | (mode >> 11 & 1) | (mode >> 2 & 0x10) | (mode & 0x80) | (mode >> 2 & 0x400);
  uint32_t bits = (mode & 0x1cc0) ? base : 0;
  if (const uint32_t depth = mode & 0x300) {
    bits = (mode >> 8 & 0x20) | base | 4;
    if (mode & 0x4000) bits |= 0x100;
    if (depth > 0x1ff) bits |= (mode >> 7 & 0x40) | ((mode & 0x4000) ? 0x208 : 8);
  }
  return bits;
}

int32_t set_surface(Drawable& d, const SetSurface& in) {
  if (in.mode & 0x7f803f) return kIOReturnBadArgument;
  Surface* s = in.surface ? find(in.surface) : nullptr;
  if (in.surface && (!s || in.face || in.level)) return kIOReturnBadArgument;
  const uint32_t w = in.fixed_source ? in.scaled_width : 0, h = in.fixed_source ? in.scaled_height : 0;
  if (s && (w > kMaxSize || h > kMaxSize || (in.fixed_source && (!w || !h)))) return kIOReturnBadArgument;
  detach(d, d.on != s);
  if (!s) return 0;
  s->source_width = static_cast<uint16_t>(w), s->source_height = static_cast<uint16_t>(h);
  uint64_t mode = in.mode;  // on a surface with buffering bits, those win
  if (s->mode & kModeBuffers) mode = (mode & ~kModeKept) | ((s->mode & 0x800) ? 0x800 : 0x400);
  reset_requests(*s);
  if (!drawables_on(*s)) s->mode = (s->mode & kModeKept) | (mode & ~0x300807fc0ull);
  d.on = s;
  d.requested = slots_for(static_cast<uint32_t>(mode));
  s->requested |= d.requested;
  prune(*s);
  reshape(*s);
  return 0;
}

int32_t set_surface_get_config(Drawable& d, const SetSurface& in, Config* out) {
  const Surface* s = in.surface ? find(in.surface) : nullptr;
  if (s && in.colour_depth != 0xffffffff && (s->mode & 0xf) != (in.colour_depth & 0xf)) return kIOReturnError;
  if (int32_t r = set_surface(d, in)) return r;
  if (!d.on) return kIOReturnError;
  *out = {d.on->mode, d.on->buffer_width(), d.on->buffer_height(), d.on->width, d.on->height, {}};
  return 0;
}

}  // namespace

bool takes(uint32_t type) { return type == kDrawable || type == kSurface; }

int32_t method(uint64_t conn, uint32_t type, uint32_t selector, std::span<const uint64_t> in,
               const std::string& struct_in, uint64_t struct_out_max, std::span<uint64_t> out,
               std::vector<uint8_t>& struct_out) {
  struct_out.clear();
  std::lock_guard<std::mutex> hold(g_lock);
  if (type == kSurface) {
    // IOKit's IOAccelSurfaceControl (16) is of many commands. By 0x14 SkyLight, which since macOS 27
    // shows a frame from the app itself (SLSFlushSurfaceWithOptionsAndIndex), asks for the picture
    // that was just drawn, by the drawable's own index.
    const bool control = selector == 16;
    if (selector != 7 && selector != 9 && !(control && !in.empty() && in[0] == 0x14)) return kIOReturnUnsupported;
    if (in.size() != 2 || out.size() != control || struct_out_max) return kIOReturnBadArgument;
    Surface& s = of(g_surfaces, conn);
    const uint32_t a = static_cast<uint32_t>(in[0]), b = static_cast<uint32_t>(in[1]);
    if (control) return look_up(&s, b, &out[0]);
    if (selector == 9) return set_shape(s, a, b, struct_in);
    return struct_in.empty() ? set_id_mode(s, a, b) : kIOReturnBadArgument;
  }
  // Each selector's scalars in, struct in, scalars out, struct out.
  constexpr struct { uint64_t in, struct_in, out, struct_out; } kSizes[] = {
      {0, sizeof(SetSurface), 0, 0}, {0, sizeof(SetSurface), 0, sizeof(Config)}, {4, 0, 0, 0},
      {2, 0, 0, 0}, {3, 0, 0, 0}, {1, 0, 1, 0}};
  if (selector >= std::size(kSizes) || selector == 4 /* a shared event */) return kIOReturnUnsupported;
  const auto& want = kSizes[selector];
  if (in.size() != want.in || struct_in.size() != want.struct_in || out.size() != want.out ||
      struct_out_max != want.struct_out)
    return kIOReturnBadArgument;
  Drawable& d = of(g_drawables, conn);
  if (selector == 5) return look_up(d.on, in[0], &out[0]);
  if (selector > 1) return 0;  // the swap rectangle and interval, which WindowServer's compositing needs not
  SetSurface asked;
  memcpy(&asked, struct_in.data(), sizeof asked);
  if (selector == 0) return set_surface(d, asked);
  Config config;
  if (int32_t r = set_surface_get_config(d, asked, &config)) return r;
  struct_out.resize(sizeof config);
  memcpy(struct_out.data(), &config, sizeof config);
  return 0;
}

void closed(uint64_t conn) {
  std::lock_guard<std::mutex> hold(g_lock);
  std::erase_if(g_drawables, [&](auto& d) {
    if (d->conn != conn) return false;
    detach(*d, true);
    return true;
  });
  std::erase_if(g_surfaces, [&](auto& s) {
    if (s->conn != conn) return false;
    for (auto& d : g_drawables)
      if (d->on == s.get()) d->on = nullptr;
    release(*s, ~0u);
    return true;
  });
}

void reset() {
  // Another thread of the parent's may have held the lock, amid a change.
  new (&g_lock) std::mutex();
  new (&g_surfaces) decltype(g_surfaces)();
  new (&g_drawables) decltype(g_drawables)();
}

}  // namespace idroid::gpu::gl
