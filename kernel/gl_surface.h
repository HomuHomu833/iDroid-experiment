// SPDX-License-Identifier: GPL-3.0-or-later

// macOS's OpenGL in a window: the accelerator's two user clients by which an app's CGL contexts and
// WindowServer share the pictures drawn. SkyLight opens the surface (SLSBindSurface) and gives it
// an id and a size; Metal's IOGPU base opens the drawable (newGLDrawable, which
// AppleMetalOpenGLRenderer draws through), sets the surface on it by id, and looks up the
// IOSurfaces to draw into.
#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace idroid::gpu::gl {

// Whether a connect type is one of the two.
bool takes(uint32_t type);

// A method of connection number `conn`, as gpu::method.
int32_t method(uint64_t conn, uint32_t type, uint32_t selector, std::span<const uint64_t> in,
               const std::string& struct_in, uint64_t struct_out_max, std::span<uint64_t> out,
               std::vector<uint8_t>& struct_out);

// IOServiceClose.
void closed(uint64_t conn);

// Forgets this process's clients (exec, and a fork's child: they are the parent's).
void reset();

}  // namespace idroid::gpu::gl
