// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "lock.h"

namespace idroid::trap {

// Serializes private descriptor creation with change_fd and open_before_fork.
// A temporary descriptor must be closed before unlocking or recorded in
// g_pending_opens for replacement checks and cleanup in the child.
inline Lock g_open_lock;
inline bool g_execing = false;  // guarded by g_open_lock

}  // namespace idroid::trap
