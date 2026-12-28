// SPDX-License-Identifier: GPL-3.0-or-later
#include <TargetConditionals.h>
#if !TARGET_OS_TV
#define IDROID_CELLULAR_EMBEDDED 1
#include "../../cellular/idroid-cellular.m"
#else
void idroid_cellular_bridge_start(void) {}
#endif
