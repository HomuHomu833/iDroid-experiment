// SPDX-License-Identifier: GPL-3.0-or-later
#include <TargetConditionals.h>
#if !TARGET_OS_TV
#define IDROID_LOCATION_EMBEDDED 1
#include "../../location/idroid-location.m"
#else
void idroid_location_bridge_start(void) {}
#endif
