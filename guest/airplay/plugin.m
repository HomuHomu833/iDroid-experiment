// SPDX-License-Identifier: GPL-3.0-or-later

// The hardware HEVC encoder for screen mirroring to an AirPlay receiver. VideoToolbox's list of
// encoder plug-ins has H264H7.videoencoder, which the phone's firmware does not carry: at that
// path and with that entry point this is loaded by each process that looks for encoders, and
// registers in the one that sends the screen. The encoder itself is the camera's
// (guest/camera/encoder.m): frames go to the Android app's MediaCodec.
#include <CoreMedia/CoreMedia.h>
#include <stdlib.h>
#include <string.h>

#include "../camera/encoder.h"

__attribute__((visibility("default"))) void H264H7EncoderRegister(void) {
  // ikernel opens the app's encoder for this daemon alone (open_screen_encoder).
  if (strcmp(getprogname(), "avconferenced")) return;
  // The ID VideoProcessing asks for, which is the firmware's own encoder's: that one is not
  // there without Apple's hardware.
  registerVideoEncoder(kCMVideoCodecType_HEVC, @"com.apple.videotoolbox.videoencoder.hevc");
}
