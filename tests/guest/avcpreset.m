// SPDX-License-Identifier: GPL-3.0-or-later

// On the 24B156 phone, the default software H.264 encoder cannot use the
// non-droppable frame rate hint. Check the preset itself so this also runs
// as a standalone guest without videocodecd to validate the writer input.
#import <AVFoundation/AVOutputSettingsAssistant.h>
#import <AVFoundation/AVVideoSettings.h>
#import <CoreMedia/CoreMedia.h>
#import <Foundation/Foundation.h>
#include <stdio.h>

int main(void) {
  @autoreleasepool {
    CMVideoFormatDescriptionRef source = NULL;
    if (CMVideoFormatDescriptionCreate(NULL, kCMVideoCodecType_H264, 1920, 1080, NULL, &source))
      return 1;
    AVOutputSettingsAssistant *assistant =
        [AVOutputSettingsAssistant outputSettingsAssistantWithPreset:AVOutputSettingsPreset1920x1080];
    assistant.sourceVideoFormat = source;
    CFRelease(source);
    assistant.sourceVideoAverageFrameDuration = CMTimeMake(1, 60);
    assistant.sourceVideoMinFrameDuration = CMTimeMake(1, 60);
    NSDictionary *settings = assistant.videoSettings;
    NSDictionary *props = settings[AVVideoCompressionPropertiesKey];
    if (![settings[AVVideoCodecKey] isEqual:AVVideoCodecTypeH264] ||
        ![props[AVVideoExpectedSourceFrameRateKey] isEqual:@60] ||
        props[AVVideoAverageNonDroppableFrameRateKey]) {
      NSLog(@"unexpected 1080p60 preset: %@", settings);
      return 2;
    }
    puts("done");
  }
  return 0;
}
