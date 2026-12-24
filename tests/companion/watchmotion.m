// SPDX-License-Identifier: GPL-3.0-or-later
// Run in a disposable booted watch with an attached Android panel. Only
// report counts, never sensor readings. Keep the device still for this test.
#import <CoreMotion/CoreMotion.h>
#import <Foundation/Foundation.h>
#include <math.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  @autoreleasepool {
    // A one-boot job starts before backboardd and the display link.
    sleep(38);
    CMMotionManager *manager = [CMMotionManager new];
    if (!manager.accelerometerAvailable) {
      puts("accelerometer unavailable");
      return 1;
    }
    __block unsigned good = 0, bad = 0;
    __block double last = 0;
    manager.accelerometerUpdateInterval = 0.05;
    [manager startAccelerometerUpdatesToQueue:NSOperationQueue.mainQueue
                                  withHandler:^(CMAccelerometerData *sample, NSError *error) {
      CMAcceleration v = sample.acceleration;
      if (error || !sample || !isfinite(sample.timestamp) || sample.timestamp <= last ||
          !isfinite(v.x + v.y + v.z) || fabs(v.x) + fabs(v.y) + fabs(v.z) < 0.1) {
        ++bad;
        return;
      }
      last = sample.timestamp;
      ++good;
    }];
    [[NSRunLoop mainRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:20]];
    [manager stopAccelerometerUpdates];
    printf("accelerometer: valid=%u invalid=%u stopped=%d\n", good, bad, !manager.accelerometerActive);
    return good >= 100 && !bad && !manager.accelerometerActive ? 0 : 1;
  }
}
