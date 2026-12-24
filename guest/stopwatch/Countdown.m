// SPDX-License-Identifier: GPL-3.0-or-later
// Interface names and signatures from Objective-C runtime inspection in
// MobileTimer (24B156) and NanoTimer (24S118). State numbers from observing
// native create, pause and cancel. Never edit the preferences file.
#import <Foundation/Foundation.h>
#include <math.h>
#import "ClockSocket.h"

@interface NSObject (Countdown)
- (NSArray *)timersSync;
- (NSString *)timerIDString;
- (NSUInteger)state;
- (BOOL)isFiring;
- (double)duration;
- (double)remainingTime;
- (NSDate *)fireDate;
- (id)fireTime;
- (void)setFireTime:(id)time;
- (id)initWithState:(NSUInteger)state duration:(double)seconds;
- (id)timerByUpdatingWithState:(NSUInteger)state;
- (id)addTimer:(id)timer;
- (id)updateTimer:(id)timer;
- (id)mtSynchronousResult:(NSError **)error;
@end

enum { Empty = 0, Stopped = 1, Paused = 2, Running = 3, Busy = 4 };
#define MAGIC 0x31524454
#define PATH "/private/var/tmp/idroid-countdown.sock"
typedef struct {
  uint64_t magic, state;
  uuid_t uuid;
  double value, duration;
  uint64_t change;
  double desired, seconds, deadline;
} Message;
_Static_assert(sizeof(Message) == 80, "Countdown wire layout");

static Message snapshot(id manager, id __strong *item) {
  Message r = {.magic = MAGIC, .state = Busy};
  NSArray *list = [manager timersSync];
  if (![list isKindOfClass:[NSArray class]])
    return r;
  id active = nil;
  for (id timer in list) {
    // watchOS can retain a stopped entry with an old undismissed fire
    // date across boots. It is not a running or paused countdown.
    if ([timer state] == Stopped)
      continue;
    if ([timer isFiring])
      return r;
    if (active || ([timer state] != Running && [timer state] != Paused))
      return r;
    active = timer;
  }
  if (!active) {
    r.state = Empty;
    return r;
  }
  NSUUID *key = [[NSUUID alloc] initWithUUIDString:[active timerIDString]];
  if (!key)
    return r;
  [key getUUIDBytes:r.uuid];
  r.state = [active state];
  r.duration = [active duration];
  r.value = r.state == Running ? [[active fireDate] timeIntervalSinceReferenceDate]
                               : [active remainingTime];
  if (item)
    *item = active;
  return r;
}

// Recheck the destination immediately before changing it. A suspended app
// must never execute a stale request or apply it to a replacement timer.
static Message handle(id manager, Message q) {
  id timer = nil;
  Message r = snapshot(manager, &timer);
  if (!q.change)
    return r;
  Message fail = {.magic = MAGIC, .state = Busy};
  double now = [NSDate timeIntervalSinceReferenceDate];
  if (r.state == Busy || q.state != r.state || memcmp(q.uuid, r.uuid, sizeof(r.uuid)) ||
      q.duration != r.duration || !(fabs(q.value - r.value) <= 0.01) ||
      !isfinite(q.deadline) || q.deadline < now || q.deadline > now + 2 ||
      q.change > Running || (!timer && q.change != Running) ||
      r.state == q.change)
    return fail;
  id next;
  if (q.change == Stopped) {
    next = [timer timerByUpdatingWithState:Stopped];
  } else {
    double left = q.change == Running ? q.desired - now : q.desired;
    if (!isfinite(left) || !isfinite(q.seconds) || left < 1 ||
        q.seconds < 1 || q.seconds > 86400 || left > q.seconds + 0.1)
      return fail;
    Class cls = NSClassFromString(@"MTMutableTimer");
    next = timer ? [[timer timerByUpdatingWithState:q.change] mutableCopy]
                 : [[cls alloc] initWithState:Running duration:q.seconds];
    // Preserve the original duration for Repeat, but use the source deadline.
    id timing = [[cls alloc] initWithState:Running duration:left];
    if (q.change == Paused)
      timing = [timing timerByUpdatingWithState:Paused];
    if (![timing fireTime])
      return fail;
    [next setFireTime:[timing fireTime]];
  }
  if (!next)
    return fail;
  NSError *error = nil;
  id future = timer ? [manager updateTimer:next] : [manager addTimer:next];
  [future mtSynchronousResult:&error];
  if (!future || error)
    return fail;
  return snapshot(manager, NULL);
}

__attribute__((constructor)) static void begin(void) {
  dispatch_async(dispatch_get_main_queue(), ^{
    NSString *bundle = IDROID_WATCH ? @"com.apple.private.NanoTimer" : @"com.apple.mobiletimer";
    if ([[NSBundle mainBundle].bundleIdentifier isEqualToString:bundle])
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        serve(PATH, ^(int fd) {
          id manager = [NSClassFromString(@"MTTimerManager") new];
          Message q;
          while (manager && transfer(fd, &q, sizeof(q), NO) && q.magic == MAGIC) {
            @autoreleasepool {
              Message r = handle(manager, q);
              if (!transfer(fd, &r, sizeof(r), YES))
                break;
            }
          }
        });
      });
  });
}
