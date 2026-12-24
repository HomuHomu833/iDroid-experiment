// SPDX-License-Identifier: GPL-3.0-or-later
// Objective-C selectors and signatures observed with the runtime on
// MobileTimer 24B156 and watchOS 24S118. Only regular one-shot alarms.
#import "ClockSocket.h"
#include <math.h>
#include <stdlib.h>

@interface NSObject (ClockAlarm)
- (NSArray *)alarmsSync;
- (NSString *)alarmIDString;
- (BOOL)isSleepAlarm;
- (BOOL)repeats;
- (BOOL)isSnoozed;
- (BOOL)isFiring;
- (BOOL)isEnabled;
- (NSDate *)lastModifiedDate;
- (NSDate *)firedDate;
- (NSDate *)dismissedDate;
- (NSUInteger)dismissedAction;
- (id)dismissAlarmWithIdentifier:(NSString *)identifier;
- (NSUInteger)hour;
- (NSUInteger)minute;
- (id)initWithHour:(NSUInteger)hour minute:(NSUInteger)minute;
- (void)setHour:(NSUInteger)hour;
- (void)setMinute:(NSUInteger)minute;
- (void)setEnabled:(BOOL)enabled;
- (id)addAlarm:(id)alarm;
- (id)updateAlarm:(id)alarm;
- (id)removeAlarm:(id)alarm;
- (id)mtSynchronousResult:(NSError **)error;
@end

enum { Read = 0, Add, Edit, Remove, Dismiss, Limit = 32 };
#define MAGIC 0x324d4c41
typedef struct {
  uuid_t uuid;
  int64_t value; // minute of day + 1, negative if off, zero if excluded
  double modified, fired, dismissed;
} Row;
typedef struct {
  uint64_t magic, op;
  double deadline;
  Row before;
  int64_t desired;
} Request;
typedef struct {
  uint64_t magic, count;
  Row rows[Limit];
} List;
_Static_assert(sizeof(Request) == 80 && sizeof(List) == 1552, "Alarm wire layout");

static BOOL snapshot(id manager, List *list, NSArray **items) {
  NSArray *alarms = [manager alarmsSync];
  if (![alarms isKindOfClass:[NSArray class]] || alarms.count > Limit)
    return NO;
  *list = (List){.magic = MAGIC, .count = alarms.count};
  for (NSUInteger i = 0; i < alarms.count; ++i) {
    id alarm = alarms[i];
    NSUUID *key = [[NSUUID alloc] initWithUUIDString:[alarm alarmIDString]];
    if (!key)
      return NO;
    Row *r = &list->rows[i];
    [key getUUIDBytes:r->uuid];
    r->modified = [[alarm lastModifiedDate] timeIntervalSinceReferenceDate];
    if ([alarm isSleepAlarm] || [alarm repeats] || [alarm isSnoozed] ||
        [alarm hour] > 23 || [alarm minute] > 59)
      continue;
    // Firing automatically turns off the switch. Keep it out of the edit
    // path, even after the system has recorded a dismissal.
    if ([alarm isFiring] || [alarm firedDate]) {
      if (![alarm isEnabled] && [alarm firedDate]) {
        if ([alarm isFiring] && ![alarm dismissedDate])
          r->fired = [[alarm firedDate] timeIntervalSinceReferenceDate];
        else if (![alarm isFiring] && [alarm dismissedDate] && ![alarm dismissedAction]) {
          r->fired = [[alarm firedDate] timeIntervalSinceReferenceDate];
          r->dismissed = [[alarm dismissedDate] timeIntervalSinceReferenceDate];
        }
      }
      continue;
    }
    r->value = 1 + 60 * [alarm hour] + [alarm minute];
    if (![alarm isEnabled])
      r->value = -r->value;
  }
  if (items)
    *items = alarms;
  return YES;
}

static BOOL applyChange(id manager, Request q, List *list, NSArray *items, NSSet *baseline) {
  double now = [NSDate timeIntervalSinceReferenceDate];
  if (!(q.deadline >= now && q.deadline <= now + 2) || q.op > Dismiss ||
      q.desired < -1440 || q.desired > 1440 || (q.desired == 0) != (q.op == Remove || q.op == Dismiss))
    return NO;
  id current = nil;
  for (NSUInteger i = 0; i < list->count; ++i) {
    Row *r = &list->rows[i];
    BOOL eligible = q.op == Dismiss
        ? r->fired > 0 && !r->dismissed && now >= r->fired && now - r->fired < 60
        : r->value != 0;
    if (!memcmp(&q.before, r, sizeof(Row)) && eligible &&
        ![baseline containsObject:[items[i] alarmIDString]]) {
      current = items[i];
    } else if (q.desired && llabs(r->value) == llabs(q.desired)) {
      return NO;
    }
  }
  if ((current == nil) != (q.op == Add) || (q.op == Add && list->count == Limit))
    return NO;
  id future;
  if (q.op == Dismiss) {
    future = [manager dismissAlarmWithIdentifier:[current alarmIDString]];
  } else if (q.op == Remove) {
    future = [manager removeAlarm:current];
  } else {
    NSUInteger minutes = llabs(q.desired) - 1;
    id next = current ? [current mutableCopy] :
        [[NSClassFromString(@"MTMutableAlarm") alloc] initWithHour:minutes / 60 minute:minutes % 60];
    if (!next)
      return NO;
    [next setHour:minutes / 60];
    [next setMinute:minutes % 60];
    [next setEnabled:q.desired > 0];
    future = current ? [manager updateAlarm:next] : [manager addAlarm:next];
  }
  NSError *error = nil;
  [future mtSynchronousResult:&error];
  return future && !error;
}

static void session(int fd) {
  id manager = [NSClassFromString(@"MTAlarmManager") new];
  NSSet *baseline = nil;
  Request q;
  while (manager && transfer(fd, &q, sizeof(q), NO) && q.magic == MAGIC) {
    @autoreleasepool {
      List list;
      NSArray *items = nil;
      if (!snapshot(manager, &list, &items))
        return;
      if (!baseline)
        baseline = [NSSet setWithArray:[items valueForKey:@"alarmIDString"]];
      if (q.op != Read && (!applyChange(manager, q, &list, items, baseline) ||
                           !snapshot(manager, &list, NULL)))
        return;
      if (!transfer(fd, &list, sizeof(list), YES))
        return;
    }
  }
}

__attribute__((constructor)) static void begin(void) {
  if (!getenv("IDROID_SYNC_ALARMS"))
    return;
  dispatch_async(dispatch_get_main_queue(), ^{
    NSString *bundle = IDROID_WATCH ? @"com.apple.NanoAlarm" : @"com.apple.mobiletimer";
    if ([[NSBundle mainBundle].bundleIdentifier isEqualToString:bundle])
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        serve("/private/var/tmp/idroid-alarm.sock", ^(int fd) { session(fd); });
      });
  });
}
