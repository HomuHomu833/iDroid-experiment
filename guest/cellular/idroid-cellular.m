// SPDX-License-Identifier: GPL-3.0-or-later

// Shows the Android phone's SIM cards in iOS's status bar. The app sends them to ikernel
// (CellularLink.java), and this daemon waits for each report in sysctl("net.idroid.cellular")
// (kernel/cellular.h). iOS has no baseband here, so it publishes them as overrides of the
// status bar's data: iOS's own interface in SystemStatus, for which this daemon has the
// entitlement com.apple.systemstatus.publisher.domains. Nothing else in iOS changes: apps and
// Settings still find no SIM card.
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <sys/sysctl.h>

// SystemStatus's private interface, from iOS 27.2.1's Objective-C runtime.
@interface STStatusBarDataCellularEntry : NSObject
+ (instancetype)entryWithType:(long long)type
                  stringValue:(NSString*)string
         crossfadeStringValue:(NSString*)crossfadeString
             badgeStringValue:(NSString*)badgeString
                  wifiCalling:(BOOL)wifiCalling
               callForwarding:(BOOL)callForwarding
          showsSOSWhenDisabled:(BOOL)showsSOSWhenDisabled
                 sosAvailable:(BOOL)sosAvailable
          isBootstrapCellular:(BOOL)isBootstrapCellular
                       status:(long long)status
                  lowDataMode:(BOOL)lowDataMode
                     rawValue:(long long)rawValue
                 displayValue:(long long)displayValue
              displayRawValue:(BOOL)displayRawValue;
@end

@interface STMutableStatusBarOverridesStatusDomainData : NSObject
- (void)setEntry:(STStatusBarDataCellularEntry*)entry forKey:(NSString*)key;
@end

@interface STStatusBarOverridesStatusDomainPublisher : NSObject
- (void)updateDataWithBlock:(void (^)(STMutableStatusBarOverridesStatusDomainData* data))block;
@end

// kernel/cellular.h's Report, after its number.
struct Sim {
  uint8_t status, bars, type;
  char carrier[61];
};
struct Value {
  uint32_t generation;
  struct Sim sims[2];
};
_Static_assert(sizeof(struct Value) == 132, "net.idroid.cellular's layout");

static STStatusBarDataCellularEntry* entry_of(const struct Sim* sim) {
  if (!sim->status) return nil;  // no SIM card: iOS shows what it would without an override
  return [NSClassFromString(@"STStatusBarDataCellularEntry") entryWithType:sim->type
                                                               stringValue:@(sim->carrier)
                                                      crossfadeStringValue:nil
                                                          badgeStringValue:nil
                                                               wifiCalling:NO
                                                            callForwarding:NO
                                                       showsSOSWhenDisabled:NO
                                                              sosAvailable:NO
                                                       isBootstrapCellular:NO
                                                                    status:sim->status
                                                               lowDataMode:NO
                                                                  rawValue:0
                                                              displayValue:sim->bars
                                                           displayRawValue:NO];
}

#ifdef IDROID_CELLULAR_EMBEDDED
void idroid_cellular_bridge_start(void) {
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
    STStatusBarOverridesStatusDomainPublisher* publisher = nil;
    uint32_t seen = 0;
    for (;;) {
      struct Value value;
      size_t size = sizeof value;
      if (sysctlbyname("net.idroid.cellular", &value, &size, &seen, sizeof seen) != 0) {
        if (errno == EAGAIN || errno == EINTR) continue;
        if (errno != ENOENT) NSLog(@"idroid-cellular: net.idroid.cellular: %s", strerror(errno));
        break;
      }
      seen = value.generation;
      if (!publisher) {
        dlopen("/System/Library/PrivateFrameworks/SystemStatus.framework/SystemStatus", RTLD_NOW);
        publisher = [NSClassFromString(@"STStatusBarOverridesStatusDomainPublisher") new];
        if (!publisher) break;
      }
      @autoreleasepool {
        [publisher updateDataWithBlock:^(STMutableStatusBarOverridesStatusDomainData* data) {
          [data setEntry:entry_of(&value.sims[0]) forKey:@"cellularEntry"];
          [data setEntry:entry_of(&value.sims[1]) forKey:@"secondaryCellularEntry"];
        }];
      }
    }
  });
}
#else
int main(void) {
  dlopen("/System/Library/PrivateFrameworks/SystemStatus.framework/SystemStatus", RTLD_NOW);
  STStatusBarOverridesStatusDomainPublisher* publisher =
      [NSClassFromString(@"STStatusBarOverridesStatusDomainPublisher") new];
  uint32_t seen = 0;
  while (publisher) {
    struct Value value;
    size_t size = sizeof value;
    if (sysctlbyname("net.idroid.cellular", &value, &size, &seen, sizeof seen) != 0) {
      if (errno == EAGAIN || errno == EINTR) continue;
      NSLog(@"idroid-cellular: net.idroid.cellular: %s", strerror(errno));
      break;
    }
    seen = value.generation;
    @autoreleasepool {
      [publisher updateDataWithBlock:^(STMutableStatusBarOverridesStatusDomainData* data) {
        [data setEntry:entry_of(&value.sims[0]) forKey:@"cellularEntry"];
        [data setEntry:entry_of(&value.sims[1]) forKey:@"secondaryCellularEntry"];
      }];
    }
  }
  return 0;  // launchd starts it again only after a crash
}
#endif
