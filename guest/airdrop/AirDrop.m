// SPDX-License-Identifier: GPL-3.0-or-later

// AirDrop's button in iOS's share sheet, sent by Android's Quick Share. iOS has no AWDL here, so
// its AirDrop never finds anyone; Android's Quick Share reaches AirDrop devices on phones that
// support it. This library is loaded into the AirDrop window's process only (guest_env,
// kernel/proc.cpp). It lets the window collect what is shared the way it does for a person
// tapped in it, puts that into kAirDropDir for the app (GuestAirDrop.java), and closes the window
// once the app says that Quick Share opened.
//
// The classes and methods named here are AirDrop.appex's own, in iOS 27.2.1 (24B156); without
// any one of them, or with another signature, the window stays as it is (start).
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <objc/runtime.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static NSString *const kAirDropDir = @"/private/var/mobile/Library/Caches/dev.idroid.airdrop";
static NSString *const kStringsFile = @".strings";

@interface NSObject (iDroidAirDropPrivate)
- (void)airDropViewServiceDidRequestDismissal;
- (id)airDropViewController;
- (void)setAirDropDelegate:(id)delegate;
- (void)requestingSharedItemsWithOptions:(id)options completionHandler:(id)handler;
- (BOOL)addItemProvider:(NSItemProvider *)provider
           withDataType:(NSString *)type
         attachmentName:(NSString *)name
            description:(NSString *)description
           previewImage:(UIImage *)image;
@end

static NSDictionary<NSString *, NSString *> *loadStrings(void) {
  NSString *path = [kAirDropDir stringByAppendingPathComponent:kStringsFile];
  NSString *raw = [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:nil];
  if (!raw.length) return @{};
  NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
  for (NSString *line in [raw componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) {
    NSRange eq = [line rangeOfString:@"="];
    if (eq.location == NSNotFound || eq.location == 0) continue;
    NSString *key = [line substringToIndex:eq.location];
    NSString *value = [line substringFromIndex:eq.location + 1];
    if (value.length) out[key] = value;
  }
  return out;
}

static void discardPath(NSString *path) {
  [NSFileManager.defaultManager removeItemAtPath:path error:nil];
}

static BOOL conformsToIdentifier(NSString *identifier, NSString *target) {
  if (!identifier.length || !target.length) return NO;
  UTType *type = [UTType typeWithIdentifier:identifier];
  UTType *to = [UTType typeWithIdentifier:target];
  return type && to && [type conformsToType:to];
}

// ---- What is shared, into a directory that is renamed into place when complete ---------------

// One tap on AirDrop. The process may stay for the next one, so each has its own.
@interface AirDropShare : NSObject
@property(nonatomic, strong) UIViewController *nav;
@property(nonatomic, strong) UIViewController *browser;
@property(nonatomic, strong) UILabel *label;
@property(nonatomic, copy) NSString *part;
@property(nonatomic, copy) NSString *done;
@property(nonatomic, copy) NSDictionary<NSString *, NSString *> *strings;
@property(nonatomic, strong) NSLock *staging;  // one item at a time into part; never taken on the main queue
@property(nonatomic) NSInteger files;          // under staging until the last item has arrived
@property(atomic) BOOL cancelled;              // the next tap came
@property(nonatomic) NSInteger pending;        // on the main queue, like the rest
@property(nonatomic) BOOL failed;              // an item gave nothing
@property(nonatomic) BOOL collected;
@property(nonatomic) BOOL sent;
@property(nonatomic) NSInteger tries;
- (void)say:(NSString *)key fallback:(NSString *)fallback;
- (void)sayNotOpened;
- (void)cover;
- (void)finish;
- (BOOL)addText:(id)text;
- (BOOL)addFileAtURL:(NSURL *)url;
- (BOOL)addURL:(NSURL *)url;
@end

static AirDropShare *gShare;

@implementation AirDropShare

- (void)say:(NSString *)key fallback:(NSString *)fallback {
  NSString *value = self.strings[key];
  self.label.text = value.length ? value : fallback;
}

- (void)sayNotOpened {
  [self say:@"not_opened" fallback:@"Quick Share could not be opened."];
}

- (NSString *)targetPathForName:(NSString *)name {
  NSString *base = name.lastPathComponent;
  if (!base.length || [base hasPrefix:@"."]) base = @"AirDrop";
  NSString *out = [self.part stringByAppendingPathComponent:base];
  for (int i = 2; access(out.fileSystemRepresentation, F_OK) == 0 && i < 1000; i++) {
    NSString *stem = base.stringByDeletingPathExtension;
    NSString *ext = base.pathExtension;
    NSString *next = ext.length
        ? [NSString stringWithFormat:@"%@ %d.%@", stem, i, ext]
        : [NSString stringWithFormat:@"%@ %d", base, i];
    out = [self.part stringByAppendingPathComponent:next];
  }
  return out;
}

- (BOOL)addText:(id)text {
  const char *t = [text isKindOfClass:NSString.class] ? [(NSString *)text UTF8String] : NULL;
  if (!t || !*t) return NO;
  NSString *path = [self.part stringByAppendingPathComponent:@".text"];
  const char *cpath = path.fileSystemRepresentation;
  struct stat before;
  const off_t size = lstat(cpath, &before) == 0 ? before.st_size : 0;
  FILE *f = fopen(cpath, "a");
  if (!f) return NO;
  BOOL written = fprintf(f, "%s%s", size ? "\n" : "", t) >= 0;  // nothing added to a single text
  if (fclose(f)) written = NO;
  if (!written) truncate(cpath, size);
  if (written) self.files++;
  return written;
}

- (BOOL)addFileAtURL:(NSURL *)url {
  NSString *out = [self targetPathForName:url.lastPathComponent];
  if (access(out.fileSystemRepresentation, F_OK) == 0) return NO;  // no name left for it
  BOOL scoped = [url startAccessingSecurityScopedResource];
  NSURL *to = [NSURL fileURLWithPath:out];
  BOOL copied = [NSFileManager.defaultManager copyItemAtURL:url toURL:to error:nil];
  if (scoped) [url stopAccessingSecurityScopedResource];
  struct stat st;
  if (!copied || lstat(out.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) {
    discardPath(out);  // Android sends files, not a directory or a link
    return NO;
  }
  self.files++;
  return YES;
}

- (BOOL)addURL:(NSURL *)url {
  return url.isFileURL ? [self addFileAtURL:url] : [self addText:url.absoluteString];
}

// The app's answer to a share: an empty file beside it, taken away here.
- (BOOL)answered:(NSString *)how {
  NSString *path = [NSString stringWithFormat:@"%@.%@", self.done, how];
  return unlink(path.fileSystemRepresentation) == 0;
}

- (void)await {
  if ([self answered:@"opened"]) {  // over iOS
    if (!self.cancelled) [self.nav airDropViewServiceDidRequestDismissal];
  } else if (![self answered:@"failed"] && !self.cancelled &&
             ++self.tries <= (access(self.done.fileSystemRepresentation, F_OK) == 0 ? 40 : 150)) {
    // Longer once the app has taken it: Quick Share may be slow to start.
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
      [self await];
    });
  } else {
    // Taken back first if the app did not take it: it must not open later.
    if (rename(self.done.fileSystemRepresentation, self.part.fileSystemRepresentation) == 0) {
      discardPath(self.part);
    }
    [self sayNotOpened];
  }
}

- (void)finish {
  if (self.pending || self.sent || !(self.collected || self.cancelled)) return;
  self.sent = YES;
  if (self.cancelled || !self.nav.view.window) {  // closed meanwhile
    discardPath(self.part);
  } else if (!self.files) {
    discardPath(self.part);
    [self say:@"cannot_send" fallback:@"This content cannot be sent."];
  } else if (self.failed) {  // all of it or nothing
    discardPath(self.part);
    [self say:@"partial" fallback:@"Part of this cannot be sent. Nothing was sent."];
  } else if (rename(self.part.fileSystemRepresentation, self.done.fileSystemRepresentation) == 0) {
    [self await];
  } else {
    discardPath(self.part);
    [self sayNotOpened];
  }
}

- (void)cover {
  UIView *view = self.nav.view;
  CGRect bounds = view.bounds;
  CGRect top = [self.nav isKindOfClass:UINavigationController.class]
      ? ((UINavigationController *)self.nav).navigationBar.frame
      : CGRectZero;
  CGFloat y = CGRectGetMaxY(top);
  CGRect body = CGRectMake(0, y, bounds.size.width, bounds.size.height - y);
  UIView *box = [[UIView alloc] initWithFrame:body];
  box.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
  box.backgroundColor = UIColor.systemBackgroundColor;
  UIActivityIndicatorView *spinner =
      [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleLarge];
  spinner.frame = CGRectMake(body.size.width / 2 - 20, body.size.height / 2 - 60, 40, 40);
  spinner.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleRightMargin |
                             UIViewAutoresizingFlexibleTopMargin | UIViewAutoresizingFlexibleBottomMargin;
  [spinner startAnimating];
  [box addSubview:spinner];
  UILabel *label = [[UILabel alloc] initWithFrame:CGRectMake(24, body.size.height / 2 - 8, body.size.width - 48, 60)];
  label.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleTopMargin |
                           UIViewAutoresizingFlexibleBottomMargin;
  label.numberOfLines = 0;
  label.textAlignment = NSTextAlignmentCenter;
  label.textColor = UIColor.secondaryLabelColor;
  [box addSubview:label];
  [view addSubview:box];
  self.label = label;
  [self say:@"looking" fallback:@"Looking for devices nearby…"];
}

@end

// An attachment, asked for in one way after another until one gives something: as an address (a
// file's or a link), as text where it has no other form, and as a file of its first type.
typedef NS_ENUM(NSInteger, AirDropWay) {
  AirDropWayURL = 0,
  AirDropWayString = 1,
  AirDropWayFile = 2,
  AirDropWayNone = 3,
};

@interface AirDropItem : NSObject
@property(nonatomic, strong) AirDropShare *share;
@property(nonatomic, strong) NSItemProvider *provider;
@property(nonatomic, copy) NSString *type;
@property(nonatomic) AirDropWay way;
@property(nonatomic) BOOL got;
- (void)ask;
@end

@implementation AirDropItem

- (void)done {
  AirDropShare *s = self.share;
  if (!self.got) s.failed = YES;
  s.pending--;
  [s finish];
}

// On a queue of the provider's. A file it made is gone when this returns.
- (void)arrived:(id)object {
  @autoreleasepool {
    AirDropShare *s = self.share;
    [s.staging lock];
    if (s.cancelled) object = nil;
    if ([object isKindOfClass:NSURL.class]) {
      self.got = self.way == AirDropWayFile ? [s addFileAtURL:object] : [s addURL:object];
    } else if (object) {
      self.got = [s addText:object];
    }
    [s.staging unlock];
    dispatch_async(dispatch_get_main_queue(), ^{
      if (self.got || s.cancelled) [self done];
      else [self ask];
    });
  }
}

- (void)ask {
  NSItemProvider *p = self.provider;
  for (self.way++; self.way < AirDropWayNone; self.way++) {
    if (self.way == AirDropWayFile) {
      if (self.type) break;
    } else if ([p canLoadObjectOfClass:self.way == AirDropWayURL ? NSURL.class : NSString.class]) {
      break;
    }
  }
  if (self.way >= AirDropWayNone) {  // nothing in it for Android
    [self done];
    return;
  }
  if (self.way == AirDropWayFile) {
    [p loadFileRepresentationForTypeIdentifier:self.type completionHandler:^(NSURL *url, NSError *error) {
      [self arrived:url];
    }];
  } else {
    Class cls = self.way == AirDropWayURL ? NSURL.class : NSString.class;
    [p loadObjectOfClass:cls completionHandler:^(id<NSItemProviderReading> object, NSError *error) {
      [self arrived:object];
    }];
  }
}

@end

// ---- Window hooks ----------------------------------------------------------------------------

static BOOL gotProvider(id self, SEL _cmd, NSItemProvider *provider, NSString *type,
                        NSString *name, NSString *description, UIImage *image) {
  AirDropShare *s = gShare;
  if (!s || s.browser != self || !provider) return NO;
  AirDropItem *item = [[AirDropItem alloc] init];
  item.share = s;
  item.provider = provider;
  item.way = AirDropWayURL - 1;
  NSArray<NSString *> *types = provider.registeredTypeIdentifiers;
  for (NSString *t in types) {
    if (![t isEqualToString:@"public.file-url"] && ![t isEqualToString:@"public.url"]) {
      item.type = t;
      break;
    }
  }
  // A file first, unless it is a link (a page's comes with more than its address) or plain text.
  BOOL media = conformsToIdentifier(item.type, @"public.image") ||
               conformsToIdentifier(item.type, @"public.audiovisual-content") ||
               conformsToIdentifier(item.type, @"com.adobe.pdf");
  BOOL link = [types containsObject:@"public.url"];
  if (media || (item.type && !link && !conformsToIdentifier(item.type, @"public.plain-text"))) {
    item.way = AirDropWayString;
  }
  s.pending++;
  [item ask];
  return YES;
}

static void performActivity(id self, SEL _cmd) {  // every gotProvider of the share is behind it
  id browser = [self airDropViewController];
  if (!browser) return;
  dispatch_async(dispatch_get_main_queue(), ^{
    AirDropShare *s = gShare;
    if (s && s.browser == browser) {
      s.collected = YES;
      [s finish];
    }
  });
}

static void appeared(id self, SEL _cmd, BOOL animated) {
  Class superClass = class_getSuperclass(objc_getClass("AirDrop.AirDropNavigationController"));
  IMP superImp = class_getMethodImplementation(superClass, _cmd);
  if (superImp) ((void (*)(id, SEL, BOOL))superImp)(self, _cmd, animated);
  AirDropShare *last = gShare;
  if (last && last.nav == self) return;
  static int number;
  AirDropShare *s = [[AirDropShare alloc] init];
  s.staging = [[NSLock alloc] init];
  s.nav = self;
  s.strings = loadStrings();
  gShare = s;
  if (last) {
    last.cancelled = YES;  // a copy under way ends by itself, behind this
    [last finish];
  }
  [s cover];
  mkdir(kAirDropDir.fileSystemRepresentation, 0700);
  long now = (long)time(NULL);
  NSString *suffix = [NSString stringWithFormat:@"%d-%ld-%d", getpid(), now, ++number];
  s.part = [kAirDropDir stringByAppendingPathComponent:[@".part-" stringByAppendingString:suffix]];
  s.done = [kAirDropDir stringByAppendingPathComponent:[@"send-" stringByAppendingString:suffix]];
  if (mkdir(s.part.fileSystemRepresentation, 0700) != 0) {
    [s sayNotOpened];
    return;
  }
  // The window's own code for collecting the items, in an instance that is not shown.
  Class browserClass = objc_getClass("AirDropBrowserViewController");
  s.browser = [[browserClass alloc] initWithNibName:nil bundle:nil];
  [s.browser setAirDropDelegate:self];
  [s.browser requestingSharedItemsWithOptions:nil completionHandler:nil];
}

static const char kAdd[] = "addItemProvider:withDataType:attachmentName:description:previewImage:";  // of every attachment

static BOOL hasMethod(Class c, const char *name, const char *types) {
  Method m = c ? class_getInstanceMethod(c, sel_registerName(name)) : NULL;
  const char *t = m ? method_getTypeEncoding(m) : NULL;
  return t && strcmp(t, types) == 0;
}

__attribute__((constructor)) static void start(void) {
  @autoreleasepool {
    Class nav = objc_getClass("AirDrop.AirDropNavigationController");
    Class browser = objc_getClass("AirDropBrowserViewController");
    Class activity = objc_getClass("AirDropExtensionActivity");
    // Another iOS: leave its AirDrop as it is.
    if (!hasMethod(activity, "performActivity", "v16@0:8") ||
        !hasMethod(activity, "airDropViewController", "@16@0:8") ||
        !hasMethod(browser, "initWithNibName:bundle:", "@32@0:8@16@24") ||
        !hasMethod(browser, "setAirDropDelegate:", "v24@0:8@16") ||
        !hasMethod(browser, "requestingSharedItemsWithOptions:completionHandler:", "v32@0:8@16@?24") ||
        !hasMethod(browser, kAdd, "B56@0:8@16@24@32@40@48") ||
        !hasMethod(nav, "airDropViewServiceDidRequestDismissal", "v16@0:8")) {
      return;
    }
    if (!class_addMethod(nav, @selector(viewDidAppear:), (IMP)appeared, "v20@0:8B16")) return;
    class_replaceMethod(browser, sel_registerName(kAdd), (IMP)gotProvider, "B56@0:8@16@24@32@40@48");
    class_replaceMethod(activity, @selector(performActivity), (IMP)performActivity, "v16@0:8");
  }
}
