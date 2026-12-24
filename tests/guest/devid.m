// SPDX-License-Identifier: GPL-3.0-or-later

// One device number per volume, the same from stat, fstat and getattrlist: CoreFoundation
// lists a directory by URL only if fstat's st_dev of the open directory equals the device
// id getattrlist gave for it (else "not a directory"), and the feature-flag table built at
// boot comes from such a listing of /System/Library/FeatureFlags/Domain.
// Also ATTR_CMN_ERROR: asked for together with the returned set, it is not packed unless
// FSOPT_PACK_INVAL_ATTRS is given.
#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <sys/attr.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static int bad;
static void check(int ok, const char* what) {
  printf("  %s: %s\n", what, ok ? "ok" : "WRONG");
  bad += !ok;
}

struct DevAttrs {
  uint32_t length;
  attribute_set_t returned;
  dev_t dev;
  uint32_t more[4];
} __attribute__((packed));

static dev_t devid(const char* path, attrgroup_t extra, unsigned options, struct DevAttrs* out) {
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_DEVID | extra;
  memset(out, 0xAA, sizeof *out);
  if (getattrlist(path, &al, out, sizeof *out, options) != 0) return (dev_t)-1;
  return out->dev;
}

int main(void) {
  @autoreleasepool {
    static const char* const kPaths[] = {"/System/Library/FeatureFlags/Domain", "/usr/lib/dyld", "/private/var", "/private/var/mobile"};
    dev_t devs[4];
    for (int i = 0; i < 4; ++i) {
      struct stat st, fst;
      struct DevAttrs a;
      int fd = open(kPaths[i], O_RDONLY);
      int ok = stat(kPaths[i], &st) == 0 && fd >= 0 && fstat(fd, &fst) == 0;
      if (fd >= 0) close(fd);
      devs[i] = st.st_dev;
      check(ok && st.st_dev == fst.st_dev && devid(kPaths[i], 0, 0, &a) == st.st_dev, kPaths[i]);
    }
    check(devs[0] == devs[1] && devs[2] == devs[3], "one number per volume");
    check(devs[0] != devs[2], "the system and the data volume differ");

    // Without the option the device id follows the returned set directly; with it the
    // error (0) comes between them.
    struct DevAttrs a;
    struct stat st;
    stat("/usr/lib/dyld", &st);
    devid("/usr/lib/dyld", ATTR_CMN_ERROR, 0, &a);
    check(!(a.returned.commonattr & ATTR_CMN_ERROR) && a.dev == st.st_dev, "error attribute not packed by default");
    devid("/usr/lib/dyld", ATTR_CMN_ERROR, FSOPT_PACK_INVAL_ATTRS, &a);
    check((a.returned.commonattr & ATTR_CMN_ERROR) && a.dev == 0 && a.more[0] == (uint32_t)st.st_dev,
          "error attribute packed with FSOPT_PACK_INVAL_ATTRS");

    // fwprep backs both container nodes with the same sparse file. Neither
    // descriptor should look like a regular file to Darwin's FIODTYPE.
    const char* disks[] = {"/dev/disk0s1", "/dev/rdisk0s1"};
    for (int i = 0; i < 2; ++i) {
      int fd = open(disks[i], O_RDONLY);
      int type = -1;
      check(fd >= 0 && ioctl(fd, FIODTYPE, &type) == 0 && type == 2, disks[i]);  // D_DISK
      if (fd >= 0) close(fd);
    }

    NSFileManager* fm = [NSFileManager defaultManager];
    NSURL* dir = [NSURL fileURLWithPath:@"/System/Library/FeatureFlags/Domain" isDirectory:YES];
    NSUInteger by_path = [fm contentsOfDirectoryAtPath:dir.path error:NULL].count;
    NSError* error = nil;
    NSArray* by_url = [fm contentsOfDirectoryAtURL:dir includingPropertiesForKeys:@[NSURLNameKey, NSURLIsDirectoryKey] options:0 error:&error];
    if (error) printf("  %s\n", error.description.UTF8String);
    check(by_path > 0 && by_url.count == by_path, "directory listed by URL");
    NSUInteger n = 0;
    for (NSURL* u in [fm enumeratorAtURL:dir includingPropertiesForKeys:nil options:0 errorHandler:nil]) n += u != nil;
    check(n == by_path, "directory enumerated by URL");
  }
  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}
