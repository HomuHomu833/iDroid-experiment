// SPDX-License-Identifier: GPL-3.0-or-later

// Screen recording consumes both planes from the IOSurface after a Metal pass.
// A completed command buffer alone can hide a refused store. Read the same
// padded video-range surface after each primary to catch stale copies too.
//   scripts/test-gpu.sh /usr/local/bin/metalrecord
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <Metal/Metal.h>
#include <stdio.h>
#include <stdlib.h>

// Metal's YCBCR8_420_2P value from reims-vgpu's surface format mapping.
enum { kFormat = 500, kWidth = 1170, kHeight = 2610 };

static bool check(IOSurfaceRef surface, int color) {
  // BT.601 video range, in R, G, B clear order.
  static const int codes[][3] = {{81, 90, 240}, {145, 54, 34}, {41, 240, 110}};
  if (IOSurfaceLock(surface, kIOSurfaceLockReadOnly, NULL)) return false;
  bool ok = true;
  for (int plane = 0; plane < 2 && ok; ++plane) {
    const uint8_t* base = IOSurfaceGetBaseAddressOfPlane(surface, plane);
    size_t stride = IOSurfaceGetBytesPerRowOfPlane(surface, plane);
    if (!base || stride < kWidth) {
      ok = false;
      break;
    }
    for (int y = 0; y < (kHeight >> plane) && ok; ++y) {
      for (int x = 0; x < kWidth; ++x) {
        int got = base[y * stride + x];
        int want = codes[color][plane ? 1 + (x & 1) : 0];
        if (abs(got - want) > 1) {
          printf("metalrecord: clear %d plane %d at %d,%d got %d, expected %d\n",
                 color, plane, x, y, got, want);
          ok = false;
          break;
        }
      }
    }
  }
  return IOSurfaceUnlock(surface, kIOSurfaceLockReadOnly, NULL) == 0 && ok;
}

static bool draw(IOSurfaceRef surface) {
  id<MTLDevice> device = MTLCreateSystemDefaultDevice();
  id<MTLCommandQueue> queue = [device newCommandQueue];
  MTLTextureDescriptor* desc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:(MTLPixelFormat)kFormat
                                                                               width:kWidth
                                                                              height:kHeight
                                                                           mipmapped:NO];
  desc.usage = MTLTextureUsageShaderRead | MTLTextureUsageRenderTarget;
  desc.storageMode = MTLStorageModePrivate;
  id<MTLTexture> target = [device newTextureWithDescriptor:desc iosurface:surface plane:0];
  if (!target || !queue) return false;
  for (int i = 0; i < 3; ++i) {
    id<MTLCommandBuffer> cb = [queue commandBuffer];
    MTLRenderPassDescriptor* pass = [MTLRenderPassDescriptor renderPassDescriptor];
    pass.colorAttachments[0].texture = target;
    pass.colorAttachments[0].loadAction = MTLLoadActionClear;
    pass.colorAttachments[0].clearColor = MTLClearColorMake(i == 0, i == 1, i == 2, 1);
    pass.colorAttachments[0].storeAction = MTLStoreActionStore;
    id<MTLRenderCommandEncoder> enc = [cb renderCommandEncoderWithDescriptor:pass];
    if (!enc) return false;
    [enc endEncoding];
    [cb commit];
    [cb waitUntilCompleted];
    if (cb.status != MTLCommandBufferStatusCompleted || !check(surface, i)) return false;
  }
  return true;
}

int main(void) {
  @autoreleasepool {
    CVPixelBufferRef pixel = NULL;
    NSDictionary* attrs = @{(id)kCVPixelBufferIOSurfacePropertiesKey: @{},
                            (id)kCVPixelBufferMetalCompatibilityKey: @YES};
    if (CVPixelBufferCreate(NULL, kWidth, kHeight, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                            (__bridge CFDictionaryRef)attrs, &pixel)) return 1;
    IOSurfaceRef surface = CVPixelBufferGetIOSurface(pixel);
    bool ok = surface && IOSurfaceGetPlaneCount(surface) == 2 && draw(surface);
    CVPixelBufferRelease(pixel);
    puts(ok ? "metalrecord: done" : "metalrecord: failed");
    return ok ? 0 : 1;
  }
}
