// SPDX-License-Identifier: GPL-3.0-or-later
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <math.h>
#include <stdio.h>

// Run with scripts/test-gpu.sh /usr/local/bin/metalmoon.
// The native Metal control uses the same shaders and workload on macOS.
int main(void) {
  @autoreleasepool {
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSLog(@"device %@", dev.name);
    NSError *err = nil;
    unsigned long size = 0;
    const uint8_t *bytes = getsectiondata(&_mh_execute_header, "__DATA", "__metallib", &size);
    if (!bytes || !size || !dev)
      return 1;
    dispatch_data_t data = dispatch_data_create(bytes, size, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    id<MTLLibrary> library = [dev newLibraryWithData:data error:&err];
    if (!library) {
      NSLog(@"%@", err);
      return 1;
    }
    MTLTextureDescriptor *d =
        [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatBGR10_XR_sRGB
                                                           width:256
                                                          height:256
                                                       mipmapped:NO];
    d.storageMode = MTLStorageModeShared;
    d.usage = MTLTextureUsageShaderWrite | MTLTextureUsageShaderRead;
    id<MTLTexture> tex = [dev newTextureWithDescriptor:d];
    if (!tex || !(tex = [tex newTextureViewWithPixelFormat:d.pixelFormat]))
      return 2;
    id<MTLCommandQueue> q = [dev newCommandQueue];
    id<MTLBuffer> o = [dev newBufferWithLength:65536 * 16 options:MTLResourceStorageModeShared];
    id<MTLBuffer> copy = [dev newBufferWithLength:65536 * 4 options:MTLResourceStorageModeShared];
    uint32_t *words = copy.contents;
    if (!words || !o.contents || !q) {
      printf("creation failed\n");
      return 2;
    }
    for (int i = 0; i < 65536; i++)
      words[i] = ((i % 1024) * 0x100401u) | 0xc0000000u;
    MTLSize area = MTLSizeMake(256, 256, 1);
    MTLOrigin origin = MTLOriginMake(0, 0, 0);
    id<MTLCommandBuffer> up = [q commandBuffer];
    id<MTLBlitCommandEncoder> bl = [up blitCommandEncoder];
    [bl copyFromBuffer:copy
               sourceOffset:0
          sourceBytesPerRow:1024
        sourceBytesPerImage:262144
                 sourceSize:area
                  toTexture:tex
           destinationSlice:0
           destinationLevel:0
          destinationOrigin:origin];
    [bl endEncoding];
    [up commit];
    [up waitUntilCompleted];
    if (up.error)
      return 6;
    for (NSString *fn in @[ @"xr_sample", @"xr_store" ]) {
      id<MTLComputePipelineState> p =
          [dev newComputePipelineStateWithFunction:[library newFunctionWithName:fn] error:&err];
      if (!p) {
        NSLog(@"%@", err);
        return 3;
      }
      id<MTLCommandBuffer> c = [q commandBuffer];
      id<MTLComputeCommandEncoder> e = [c computeCommandEncoder];
      [e setComputePipelineState:p];
      [e setTexture:tex atIndex:0];
      [e setBuffer:o offset:0 atIndex:0];
      [e dispatchThreadgroups:MTLSizeMake(32, 32, 1) threadsPerThreadgroup:MTLSizeMake(8, 8, 1)];
      [e endEncoding];
      [c commit];
      [c waitUntilCompleted];
      if (c.error) {
        NSLog(@"%@", c.error);
        return 4;
      }
    }
    id<MTLCommandBuffer> down = [q commandBuffer];
    bl = [down blitCommandEncoder];
    [bl copyFromTexture:tex
                     sourceSlice:0
                     sourceLevel:0
                    sourceOrigin:origin
                      sourceSize:area
                        toBuffer:copy
               destinationOffset:0
          destinationBytesPerRow:1024
        destinationBytesPerImage:262144];
    [bl endEncoding];
    [down commit];
    [down waitUntilCompleted];
    if (down.error)
      return 7;
    // Check the read and nearest sample independently of the write.
    const float *values = o.contents;
    uint32_t digest = 0;
    for (int i = 0; i < 65536; ++i) {
      double v = ((i % 1024) - 384) / 510.0;
      double rgb = fabs(v) <= 0.04045 ? v / 12.92 : copysign(pow((fabs(v) + 0.055) / 1.055, 2.4), v);
      float want = nearbyint(rgb * 8192.0) / 8192.0;
      if (values[4 * i] != want || values[4 * i + 1] != want || values[4 * i + 2] != 1 ||
          values[4 * i + 3] != 1) {
        printf("metalmoon: code %d read %g nearest %g expected %g\n", i % 1024, values[4 * i],
               values[4 * i + 1], want);
        return 8;
      }
      digest = digest * 31 + words[i];
    }
    // Rolling checksum of all words written by xr_store on native Metal (M6).
    // Include the padding bits and both saturated ends of the ramp.
    if (digest != 0xd12cb6e5u) {
      printf("metalmoon: store digest %08x\n", digest);
      return 9;
    }
    printf("metalmoon: PASS\n");
  }
  return 0;
}
