// SPDX-License-Identifier: GPL-3.0-or-later

// HDR photo previews read and write padded 10-bit planes through argument buffers.
//   scripts/test-gpu.sh /usr/local/bin/metalphoto
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <math.h>
#include <stdio.h>

static int check(id<MTLDevice> device, id<MTLComputePipelineState> pipeline, int lanes, BOOL view) {
  // R10UnormX6 and RG10UnormX12 in metal2vulkan's metal/generated.rs.
  MTLPixelFormat format = (MTLPixelFormat)(lanes == 1 ? 576 : 578);
  MTLTextureDescriptor *desc = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:format
                                                                                 width:2 height:1 mipmapped:NO];
  desc.storageMode = MTLStorageModeShared;
  desc.usage = MTLTextureUsageShaderRead | MTLTextureUsageShaderWrite;
  id<MTLTexture> src = [device newTextureWithDescriptor:desc];
  id<MTLTexture> dst = [device newTextureWithDescriptor:desc];
  if (view) {
    src = [src newTextureViewWithPixelFormat:format];
    dst = [dst newTextureViewWithPixelFormat:format];
  }
  if (!src || !dst) return 1;
  const uint16_t codes[2][2] = {{0, 1023}, {700, 213}};
  uint16_t raw[4] = {0};
  for (int x = 0; x < 2; ++x)
    for (int c = 0; c < lanes; ++c)
      raw[x * lanes + c] = (codes[x][c] << 6) | 63;
  MTLRegion region = MTLRegionMake2D(0, 0, 2, 1);
  id<MTLBuffer> input = [device newBufferWithLength:256 options:MTLResourceStorageModeShared];
  id<MTLBuffer> output = [device newBufferWithLength:256 options:MTLResourceStorageModeShared];
  if (!input.contents || !output.contents) return 1;
  memcpy(input.contents, raw, sizeof(raw));
  MTLResourceID handles[] = {src.gpuResourceID, dst.gpuResourceID};
  id<MTLBuffer> args = [device newBufferWithBytes:handles length:sizeof(handles) options:MTLResourceStorageModeShared];
  id<MTLBuffer> result = [device newBufferWithLength:16 * sizeof(float) options:MTLResourceStorageModeShared];
  id<MTLCommandQueue> queue = [device newCommandQueue];
  id<MTLCommandBuffer> cb = [queue commandBuffer];
  id<MTLBlitCommandEncoder> upload = [cb blitCommandEncoder];
  [upload copyFromBuffer:input sourceOffset:0 sourceBytesPerRow:256 sourceBytesPerImage:256
              sourceSize:region.size toTexture:src destinationSlice:0 destinationLevel:0 destinationOrigin:region.origin];
  [upload endEncoding];
  id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
  if (!args || !result.contents || !enc) return 1;
  [enc setComputePipelineState:pipeline];
  [enc setBuffer:args offset:0 atIndex:0];
  [enc setBuffer:result offset:0 atIndex:1];
  [enc useResource:src usage:MTLResourceUsageRead];
  [enc useResource:dst usage:MTLResourceUsageWrite];
  [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(2, 1, 1)];
  [enc endEncoding];
  id<MTLBlitCommandEncoder> download = [cb blitCommandEncoder];
  [download copyFromTexture:dst sourceSlice:0 sourceLevel:0 sourceOrigin:region.origin sourceSize:region.size
                   toBuffer:output destinationOffset:0 destinationBytesPerRow:256 destinationBytesPerImage:256];
  [download endEncoding];
  [cb commit];
  [cb waitUntilCompleted];
  if (cb.status != MTLCommandBufferStatusCompleted) return 1;
  memcpy(raw, output.contents, sizeof(raw));
  const float *got = result.contents;
  for (int x = 0; x < 2; ++x) {
    for (int c = 0; c < 4; ++c) {
      float read = c < lanes ? codes[x][c] / 1023.0f : c == 3;
      float mean = c < lanes ? (codes[0][c] + codes[1][c]) / 2046.0f : c == 3;
      if (!(fabsf(got[8*x+c] - read) < 1e-6f && fabsf(got[8*x+4+c] - mean) < 1e-6f)
          || (c < lanes && raw[x*lanes+c] != (codes[1-x][c] << 6))) {
        printf("metalphoto: lanes=%d view=%d x=%d c=%d read=%g mean=%g raw=%u\n",
               lanes, view, x, c, got[8*x+c], got[8*x+4+c], c < lanes ? raw[x*lanes+c] : 0);
        return 1;
      }
    }
  }
  return 0;
}

int main(void) {
  @autoreleasepool {
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    unsigned long size = 0;
    const uint8_t *bytes = getsectiondata(&_mh_execute_header, "__DATA", "__metallib", &size);
    if (!bytes || !size || !device) return 1;
    dispatch_data_t data = dispatch_data_create(bytes, size, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    NSError *error = nil;
    id<MTLLibrary> library = [device newLibraryWithData:data error:&error];
    id<MTLFunction> fn = [library newFunctionWithName:@"photo_planes"];
    if (!fn) return 1;
    id<MTLComputePipelineState> pipeline = [device newComputePipelineStateWithFunction:fn error:&error];
    if (!pipeline) return 1;
    int failed = 0;
    for (int lanes = 1; lanes <= 2; ++lanes) {
      failed |= check(device, pipeline, lanes, NO);
      failed |= check(device, pipeline, lanes, YES);
    }
    printf("metalphoto: %s\n", failed ? "FAIL" : "PASS");
    return failed;
  }
}
