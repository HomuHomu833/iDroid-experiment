// SPDX-License-Identifier: GPL-3.0-or-later
// Maps uses unnormalized byte pairs as floats and reads the previous colour
// at each sample. Check both the attribute values and the resolved colour.
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>

static int check(id<MTLDevice> device, id<MTLLibrary> lib, NSUInteger samples, BOOL blend) {
  MTLVertexDescriptor* v = [MTLVertexDescriptor vertexDescriptor];
  v.attributes[0].format = MTLVertexFormatUChar2;
  v.layouts[0].stride = 4;
  MTLRenderPipelineDescriptor* p = [MTLRenderPipelineDescriptor new];
  p.rasterSampleCount = samples;
  p.vertexDescriptor = v;
  p.vertexFunction = [lib newFunctionWithName:@"route_vertex"];
  MTLPixelFormat format = blend ? MTLPixelFormatBGRA10_XR : MTLPixelFormatBGRA8Unorm;
  p.colorAttachments[0].pixelFormat = format;
  if (blend) {
    // Impeller needs destination-dependent blends even where the GPU cannot
    // read a multisampled tile. Exercise both colour and alpha input.
    p.colorAttachments[0].blendingEnabled = YES;
    p.colorAttachments[0].sourceRGBBlendFactor = MTLBlendFactorDestinationColor;
    p.colorAttachments[0].sourceAlphaBlendFactor = MTLBlendFactorDestinationAlpha;
  }
  MTLTextureDescriptor* t = [MTLTextureDescriptor
      texture2DDescriptorWithPixelFormat:format width:32 height:32 mipmapped:NO];
  t.usage = MTLTextureUsageRenderTarget;
  t.storageMode = MTLStorageModeShared;
  id<MTLTexture> result = [device newTextureWithDescriptor:t];
  MTLRenderPassDescriptor* pass = [MTLRenderPassDescriptor renderPassDescriptor];
  MTLRenderPassColorAttachmentDescriptor* color = pass.colorAttachments[0];
  color.loadAction = MTLLoadActionClear;
  if (blend) color.clearColor = MTLClearColorMake(.5, .25, .75, .5);
  color.texture = result;
  color.storeAction = MTLStoreActionStore;
  if (samples > 1) {
    t.textureType = MTLTextureType2DMultisample;
    t.storageMode = MTLStorageModePrivate;
    t.sampleCount = samples;
    color.texture = [device newTextureWithDescriptor:t];
    color.resolveTexture = result;
    color.storeAction = MTLStoreActionMultisampleResolve;
  }
  id<MTLCommandQueue> queue = [device newCommandQueue];
  if (!queue || !color.texture || !result) return 1;
  id<MTLCommandBuffer> cmd = [queue commandBuffer];
  id<MTLRenderCommandEncoder> enc = [cmd renderCommandEncoderWithDescriptor:pass];
  const uint8_t values[3][4] = {{37, 211}, {37, 211}, {37, 211}};
  [enc setVertexBytes:values length:sizeof(values) atIndex:0];
  NSArray* stages = blend ? @[@"route_seed"] : @[@"route_seed", @"route_fetch"];
  for (NSString* name in stages) {
    NSError* error = nil;
    p.fragmentFunction = [lib newFunctionWithName:name];
    id<MTLRenderPipelineState> pipeline = [device newRenderPipelineStateWithDescriptor:p error:&error];
    if (!pipeline) {
      fprintf(stderr, "%s: %s\n", name.UTF8String, error.description.UTF8String);
      [enc endEncoding];
      return 1;
    }
    [enc setRenderPipelineState:pipeline];
    [enc drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
  }
  [enc endEncoding];
  [cmd commit];
  [cmd waitUntilCompleted];
  if (cmd.status != MTLCommandBufferStatusCompleted) return 1;
  if (blend) {
    // BGRA10_XR stores code 384 + 510 * value in the high ten bits.
    // Modulate (37/255, 211/255, sample/4, 1) by the clear colour.
    // At 4x the mean blue is 0.375 * 0.75. Allow one code for rounding.
    uint16_t xr[32 * 32][4] = {0};
    [result getBytes:xr bytesPerRow:256 fromRegion:MTLRegionMake2D(0, 0, 32, 32) mipmapLevel:0];
    const int expected[] = {samples == 1 ? 384 : 527, 490, 421, 639};
    for (int i = 0; i < 32 * 32; ++i) {
      for (int lane = 0; lane < 4; ++lane) {
        int code = xr[i][lane] >> 6;
        if (abs(code - expected[lane]) > 1) {
          printf("%lu samples XR pixel %d lane %d got %d expected %d\n",
                 (unsigned long)samples, i, lane, code, expected[lane]);
          return 1;
        }
      }
    }
    printf("%lu samples XR blend ok\n", (unsigned long)samples);
    return 0;
  }
  uint8_t pixels[32 * 32][4] = {0};
  [result getBytes:pixels bytesPerRow:128 fromRegion:MTLRegionMake2D(0, 0, 32, 32) mipmapLevel:0];
  // At four samples the blue channel averages (0 + .25 + .5 + .75) / 4.
  int blue = samples == 1 ? 0 : 96;
  for (int i = 0; i < 32 * 32; i++) {
    uint8_t* c = pixels[i];
    if (abs(c[0] - blue) > 1 || c[1] != 37 || c[2] != 211 || c[3] != 255) {
      printf("%lu samples pixel %d BGRA %d %d %d %d\n", (unsigned long)samples, i,
             c[0], c[1], c[2], c[3]);
      return 1;
    }
  }
  printf("%lu samples ok\n", (unsigned long)samples);
  return 0;
}

int main(void) {
  @autoreleasepool {
    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    unsigned long size = 0;
    const void* bytes = getsectiondata(&_mh_execute_header, "__DATA", "__metallib", &size);
    if (!bytes || !device) return 1;
    dispatch_data_t data = dispatch_data_create(bytes, size, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT);
    id<MTLLibrary> lib = [device newLibraryWithData:data error:NULL];
    if (!lib) return 1;
    int failed = check(device, lib, 1, NO);
    failed |= check(device, lib, 4, NO);
    failed |= check(device, lib, 1, YES);
    failed |= check(device, lib, 4, YES);
    if (!failed) puts("done");
    return failed;
  }
}
