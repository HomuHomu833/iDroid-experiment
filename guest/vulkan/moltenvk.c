// SPDX-License-Identifier: GPL-3.0-or-later

// MoltenVK's name with Mesa's driver behind it. A program that carries MoltenVK calls it directly, past
// the Vulkan loader, and so runs on Metal whatever VK_DRIVER_FILES says. ikernel gives such a program
// this file when it opens its own copy (kernel/path.cpp, --moltenvk), with the Radeon chosen in iDroid.
//
// Every function of Vulkan is exported here as a jump through a table (gen_exports.py), filled from the
// driver when an instance is made. The ones below differ: a program asks MoltenVK for things that are
// the loader's or its own, which the driver refuses.
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VK_NO_PROTOTYPES
#include <vulkan/vulkan_core.h>

#define OUT __attribute__((visibility("default")))

static const char kDriver[] = "/usr/local/lib/idroid/libvulkan_radeon.dylib";

typedef struct {  // vulkan_metal.h, and vulkan_macos.h and vulkan_ios.h with a view for the layer
  VkStructureType sType;
  const void* pNext;
  VkFlags flags;
  const void* layer;
} SurfaceInfo;
typedef VkResult (*MakeSurface)(VkInstance, const SurfaceInfo*, const VkAllocationCallbacks*, VkSurfaceKHR*);

extern const char* const idroid_vk_names[];
extern void* idroid_vk_table[];

static PFN_vkGetInstanceProcAddr g_driver;

static void missing(void) {
  fprintf(stderr, "iDroid: a Vulkan function was called that this driver does not have\n");
  abort();
}

static void load(void) {
  void* lib = dlopen(kDriver, RTLD_NOW | RTLD_LOCAL);
  if (lib) g_driver = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vk_icdGetInstanceProcAddr");
  if (!g_driver) fprintf(stderr, "iDroid: no Vulkan driver: %s\n", dlerror());
  for (int i = 0; idroid_vk_names[i]; i++) idroid_vk_table[i] = (void*)missing;
}
static PFN_vkVoidFunction driver(VkInstance instance, const char* name) {
  static pthread_once_t once = PTHREAD_ONCE_INIT;
  pthread_once(&once, load);
  return g_driver ? g_driver(instance, name) : NULL;
}

// What the driver does not know: the loader's extension for drivers like MoltenVK, its device's side,
// and the surfaces of before VK_EXT_metal_surface, which are made here.
static const char kPortability[] = "VK_KHR_portability_enumeration", kSubset[] = "VK_KHR_portability_subset";
static const char kMetal[] = "VK_EXT_metal_surface", kMac[] = "VK_MVK_macos_surface", kPhone[] = "VK_MVK_ios_surface";
static const VkExtensionProperties kOwn[] = {{"VK_MVK_macos_surface", 3}};

// `names` without what is left out here, and with Metal's surface in the place of the older ones.
static uint32_t filter(const char* const* names, uint32_t n, const char** out) {
  uint32_t kept = 0;
  int old = 0, metal = 0;
  for (uint32_t i = 0; i < n; i++) {
    if (!strcmp(names[i], kPortability) || !strcmp(names[i], kSubset)) continue;
    if (!strcmp(names[i], kMac) || !strcmp(names[i], kPhone)) {
      old = 1;
      continue;
    }
    metal |= !strcmp(names[i], kMetal);
    out[kept++] = names[i];
  }
  if (old && !metal) out[kept++] = kMetal;
  return kept;
}

OUT VkResult vkCreateInstance(const VkInstanceCreateInfo* info, const VkAllocationCallbacks* a, VkInstance* out) {
  PFN_vkCreateInstance make = (PFN_vkCreateInstance)driver(NULL, "vkCreateInstance");
  if (!make) return VK_ERROR_INCOMPATIBLE_DRIVER;
  VkInstanceCreateInfo with = *info;
  const char** names = calloc(info->enabledExtensionCount + 1, sizeof *names);
  if (!names) return VK_ERROR_OUT_OF_HOST_MEMORY;
  with.enabledExtensionCount = filter(info->ppEnabledExtensionNames, info->enabledExtensionCount, names);
  with.ppEnabledExtensionNames = names;
  with.flags &= ~(VkInstanceCreateFlags)VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR;
  const VkResult r = make(&with, a, out);
  free(names);
  if (r != VK_SUCCESS) return r;
  // The driver's functions go by the object they are given, so one instance's serve every other.
  for (int i = 0; idroid_vk_names[i]; i++) {
    void* f = (void*)driver(*out, idroid_vk_names[i]);
    if (f) idroid_vk_table[i] = f;
  }
  return r;
}

OUT VkResult vkEnumerateInstanceExtensionProperties(const char* layer, uint32_t* count, VkExtensionProperties* out) {
  PFN_vkEnumerateInstanceExtensionProperties ask =
      (PFN_vkEnumerateInstanceExtensionProperties)driver(NULL, "vkEnumerateInstanceExtensionProperties");
  if (!ask) return VK_ERROR_INCOMPATIBLE_DRIVER;
  uint32_t theirs = 0;
  VkResult r = ask(layer, &theirs, NULL);
  if (r != VK_SUCCESS || layer) return layer && r == VK_SUCCESS ? ask(layer, count, out) : r;
  if (!out) return *count = theirs + 1, VK_SUCCESS;
  VkExtensionProperties* all = calloc(theirs + 1, sizeof *all);
  if (!all) return VK_ERROR_OUT_OF_HOST_MEMORY;
  r = ask(NULL, &theirs, all);
  all[theirs++] = kOwn[0];
  if (r == VK_SUCCESS) {
    if (*count < theirs) r = VK_INCOMPLETE;
    else *count = theirs;
    memcpy(out, all, *count * sizeof *all);
  }
  free(all);
  return r;
}

OUT VkResult vkEnumerateInstanceLayerProperties(uint32_t* count, VkLayerProperties* out) {
  (void)out;
  *count = 0;  // layers are the loader's
  return VK_SUCCESS;
}

OUT VkResult vkEnumerateInstanceVersion(uint32_t* version) {
  PFN_vkEnumerateInstanceVersion ask = (PFN_vkEnumerateInstanceVersion)driver(NULL, "vkEnumerateInstanceVersion");
  return ask ? ask(version) : VK_ERROR_INCOMPATIBLE_DRIVER;
}

OUT VkResult vkCreateDevice(VkPhysicalDevice gpu, const VkDeviceCreateInfo* info, const VkAllocationCallbacks* a,
                            VkDevice* out) {
  extern VkResult idroid_vkCreateDevice(VkPhysicalDevice, const VkDeviceCreateInfo*, const VkAllocationCallbacks*, VkDevice*);
  VkDeviceCreateInfo with = *info;
  const char** names = calloc(info->enabledExtensionCount + 1, sizeof *names);
  if (!names) return VK_ERROR_OUT_OF_HOST_MEMORY;
  with.enabledExtensionCount = filter(info->ppEnabledExtensionNames, info->enabledExtensionCount, names);
  with.ppEnabledExtensionNames = names;
  const VkResult r = idroid_vkCreateDevice(gpu, &with, a, out);
  free(names);
  return r;
}

// The layer of a view, or the layer itself where a program gives that (MoltenVK takes both).
static const void* layer_of(const void* view) {
  void* (*send)(const void*, void*, ...) = (void* (*)(const void*, void*, ...))dlsym(RTLD_DEFAULT, "objc_msgSend");
  void* (*selector)(const char*) = (void* (*)(const char*))dlsym(RTLD_DEFAULT, "sel_registerName");
  void* (*class_)(const char*) = (void* (*)(const char*))dlsym(RTLD_DEFAULT, "objc_getClass");
  if (!view || !send || !selector || !class_) return NULL;
  signed char (*is)(const void*, void*, void*) = (signed char (*)(const void*, void*, void*))send;
  if (is(view, selector("isKindOfClass:"), class_("CAMetalLayer"))) return view;
  return ((void* (*)(const void*, void*))send)(view, selector("layer"));
}
static VkResult surface_of_view(VkInstance instance, const SurfaceInfo* info, const VkAllocationCallbacks* a,
                                VkSurfaceKHR* out) {
  const MakeSurface make = (MakeSurface)driver(instance, "vkCreateMetalSurfaceEXT");
  const SurfaceInfo with = {(VkStructureType)1000217000 /*METAL_SURFACE_CREATE_INFO_EXT*/, NULL, 0, layer_of(info->layer)};
  if (!make || !with.layer) return VK_ERROR_INITIALIZATION_FAILED;
  return make(instance, &with, a, out);
}
OUT VkResult vkCreateMacOSSurfaceMVK(VkInstance i, const SurfaceInfo* info, const VkAllocationCallbacks* a, VkSurfaceKHR* out) {
  return surface_of_view(i, info, a, out);
}
OUT VkResult vkCreateIOSSurfaceMVK(VkInstance i, const SurfaceInfo* info, const VkAllocationCallbacks* a, VkSurfaceKHR* out) {
  return surface_of_view(i, info, a, out);
}

// MoltenVK's own settings (mvk_private_api.h), which a program may set and read back. None is about
// anything this driver does.
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned char g_settings[1024];
static VkResult settings(void* to, const void* from, size_t* size) {
  if (!size) return VK_ERROR_INITIALIZATION_FAILED;
  const VkResult r = *size > sizeof g_settings ? VK_INCOMPLETE : VK_SUCCESS;
  if (*size > sizeof g_settings) *size = sizeof g_settings;
  pthread_mutex_lock(&g_lock);
  if (from) memcpy(g_settings, from, *size);
  if (to) memcpy(to, g_settings, *size);
  pthread_mutex_unlock(&g_lock);
  return r;
}
OUT VkResult vkGetMoltenVKConfigurationMVK(VkInstance i, void* to, size_t* size) { return (void)i, settings(to, NULL, size); }
OUT VkResult vkSetMoltenVKConfigurationMVK(VkInstance i, const void* from, size_t* size) { return (void)i, settings(NULL, from, size); }
OUT VkResult vkGetMoltenVKConfiguration2MVK(void* to, size_t* size) { return settings(to, NULL, size); }
OUT VkResult vkSetMoltenVKConfiguration2MVK(const void* from, size_t* size) { return settings(NULL, from, size); }

OUT PFN_vkVoidFunction vkGetInstanceProcAddr(VkInstance instance, const char* name) {
#define OWN(f) {#f, (PFN_vkVoidFunction)f}
  static const struct { const char* name; PFN_vkVoidFunction f; } kHere[] = {
      OWN(vkCreateInstance), OWN(vkCreateDevice), OWN(vkEnumerateInstanceExtensionProperties),
      OWN(vkEnumerateInstanceLayerProperties), OWN(vkGetInstanceProcAddr), OWN(vkCreateMacOSSurfaceMVK),
      OWN(vkCreateIOSSurfaceMVK), OWN(vkGetMoltenVKConfigurationMVK), OWN(vkSetMoltenVKConfigurationMVK),
      OWN(vkGetMoltenVKConfiguration2MVK), OWN(vkSetMoltenVKConfiguration2MVK)};
  for (size_t i = 0; name && i < sizeof kHere / sizeof *kHere; i++)
    if (!strcmp(name, kHere[i].name)) return kHere[i].f;
  return driver(instance, name);
}

// For a loader that a program carries as well.
OUT PFN_vkVoidFunction vk_icdGetInstanceProcAddr(VkInstance instance, const char* name) {
  return vkGetInstanceProcAddr(instance, name);
}
OUT PFN_vkVoidFunction vk_icdGetPhysicalDeviceProcAddr(VkInstance instance, const char* name) {
  PFN_vkVoidFunction (*ask)(VkInstance, const char*) =
      (PFN_vkVoidFunction(*)(VkInstance, const char*))driver(NULL, "vk_icdGetPhysicalDeviceProcAddr");
  return ask ? ask(instance, name) : NULL;
}
OUT VkResult vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t* version) {
  VkResult (*ask)(uint32_t*) = (VkResult(*)(uint32_t*))driver(NULL, "vk_icdNegotiateLoaderICDInterfaceVersion");
  return ask ? ask(version) : VK_ERROR_INCOMPATIBLE_DRIVER;
}
