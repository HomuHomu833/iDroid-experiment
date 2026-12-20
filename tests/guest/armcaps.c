// SPDX-License-Identifier: GPL-3.0-or-later

// The CPU feature sysctls as XNU bsd/kern/kern_mib.c gives them: hw.optional.arm.caps, a
// 12-byte bitmap of CAP_BIT_* bits (osfmk/arm/cpu_capabilities_public.h), and one
// hw.optional.arm.<name> (and the legacy hw.optional.<name>) per bit, which must agree with
// it. dyld picks function variants from arm.caps, and gives up on all of them without it.
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>

static int bad;
static void check(const char* what, int ok) {
  printf("%-60s %s\n", what, ok ? "ok" : "FAIL");
  bad += !ok;
}

static const struct { const char* name; int bit; } kFlags[] = {
  {"hw.optional.arm.FEAT_FlagM", 0},
  {"hw.optional.arm.FEAT_FlagM2", 1},
  {"hw.optional.arm.FEAT_FHM", 2},
  {"hw.optional.arm.FEAT_DotProd", 3},
  {"hw.optional.arm.FEAT_SHA3", 4},
  {"hw.optional.arm.FEAT_RDM", 5},
  {"hw.optional.arm.FEAT_LSE", 6},
  {"hw.optional.arm.FEAT_SHA256", 7},
  {"hw.optional.arm.FEAT_SHA512", 8},
  {"hw.optional.arm.FEAT_SHA1", 9},
  {"hw.optional.arm.FEAT_AES", 10},
  {"hw.optional.arm.FEAT_PMULL", 11},
  {"hw.optional.arm.FEAT_SPECRES", 12},
  {"hw.optional.arm.FEAT_SB", 13},
  {"hw.optional.arm.FEAT_FRINTTS", 14},
  {"hw.optional.arm.FEAT_LRCPC", 15},
  {"hw.optional.arm.FEAT_LRCPC2", 16},
  {"hw.optional.arm.FEAT_FCMA", 17},
  {"hw.optional.arm.FEAT_JSCVT", 18},
  {"hw.optional.arm.FEAT_PAuth", 19},
  {"hw.optional.arm.FEAT_PAuth2", 20},
  {"hw.optional.arm.FEAT_FPAC", 21},
  {"hw.optional.arm.FEAT_DPB", 22},
  {"hw.optional.arm.FEAT_DPB2", 23},
  {"hw.optional.arm.FEAT_BF16", 24},
  {"hw.optional.arm.FEAT_I8MM", 25},
  {"hw.optional.arm.FEAT_WFxT", 26},
  {"hw.optional.arm.FEAT_RPRES", 27},
  {"hw.optional.arm.FEAT_ECV", 28},
  {"hw.optional.arm.FEAT_AFP", 29},
  {"hw.optional.arm.FEAT_LSE2", 30},
  {"hw.optional.arm.FEAT_CSV2", 31},
  {"hw.optional.arm.FEAT_CSV3", 32},
  {"hw.optional.arm.FEAT_DIT", 33},
  {"hw.optional.arm.FEAT_FP16", 34},
  {"hw.optional.arm.FEAT_SSBS", 35},
  {"hw.optional.arm.FEAT_BTI", 36},
  {"hw.optional.arm.FEAT_SME", 40},
  {"hw.optional.arm.FEAT_SME2", 41},
  {"hw.optional.arm.FEAT_SME_F64F64", 42},
  {"hw.optional.arm.FEAT_SME_I16I64", 43},
  {"hw.optional.arm.FEAT_SME2p1", 44},
  {"hw.optional.arm.FEAT_SME_F16F16", 45},
  {"hw.optional.arm.FEAT_SME_B16B16", 46},
  {"hw.optional.arm.AdvSIMD", 49},
  {"hw.optional.arm.AdvSIMD_HPFPCvt", 50},
  {"hw.optional.arm.FEAT_CRC32", 51},
  {"hw.optional.arm.SME_F32F32", 52},
  {"hw.optional.arm.SME_BI32I32", 53},
  {"hw.optional.arm.SME_B16F32", 54},
  {"hw.optional.arm.SME_F16F32", 55},
  {"hw.optional.arm.SME_I8I32", 56},
  {"hw.optional.arm.SME_I16I32", 57},
  {"hw.optional.arm.FEAT_PACIMP", 58},
  {"hw.optional.arm.FEAT_MTE", 60},
  {"hw.optional.arm.FEAT_MTE2", 61},
  {"hw.optional.arm.FEAT_MTE3", 62},
  {"hw.optional.arm.FEAT_MTE4", 63},
  {"hw.optional.arm.FEAT_HBC", 64},
  {"hw.optional.arm.FEAT_EBF16", 65},
  {"hw.optional.arm.FEAT_SPECRES2", 66},
  {"hw.optional.arm.FEAT_CSSC", 67},
  {"hw.optional.arm.FEAT_FPACCOMBINE", 68},
  {"hw.optional.arm.FEAT_MTE_ASYNC", 69},
  {"hw.optional.arm.FEAT_MTE_CANONICAL_TAGS", 70},
  {"hw.optional.arm.FEAT_MTE_STORE_ONLY", 71},
  {"hw.optional.arm.FEAT_MTE_NO_ADDRESS_TAGS", 72},
  {"hw.optional.arm.FP_SyncExceptions", 73},
  {"hw.optional.arm.FEAT_SVE_B16B16", 91},
  {"hw.optional.neon", 49},
  {"hw.optional.neon_hpfp", 50},
  {"hw.optional.neon_fp16", 34},
  {"hw.optional.armv8_crc32", 51},
  {"hw.optional.armv8_gpi", 58},
  {"hw.optional.armv8_1_atomics", 6},
  {"hw.optional.armv8_2_fhm", 2},
  {"hw.optional.armv8_2_sha512", 8},
  {"hw.optional.armv8_2_sha3", 4},
  {"hw.optional.armv8_3_compnum", 17}
};

int main(void) {
  uint8_t caps[16] = {0};
  size_t size = sizeof caps;
  check("hw.optional.arm.caps answers", sysctlbyname("hw.optional.arm.caps", caps, &size, NULL, 0) == 0);
  check("hw.optional.arm.caps is 12 bytes (92 bits)", size == 12);
  size = 0;
  check("its size alone", sysctlbyname("hw.optional.arm.caps", NULL, &size, NULL, 0) == 0 && size == 12);
  check("AdvSIMD is set", (caps[49 >> 3] >> (49 & 7)) & 1);
  int agree = 1;
  for (size_t i = 0; i < sizeof kFlags / sizeof kFlags[0]; ++i) {
    int v = -1;
    size_t n = sizeof v;
    if (sysctlbyname(kFlags[i].name, &v, &n, NULL, 0) != 0 || n != 4) {
      printf("  %s: missing (errno %d)\n", kFlags[i].name, errno);
      agree = 0;
      continue;
    }
    const int bit = (caps[kFlags[i].bit >> 3] >> (kFlags[i].bit & 7)) & 1;
    if (v != bit) {
      printf("  %s = %d, arm.caps bit %d = %d\n", kFlags[i].name, v, kFlags[i].bit, bit);
      agree = 0;
    }
  }
  check("every hw.optional.arm.* and legacy name agrees with arm.caps", agree);
  int fp = 0;
  size = sizeof fp;
  check("hw.optional.floatingpoint is 1", sysctlbyname("hw.optional.floatingpoint", &fp, &size, NULL, 0) == 0 &&
                                              size == 4 && fp == 1);
  puts(bad ? "FAILED" : "done");
  return bad != 0;
}
