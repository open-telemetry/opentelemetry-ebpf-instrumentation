// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// A stand-in for libnvidia-ml.so.1 with one GPU, for the tests that load the
// library the way the helper does on a host. It implements the functions that
// the helper requires and a few of the optional ones.

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

enum {
  k_success = 0,
  k_not_supported = 3,
  k_init_failure = 999,
};

int nvmlInit_v2(void) {
  const char *fail = getenv("OBI_NVML_FIXTURE_FAIL_INIT");
  return fail != NULL && fail[0] == '1' ? k_init_failure : k_success;
}

int nvmlShutdown(void) { return k_success; }

const char *nvmlErrorString(int code) {
  (void)code;
  return "fixture error";
}

int nvmlDeviceGetCount_v2(unsigned *count) {
  *count = 1;
  return k_success;
}

int nvmlDeviceGetHandleByIndex_v2(unsigned index, void **handle) {
  *handle = (void *)(uintptr_t)(index + 1);
  return k_success;
}

int nvmlDeviceGetUUID(void *handle, char *uuid, unsigned size) {
  (void)handle;
  snprintf(uuid, size, "GPU-fixture");
  return k_success;
}

int nvmlDeviceGetName(void *handle, char *name, unsigned size) {
  (void)handle;
  snprintf(name, size, "Fixture GPU");
  return k_success;
}

int nvmlDeviceGetUtilizationRates(void *handle, unsigned *rates) {
  (void)handle;
  rates[0] = 42;
  rates[1] = 17;
  return k_success;
}

// The layout of nvmlMemory_t: total, free and used bytes.
int nvmlDeviceGetMemoryInfo(void *handle, uint64_t *memory) {
  (void)handle;
  memory[0] = 4096;
  memory[1] = 3072;
  memory[2] = 1024;
  return k_success;
}

int nvmlDeviceGetPowerUsage(void *handle, unsigned *milliwatts) {
  (void)handle;
  *milliwatts = 125000;
  return k_success;
}

int nvmlDeviceGetEnforcedPowerLimit(void *handle, unsigned *milliwatts) {
  (void)handle;
  *milliwatts = 250000;
  return k_success;
}

int nvmlDeviceGetClockInfo(void *handle, int clock, unsigned *megahertz) {
  (void)handle;
  *megahertz = 1000 + (unsigned)clock;
  return k_success;
}

// A function that the library has can still report that the GPU lacks the
// value.
int nvmlDeviceGetFanSpeed(void *handle, unsigned *percent) {
  (void)handle;
  (void)percent;
  return k_not_supported;
}
