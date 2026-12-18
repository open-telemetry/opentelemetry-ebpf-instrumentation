// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// A stand-in for libnvidia-ml.so.1 with one GPU, for the tests that load the
// library the way the helper does on a host. It implements the functions that
// the helper requires and enough of the optional ones that the helper reports
// every GPU device and process metric.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

enum {
  k_success = 0,
  k_not_supported = 3,
  k_insufficient_size = 7,
  k_timeout = 10,
  k_init_failure = 999,
};

enum {
  k_temperature_threshold_shutdown = 0,
  k_memory_error_corrected = 0,
  k_clocks_event_sw_power_cap = 0x4,
  k_event_type_xid_critical_error = 0x8,
  k_xid_mmu_fault = 31,
  k_sampling_gpu_utilization = 1,
  k_sampling_memory_utilization = 2,
  k_value_type_unsigned_int = 1,
};

// The utilizations of the samples of the driver, unlike the current ones. The
// GPU is at least as busy as the one process that uses it.
enum {
  k_sampled_gpu_utilization = 70,
  k_sampled_memory_controller_utilization = 20,
};

// Each read of the samples of the driver returns one, taken a second after
// the timestamp that the helper passes, in microseconds like those of NVML.
static const unsigned long long k_sample_period_us = 1000000;

// The process that the fixture reports as running on the GPU. The integration
// test shares the PID namespace of the target, where the target is PID 1.
static const unsigned k_gpu_process_pid = 1;

// The layouts of nvmlMemory_v2_t, nvmlProcessInfo_t,
// nvmlProcessUtilizationSample_t, nvmlSample_t and nvmlEventData_t.
struct memory_v2 {
  unsigned version;
  unsigned long long total;
  unsigned long long reserved;
  unsigned long long free;
  unsigned long long used;
};

struct process_info {
  unsigned pid;
  unsigned long long used_gpu_memory;
  unsigned gpu_instance_id;
  unsigned compute_instance_id;
};

struct process_utilization {
  unsigned pid;
  unsigned long long timestamp;
  unsigned sm_util;
  unsigned mem_util;
  unsigned enc_util;
  unsigned dec_util;
};

struct sample {
  unsigned long long timestamp;
  union {
    unsigned unsigned_int;
    unsigned long long unsigned_long_long;
  } value;
};

struct event_data {
  void *device;
  unsigned long long event_type;
  unsigned long long event_data;
  unsigned gpu_instance_id;
  unsigned compute_instance_id;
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

static void *device_handle(unsigned index) {
  return (void *)(uintptr_t)(index + 1);
}

int nvmlDeviceGetHandleByIndex_v2(unsigned index, void **handle) {
  *handle = device_handle(index);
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

// A function that the library has can still report that the GPU lacks the
// value.
int nvmlDeviceGetDecoderUtilization(void *handle, unsigned *utilization,
                                    unsigned *sampling_period) {
  (void)handle;
  (void)utilization;
  (void)sampling_period;
  return k_not_supported;
}

// The older call counts the reserved memory as used.
int nvmlDeviceGetMemoryInfo(void *handle, uint64_t *memory) {
  (void)handle;
  memory[0] = 4096;
  memory[1] = 2560;
  memory[2] = 1536;
  return k_success;
}

int nvmlDeviceGetMemoryInfo_v2(void *handle, struct memory_v2 *memory) {
  (void)handle;
  memory->total = 4096;
  memory->reserved = 512;
  memory->free = 2560;
  memory->used = 1024;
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

int nvmlDeviceGetTotalEnergyConsumption(void *handle,
                                        unsigned long long *millijoules) {
  (void)handle;
  *millijoules = 5000000;
  return k_success;
}

int nvmlDeviceGetFanSpeed(void *handle, unsigned *percent) {
  (void)handle;
  *percent = 30;
  return k_success;
}

int nvmlDeviceGetTemperature(void *handle, int sensor, unsigned *celsius) {
  (void)handle;
  (void)sensor;
  *celsius = 55;
  return k_success;
}

int nvmlDeviceGetTemperatureThreshold(void *handle, int threshold,
                                      unsigned *celsius) {
  (void)handle;
  *celsius = threshold == k_temperature_threshold_shutdown ? 95 : 90;
  return k_success;
}

int nvmlDeviceGetClockInfo(void *handle, int clock, unsigned *megahertz) {
  (void)handle;
  *megahertz = 1000 + (unsigned)clock;
  return k_success;
}

int nvmlDeviceGetCurrentClocksEventReasons(void *handle,
                                           unsigned long long *reasons) {
  (void)handle;
  *reasons = k_clocks_event_sw_power_cap;
  return k_success;
}

int nvmlDeviceGetTotalEccErrors(void *handle, int error_type, int counter_type,
                                unsigned long long *count) {
  (void)handle;
  (void)counter_type;
  *count = error_type == k_memory_error_corrected ? 3 : 0;
  return k_success;
}

int nvmlDeviceGetRemappedRows(void *handle, unsigned *corrected,
                              unsigned *uncorrected, unsigned *pending,
                              unsigned *failed) {
  (void)handle;
  *corrected = 1;
  *uncorrected = 0;
  *pending = 0;
  *failed = 0;
  return k_success;
}

// Reports the size that is missing when infos is too small, as NVML does.
int nvmlDeviceGetComputeRunningProcesses_v3(void *handle, unsigned *count,
                                            struct process_info *infos) {
  (void)handle;
  if (infos == NULL || *count < 1) {
    *count = 1;
    return k_insufficient_size;
  }

  infos[0] = (struct process_info){
      .pid = k_gpu_process_pid,
      .used_gpu_memory = 256,
  };
  *count = 1;
  return k_success;
}

int nvmlDeviceGetProcessUtilization(void *handle,
                                    struct process_utilization *samples,
                                    unsigned *count, unsigned long long since) {
  (void)handle;
  if (samples == NULL || *count < 1) {
    *count = 1;
    return k_insufficient_size;
  }

  samples[0] = (struct process_utilization){
      .pid = k_gpu_process_pid,
      .timestamp = since + 1,
      .sm_util = 60,
  };
  *count = 1;
  return k_success;
}

int nvmlDeviceGetSamples(void *handle, int type, unsigned long long since,
                         unsigned *value_type, unsigned *count,
                         struct sample *samples) {
  unsigned value;

  (void)handle;
  switch (type) {
  case k_sampling_gpu_utilization:
    value = k_sampled_gpu_utilization;
    break;
  case k_sampling_memory_utilization:
    value = k_sampled_memory_controller_utilization;
    break;
  default:
    return k_not_supported;
  }

  *value_type = k_value_type_unsigned_int;
  if (samples == NULL || *count < 1) {
    *count = 1;
    return samples == NULL ? k_success : k_insufficient_size;
  }

  samples[0] = (struct sample){
      .timestamp = since + k_sample_period_us,
      .value.unsigned_int = value,
  };
  *count = 1;
  return k_success;
}

int nvmlEventSetCreate(uintptr_t *set) {
  *set = 1;
  return k_success;
}

int nvmlDeviceRegisterEvents(void *handle, unsigned long long event_types,
                             uintptr_t set) {
  (void)handle;
  (void)event_types;
  (void)set;
  return k_success;
}

// Reports one Xid error on the GPU, and then that no event came.
int nvmlEventSetWait_v2(uintptr_t set, struct event_data *data,
                        unsigned timeout_millis) {
  static bool reported_xid = false;

  (void)set;
  (void)timeout_millis;
  if (reported_xid) {
    return k_timeout;
  }

  reported_xid = true;
  *data = (struct event_data){
      .device = device_handle(0),
      .event_type = k_event_type_xid_critical_error,
      .event_data = k_xid_mmu_fault,
  };
  return k_success;
}
