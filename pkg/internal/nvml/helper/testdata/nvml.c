// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// A stand-in for libnvidia-ml.so.1, for the tests that load the library the
// way the helper does on a host. It implements the functions that the helper
// requires and enough of the optional ones that the helper reports every GPU
// device and process metric. Its first GPU reports them all, and its second
// one is in MIG mode with one MIG device.

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

enum {
  k_success = 0,
  k_not_supported = 3,
  k_not_found = 6,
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
  k_xid_compute_instance_fault = 43,
  k_mig_mode_enable = 1,
  k_sampling_gpu_utilization = 1,
  k_sampling_memory_utilization = 2,
  k_value_type_unsigned_int = 1,
  k_value_type_unsigned_long_long = 3,
  k_field_retired_sbe = 29,
  k_field_retired_dbe = 30,
  k_field_retired_pending = 31,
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

// The process that the fixture reports as running on the GPU and on the MIG
// device. The integration test shares the PID namespace of the target, where
// the target is PID 1.
static const unsigned k_gpu_process_pid = 1;

enum {
  k_device_count = 2,
  k_mig_parent_index = 1,
  k_mig_gpu_instance_id = 1,
  k_mig_compute_instance_id = 0,
};

// The layouts of nvmlMemory_v2_t, nvmlProcessInfo_t,
// nvmlProcessUtilizationSample_t, nvmlSample_t, nvmlEventData_t and
// nvmlFieldValue_t.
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

struct field_value {
  unsigned field_id;
  unsigned scope_id;
  long long timestamp;
  long long latency_usec;
  unsigned value_type;
  int nvml_return;
  unsigned long long value;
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
  *count = k_device_count;
  return k_success;
}

static void *device_handle(unsigned index) {
  return (void *)(uintptr_t)(index + 1);
}

static void *const k_mig_device_handle = (void *)(uintptr_t)0x101;

static bool is_mig_parent(const void *handle) {
  return handle == device_handle(k_mig_parent_index);
}

int nvmlDeviceGetHandleByIndex_v2(unsigned index, void **handle) {
  *handle = device_handle(index);
  return k_success;
}

int nvmlDeviceGetUUID(void *handle, char *uuid, unsigned size) {
  const char *id = "GPU-fixture";
  if (is_mig_parent(handle)) {
    id = "GPU-fixture-mig";
  } else if (handle == k_mig_device_handle) {
    id = "MIG-fixture";
  }
  snprintf(uuid, size, "%s", id);
  return k_success;
}

int nvmlDeviceGetName(void *handle, char *name, unsigned size) {
  snprintf(name, size, "%s",
           handle == k_mig_device_handle ? "Fixture GPU MIG 1g.10gb"
                                         : "Fixture GPU");
  return k_success;
}

int nvmlDeviceGetMigMode(void *handle, unsigned *current, unsigned *pending) {
  *current = is_mig_parent(handle) ? k_mig_mode_enable : 0;
  *pending = *current;
  return k_success;
}

int nvmlDeviceGetMaxMigDeviceCount(void *handle, unsigned *count) {
  *count = is_mig_parent(handle) ? 2 : 0;
  return k_success;
}

// The second index has no MIG device.
int nvmlDeviceGetMigDeviceHandleByIndex(void *handle, unsigned index,
                                        void **mig_device) {
  if (!is_mig_parent(handle) || index != 0) {
    return k_not_found;
  }

  *mig_device = k_mig_device_handle;
  return k_success;
}

int nvmlDeviceGetGpuInstanceId(void *mig_device, unsigned *id) {
  (void)mig_device;
  *id = k_mig_gpu_instance_id;
  return k_success;
}

int nvmlDeviceGetComputeInstanceId(void *mig_device, unsigned *id) {
  (void)mig_device;
  *id = k_mig_compute_instance_id;
  return k_success;
}

// NVML reports no utilization in MIG mode.
int nvmlDeviceGetUtilizationRates(void *handle, unsigned *rates) {
  if (is_mig_parent(handle)) {
    return k_not_supported;
  }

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
  if (handle == k_mig_device_handle) {
    memory->total = 1024;
    memory->reserved = 0;
    memory->free = 896;
    memory->used = 128;
    return k_success;
  }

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

// NVML does not report the remapped rows in MIG mode.
int nvmlDeviceGetRemappedRows(void *handle, unsigned *corrected,
                              unsigned *uncorrected, unsigned *pending,
                              unsigned *failed) {
  if (is_mig_parent(handle)) {
    return k_not_supported;
  }

  *corrected = 1;
  *uncorrected = 0;
  *pending = 0;
  *failed = 0;
  return k_success;
}

// Reports the retired memory pages, and that the GPU lacks the other fields.
int nvmlDeviceGetFieldValues(void *handle, int count,
                             struct field_value *values) {
  (void)handle;
  for (int i = 0; i < count; i++) {
    struct field_value *const field = &values[i];

    field->value_type = k_value_type_unsigned_long_long;
    field->nvml_return = k_success;
    switch (field->field_id) {
    case k_field_retired_sbe:
      field->value = 2;
      break;
    case k_field_retired_dbe:
    case k_field_retired_pending:
      field->value = 0;
      break;
    default:
      field->nvml_return = k_not_supported;
    }
  }
  return k_success;
}

// Reports the size that is missing when infos is too small, as NVML does.
int nvmlDeviceGetComputeRunningProcesses_v3(void *handle, unsigned *count,
                                            struct process_info *infos) {
  if (is_mig_parent(handle)) {
    *count = 0;
    return k_success;
  }

  if (infos == NULL || *count < 1) {
    *count = 1;
    return k_insufficient_size;
  }

  infos[0] = (struct process_info){
      .pid = k_gpu_process_pid,
      .used_gpu_memory = handle == k_mig_device_handle ? 128 : 256,
  };
  *count = 1;
  return k_success;
}

int nvmlDeviceGetProcessUtilization(void *handle,
                                    struct process_utilization *samples,
                                    unsigned *count, unsigned long long since) {
  if (is_mig_parent(handle)) {
    return k_not_supported;
  }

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

  if (is_mig_parent(handle)) {
    return k_not_supported;
  }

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

// Reports one Xid error on the first GPU and one on the MIG device, and then
// that no event came. NVML gives the events that no instance caused the
// instance IDs UINT32_MAX.
int nvmlEventSetWait_v2(uintptr_t set, struct event_data *data,
                        unsigned timeout_millis) {
  static unsigned next_event = 0;

  (void)set;
  (void)timeout_millis;
  switch (next_event++) {
  case 0:
    *data = (struct event_data){
        .device = device_handle(0),
        .event_type = k_event_type_xid_critical_error,
        .event_data = k_xid_mmu_fault,
        .gpu_instance_id = UINT32_MAX,
        .compute_instance_id = UINT32_MAX,
    };
    return k_success;
  case 1:
    *data = (struct event_data){
        .device = device_handle(k_mig_parent_index),
        .event_type = k_event_type_xid_critical_error,
        .event_data = k_xid_compute_instance_fault,
        .gpu_instance_id = k_mig_gpu_instance_id,
        .compute_instance_id = k_mig_compute_instance_id,
    };
    return k_success;
  default:
    return k_timeout;
  }
}
