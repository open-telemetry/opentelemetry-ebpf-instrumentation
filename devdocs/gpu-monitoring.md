# GPU monitoring

OBI instruments the CUDA APIs an application uses to drive an NVIDIA GPU:
kernel launches, memory copies, allocations, stream and event operations, and
the introspection calls that reveal which device the work ran on. This is
execution telemetry about the application's GPU work.

Device telemetry such as utilization, memory, temperature, or power is a
separate, opt-in feature described under [Device metrics](#device-metrics).

## Enabling

GPU monitoring is off unless enabled through `ebpf.instrument_cuda`
(`OTEL_EBPF_INSTRUMENT_CUDA`):

| Value          | Behavior                                      |
|:---------------|:----------------------------------------------|
| `auto` (default) | Enabled when `nvidia-smi` is on the `PATH` of the OBI process. |
| `on`           | Always enabled.                               |
| `off`          | Always disabled.                              |

When enabled, `newCommonTracersGroup` in `pkg/appolly/discover/finder.go` adds
the gpuevent tracer to the common tracer set. The tracer is not required: if it
fails to load, the rest of the instrumentation still works.

## Where the code lives

| Piece                           | Location                                               |
|:--------------------------------|:-------------------------------------------------------|
| eBPF programs and maps          | `bpf/gpuevent/cuda.c`                                  |
| Event structs shared with Go    | `bpf/gpuevent/cuda.h`                                  |
| Ring buffer definition          | `bpf/gpuevent/gpu_ringbuf.h`                           |
| Go tracer (probes, decoding)    | `pkg/internal/ebpf/gpuevent/gpuevent.go`               |
| Span types and fields           | `pkg/appolly/app/request/span.go`                      |
| OTLP metric emitters            | `pkg/export/otel/metrics.go`                           |
| Prometheus metric emitters      | `pkg/export/prom/prom.go`                              |
| Schema registry                 | `schemas/obi/groups/gpu/`                              |
| Integration test                | `internal/test/integration/gpu_metrics_test.go`        |
| Device metrics integration test | `internal/test/integration/gpu_device_metrics_test.go` |

The eBPF program is derived from the `gpuevent_snoop` program in
[strobelight](https://github.com/facebookincubator/strobelight); the header of
`bpf/gpuevent/cuda.c` records the upstream revision.

## Instrumented APIs

OBI attaches uprobes to the CUDA Runtime (`libcudart.so`) and the CUDA Driver
(`libcuda.so`). Calls whose arguments need to be correlated with a result use
entry and return probes; the rest use a single entry probe.

| Library     | Probes          | Symbols |
|:------------|:----------------|:--------|
| `libcudart` | entry + return  | cudaLaunchKernel, cudaGraphLaunch, cudaMalloc, cudaFree, cudaSetDevice, cudaGetDevice, cudaGetDeviceProperties, cudaGetDeviceProperties_v2 |
| `libcudart` | entry           | cudaMemcpy, cudaMemcpyAsync, cudaMemset, cudaStreamCreate, cudaStreamCreateWithFlags, cudaStreamCreateWithPriority, cudaStreamDestroy, cudaEventRecord, cudaEventRecordWithFlags, cudaEventSynchronize, cudaStreamSynchronize, cudaDeviceSynchronize, cudaHostRegister |
| `libcuda`   | entry + return  | cuDeviceGetUuid, cuDeviceGetUuid_v2, cuDeviceGetName |
| `libcuda`   | entry           | cuLaunchKernel, cuLaunchKernelEx, cuGraphLaunch |

Code built with the per-thread default stream (`nvcc --default-stream per-thread`
or `CUDA_API_PER_THREAD_DEFAULT_STREAM`) calls renamed symbols instead:
`cudaLaunchKernel_ptsz`, `cudaGraphLaunch_ptsz`, `cudaMemcpy_ptds`,
`cudaMemcpyAsync_ptsz`, `cudaMemset_ptds`, `cudaEventRecord_ptsz`,
`cudaEventRecordWithFlags_ptsz`, `cudaStreamSynchronize_ptsz`,
`cuLaunchKernel_ptsz`, `cuLaunchKernelEx_ptsz` and `cuGraphLaunch_ptsz`. They
take the same arguments as their base symbols, so each one is attached to the
same program as its base symbol.

Return probes exist where the outcome only becomes known after the call:
`cudaMalloc` reports the allocated pointer and size, `cudaFree` confirms the
release, `cudaSetDevice` confirms which device is now current, and the
introspection calls read the buffers that the callee filled in. Driver API
launches are entry-only because deduplication against the runtime API is done
with a per-thread marker, not with a return value.

## Events and the ring buffer

The eBPF programs push fixed-size events into `gpu_events`, a 64 KB ring
buffer. `processCudaEvent` in `pkg/internal/ebpf/gpuevent/gpuevent.go` decodes
them into spans.

| Event                        | Span type                             | Metric |
|:-----------------------------|:--------------------------------------|:-------|
| `k_event_kernel_launch`      | `EventTypeGPUCudaKernelLaunch`        | `gpu.cuda.kernel.launch.calls`, `gpu.cuda.kernel.grid.size`, `gpu.cuda.kernel.block.size` |
| `k_event_graph_launch`       | `EventTypeGPUCudaGraphLaunch`         | `gpu.cuda.graph.launch.calls` |
| `k_event_malloc`             | `EventTypeGPUCudaMalloc`              | `gpu.cuda.memory.allocations` |
| `k_event_memcpy`             | `EventTypeGPUCudaMemcpy`              | `gpu.cuda.memory.copies` |
| `k_event_free`               | `EventTypeGPUCudaFree`                | `gpu.cuda.memory.free.bytes` |
| `k_event_memset`             | `EventTypeGPUCudaMemset`              | `gpu.cuda.memset.bytes` |
| `k_event_stream_create`      | `EventTypeGPUCudaStreamCreate`        | `gpu.cuda.stream.create.calls` |
| `k_event_stream_destroy`     | `EventTypeGPUCudaStreamDestroy`       | `gpu.cuda.stream.destroy.calls` |
| `k_event_event_record`       | `EventTypeGPUCudaEventRecord`         | `gpu.cuda.event.record.calls` |
| `k_event_event_synchronize`  | `EventTypeGPUCudaEventSynchronize`    | `gpu.cuda.event.synchronize.calls` |
| `k_event_stream_synchronize` | `EventTypeGPUCudaStreamSynchronize`   | `gpu.cuda.stream.synchronize.calls` |
| `k_event_device_synchronize` | `EventTypeGPUCudaDeviceSynchronize`   | `gpu.cuda.device.synchronize.calls` |
| `k_event_host_register`      | `EventTypeGPUCudaHostRegister`        | `gpu.cuda.host.register.bytes` |
| `k_event_device_info`        | —                                     | — |

`k_event_device_info` carries the device UUID and model that an introspection
call revealed. It produces no span; the Go tracer only caches the pair for
labelling later events.

## Device attribution

Spans and metrics are labelled with the device the calling thread was bound to
when that binding was observed:

| Attribute           | Meaning |
|:--------------------|:--------|
| `cuda.device.index` | Process-local device index. Present when the thread selected or queried a device through `cudaSetDevice` or `cudaGetDevice`; omitted when no binding was observed. |
| `cuda.device.uuid`  | Bare device UUID, the `uuid` column of `nvidia-smi` with its `GPU-` prefix removed. Until the process asks CUDA about the device, it is the UUID of the only GPU or MIG device that NVML lists the process on, when [device metrics](#device-metrics) are enabled. Omitted when neither source knows the device. |
| `cuda.device.model` | Device name, for example `NVIDIA H20-3e`. Omitted until observed. |

The thread-to-device binding is learned from `cudaSetDevice` and `cudaGetDevice`
and kept per host thread, because CUDA's current device is per host thread. A
failed `cudaSetDevice` does not bind the thread, and a `cudaGetDevice` query does
not change it. Identity is cached per process, and partial observations merge:
an observation that reveals only the UUID or only the name does not clear the
other part.

Because `CUDA_VISIBLE_DEVICES` remaps indices, the same index can refer to
different physical GPUs in different processes; the UUID identifies the
physical device.

A process that has a CUDA context on a single GPU runs its calls there, so
the GPU that NVML lists it on is the device of its calls. A CUDA process can
use one MIG device at most, so one that NVML lists on a MIG device gets the
UUID of that MIG device, without its `MIG-` prefix. A process that NVML lists
on several devices, or whose threads were seen on two device indexes through
`cudaSetDevice` or `cudaGetDevice`, gets no UUID from NVML, as nothing tells
which device a call ran on. The list comes from the latest reading of the
device metrics, so the calls of a new process carry no UUID until the
first reading that lists it. Until the next reading, a process that starts
using a second GPU without binding a thread to it reports the first GPU, and a
new process that reuses the PID of one that exited reports the GPU of that
one.

## Runtime and driver deduplication

`libcudart` implements the launch APIs by calling into `libcuda`, so a process
that maps both libraries would report the same launch twice. A per-thread
in-flight marker is set at the runtime entry probe and consumed by the driver
entry probes, which then report nothing. The runtime return probes clear the
marker for calls that never reach the driver.

## Byte-accurate free accounting

`cudaFree` is not told how large the freed block is, so frees are accounted
using the size recorded at allocation time. The `cudaMalloc` return probe
stores the returned pointer and size, keyed by process and device pointer. The
`cudaFree` probes look the size up and report it once the return probe confirms
the free.

## eBPF maps

Maps are pinned internal to OBI. The per-thread in-flight context maps are
regular hash maps: their matching return probes consume and delete entries
unconditionally, so a deselected or exiting target cannot leak them. The
long-lived state maps (`cuda_alloc_sizes`, `cuda_thread_device`,
`cuda_device_info`) are LRU hashes so entries for processes that exit without
cleaning up are evicted rather than growing without bound.

| Map                       | Type      | Key → value                | Entries | Purpose |
|:--------------------------|:----------|:---------------------------|--------:|:--------|
| `cuda_malloc_ctx`         | hash      | thread → malloc arguments  | 1024    | Correlate `cudaMalloc` arguments with its return value. |
| `cuda_free_ctx`           | hash      | thread → free arguments    | 1024    | Report a free only once its return code confirms it. |
| `cuda_alloc_sizes`        | LRU hash  | (process, pointer) → size  | 65536   | Size lookup for `cudaFree`. |
| `cuda_runtime_launch_ctx` | hash      | thread → marker            | 1024    | Suppress driver launches that a runtime call is proxying. |
| `cuda_thread_device`      | LRU hash  | thread → device index      | 8192    | Current device of each host thread. |
| `cuda_device_info`        | LRU hash  | (process, index) → identity | 4096   | UUID and name revealed by introspection. |
| `cuda_introspect_ctx`     | hash      | thread → context           | 1024    | Carry introspection arguments from entry to return. |
| `cuda_set_device_ctx`     | hash      | thread → context           | 1024    | Bind a thread only after `cudaSetDevice` succeeds. |

## Span fields

GPU span types reuse the generic `Span` fields instead of adding per-call data
to the span:

| Span                              | `ContentLength`          | `SubType`                  |
|:----------------------------------|:-------------------------|:---------------------------|
| kernel launch                     | grid.x × grid.y × grid.z | block.x × block.y × block.z |
| memcpy                            | bytes copied             | `cudaMemcpyKind`           |
| malloc, free, memset, host register | bytes                  | —                          |
| graph launch, stream/event/sync calls | —                    | —                          |

The spans expose these values as `gridSize`, `blockSize`, `size`, and `kind`
span attributes, built by `spanAttributes` in
`pkg/appolly/app/request/span.go`.

## Metrics

GPU metrics are `development` stability and declared in
`schemas/obi/groups/gpu/metrics.yaml`. They carry `cuda.device.index`,
`cuda.device.uuid`, and `cuda.device.model` when the device binding and identity
were observed; `gpu.cuda.memory.copies` also carries `cuda.memcpy.kind`. An em
dash in the unit column means the metric is declared without a unit, a pure
count.

| Metric                             | Instrument | Unit |
|:-----------------------------------|:-----------|:-----|
| `gpu.cuda.kernel.launch.calls`     | counter    | —    |
| `gpu.cuda.kernel.grid.size`        | histogram  | 1    |
| `gpu.cuda.kernel.block.size`       | histogram  | 1    |
| `gpu.cuda.graph.launch.calls`      | counter    | —    |
| `gpu.cuda.memory.allocations`      | counter    | By   |
| `gpu.cuda.memory.copies`           | histogram  | By   |
| `gpu.cuda.memory.free.bytes`       | counter    | By   |
| `gpu.cuda.memset.bytes`            | counter    | By   |
| `gpu.cuda.stream.create.calls`     | counter    | —    |
| `gpu.cuda.stream.destroy.calls`    | counter    | —    |
| `gpu.cuda.event.record.calls`      | counter    | —    |
| `gpu.cuda.event.synchronize.calls` | counter    | —    |
| `gpu.cuda.stream.synchronize.calls` | counter   | —    |
| `gpu.cuda.device.synchronize.calls` | counter   | —    |
| `gpu.cuda.host.register.bytes`     | counter    | By   |

The registry is checked against the emitting surface: the GPU integration test
runs weaver in enforce mode, so a metric that is emitted but not declared, or
declared but not emitted, fails the test.

The OTLP exporter emits these metrics in `pkg/export/otel/metrics.go`, and the
Prometheus exporter mirrors them in `pkg/export/prom/prom.go`, both gated by
the GPU instrumentation being enabled.

### Adding a new GPU metric

1. Add the value to the span in `pkg/appolly/app/request/span.go` (and a
   getter for it if the metric needs a new attribute value). If a new event is
   needed, add the C struct to `bpf/gpuevent/cuda.h`, the event to
   `bpf/gpuevent/cuda.c`, then regenerate the bpf2go bindings with
   `make generate` (or `make docker-generate` when not on a Linux host).
2. Declare the metric, and any new attribute, in
   `schemas/obi/groups/gpu/metrics.yaml` and
   `schemas/obi/groups/gpu/registry.yaml`.
3. Register the metric and its attributes in
   `pkg/export/attributes/metric.go` and
   `pkg/export/attributes/attr_defs.go`, adding new attribute names to
   `pkg/export/attributes/names/attrs.go`.
4. Emit it in `pkg/export/otel/metrics.go` and mirror the emitter in
   `pkg/export/prom/prom.go`.
5. Run `make generate-schema-docs` to refresh the reference docs under
   `site/docs/`.
6. If the change renames emitted telemetry, record the transformation in
   [telemetry-schema.md](telemetry-schema.md).

## Device metrics

OBI can also report the state of the GPUs of the host: utilization, memory,
power, temperature, clocks and hardware errors. The GPU and its driver compute
these numbers, so eBPF cannot observe them. OBI polls them instead, in a way
that depends on the vendor:

| Vendor | Source |
|:-------|:-------|
| NVIDIA | The NVIDIA Management Library (NVML), the source of the numbers that `nvidia-smi` shows |
| AMD    | The files that the `amdgpu` driver exposes in sysfs |
| Intel  | The files that the `i915` and `xe` drivers expose in sysfs |

### Enabling

Device metrics are off by default and can only be enabled through Config v2:

```yaml
extensions:
  obi:
    version: "2.0"
    capture:
      instrumentation:
        gpu:
          device_metrics:
            enabled: true
            interval: 30s
```

`interval` is the time between two readings of the GPUs. OBI exports the most
recent reading, and the NVIDIA utilization metrics are averages since the
previous one. With an `interval` shorter than the export interval of the
metrics, or than the scrape interval of Prometheus, some readings are never
exported, and with a longer one some are exported twice. The two are not
synchronized, so even equal intervals can skip or repeat a reading.
`driver_root` is described in
[Where OBI looks for NVML](#where-obi-looks-for-nvml). As for the
other metrics, an OpenTelemetry or Prometheus metrics exporter has to be
enabled; the GPU device metrics are the only feature that can be enabled on
its own, as they need no eBPF.

### How OBI reads NVML

NVML is a shared library, `libnvidia-ml.so.1`, that the NVIDIA driver installs
on the host. OBI is a statically linked binary and cannot load a shared
library, so the NVML code lives in a small helper program that is embedded in
the OBI binary:

1. `make compile` builds the helper in `pkg/internal/nvml/helper` into
   `pkg/internal/nvml/embedded/<architecture>`, a directory that OBI embeds
   when it is compiled. The helper is built without cgo and calls NVML through
   [purego](https://github.com/ebitengine/purego). The helper is never
   committed: an OBI compiled before `make nvml-helper-build` has no helper and
   logs that the NVIDIA metrics are unavailable when they are enabled.
2. When device metrics are enabled, OBI copies the helper to an anonymous
   in-memory file and runs it as a child process whose root directory is the
   root filesystem of the host, `/proc/1/root`. The helper needs a dynamic
   loader to load NVML, so it cannot be linked statically. OBI runs it with
   the loader that the init process of the host names, not with the one
   recorded in the helper, which is the loader of the system that built it,
   such as musl on Alpine. The helper therefore uses the loader, the C library
   and the NVIDIA library of the host, and nothing is written to the host.
3. Every `interval`, the helper prints one JSON line with the metric values of
   each GPU and of each process that uses it, already in the units of the
   metrics. The record is defined in `pkg/internal/nvml/sample`. The driver
   samples the utilization of the GPU periodically, every 200 ms on a Tesla
   T4, also when it is idle, attributes each sample to one process, and only
   keeps the samples of the last few seconds. The helper reads the new
   samples every second and sends their average over the `interval`, for the
   GPU and for each process, so the result does not depend on how the reads
   line up with the samples. A read that fails is tried again by the next one,
   so a failure only leaves samples out of the averages when it lasts until
   the helper prints a line, or longer than the driver keeps the samples.
4. OBI keeps the values of the most recent sample and reports them each time
   the metrics are collected. The series of a GPU or a process that went away
   disappear at the next sample.

If the helper exits, for example because the driver is not installed yet, OBI
drops the readings and starts it again after one minute.

The OpenTelemetry Collector receiver embeds the helper the same way, when the
OBI sources it is built from hold it. The release source archive includes the
helper of each architecture.

### Where OBI looks for NVML

The helper looks for `libnvidia-ml.so.1` in the loader search path of the host,
and then in the directories where these platforms install the driver:

| Platform | Driver root |
|:---------|:------------|
| NVIDIA GPU Operator | `/run/nvidia/driver` |
| GKE Container-Optimized OS | `/home/kubernetes/bin/nvidia` |
| GKE Ubuntu, with the driver installer of Google | `/opt/nvidia` |
| NVIDIA container runtime | `/usr/local/nvidia` |

When the driver is installed elsewhere, set `driver_root` to its directory on
the host. OBI then looks only there, in `usr/lib/<multiarch>`, `usr/lib64` and
`lib64`:

```yaml
device_metrics:
  enabled: true
  driver_root: /opt/nvidia
```

### How OBI reads the AMD and Intel GPUs

The `amdgpu`, `i915` and `xe` drivers expose their values as files under
`/sys/class/drm/card<N>`, which OBI reads every `interval`. A container sees
the sysfs of the host, so this needs no helper and no extra permission. OBI
looks for these GPUs again while it finds none, because a driver can be loaded
after OBI starts.

### Requirements

The AMD and Intel GPUs only need read access to `/sys`. The NVIDIA GPUs need:

- An NVIDIA driver with `libnvidia-ml.so.1` on a host that uses the GNU C
  library, and whose init process is dynamically linked, as systemd is.
- OBI runs as root, shares the PID namespace of the host (`hostPID: true` in
  Kubernetes), and has the `SYS_CHROOT` and `SYS_PTRACE` capabilities, which
  it needs to use the host filesystem as the root of the helper. A privileged
  container has all of them.
- On hosts that use AppArmor, the default profile of the container runtime
  stops OBI from entering the host filesystem even with these capabilities, so
  a container that is not privileged needs the `unconfined` AppArmor profile
  (`appArmorProfile: {type: Unconfined}` in Kubernetes).

### Where the code lives

| Piece                                  | Location                          |
|:---------------------------------------|:----------------------------------|
| NVML helper program                    | `pkg/internal/nvml/helper/`       |
| Record the helper sends, and launcher  | `pkg/internal/nvml/`              |
| AMD and Intel backends                 | `pkg/internal/gpuolly/sysfs/`     |
| Metrics, readings and attributes       | `pkg/internal/gpuolly/`           |
| OTLP and Prometheus metric emitters    | `pkg/export/{otel,prom}/*_gpu.go` |
| Schema registry                        | `schemas/obi/groups/gpu/`         |

### Metrics

The device metrics are `development` stability: their names and attributes can
change in any release. The metrics that the OpenTelemetry hardware semantic
conventions define are imported from them in
`schemas/obi/groups/gpu/imports.yaml`. The others are declared in
`schemas/obi/groups/gpu/metrics.yaml`. They follow the naming of the
conventions and move to the upstream definition once there is one.

| Metric                                 | Instrument    | Unit    | Extra attribute | Vendors |
|:---------------------------------------|:--------------|:--------|:----------------|:--------|
| `hw.gpu.utilization`                   | gauge         | 1       | `hw.gpu.task`: `general`, `encoder`, `decoder` | NVIDIA, AMD (`general`) |
| `hw.gpu.memory.usage`                  | updowncounter | By      | | NVIDIA, AMD |
| `hw.gpu.memory.limit`                  | updowncounter | By      | | NVIDIA, AMD |
| `hw.gpu.memory.utilization`            | gauge         | 1       | | NVIDIA, AMD |
| `hw.gpu.memory.controller.utilization` | gauge         | 1       | | NVIDIA, AMD |
| `hw.gpu.memory.reserved`               | updowncounter | By      | | NVIDIA |
| `hw.gpu.memory.remapped_rows`          | gauge         | {row}   | `error.type`: `corrected`, `uncorrected` | NVIDIA |
| `hw.gpu.memory.retired_pages`          | gauge         | {page}  | `error.type`: `corrected`, `uncorrected` | NVIDIA |
| `hw.gpu.speed`                         | gauge         | Hz      | `hw.gpu.clock_domain`: `graphics`, `sm`, `memory` | NVIDIA, AMD (`graphics`, `memory`), Intel (`graphics`) |
| `hw.gpu.clock.throttled`               | updowncounter | 1       | `hw.gpu.clock.throttle.reason` | NVIDIA |
| `hw.gpu.xid.errors`                    | counter       | {error} | `hw.gpu.xid.code` | NVIDIA |
| `hw.power`                             | gauge         | W       | | all |
| `hw.power.limit`                       | gauge         | W       | `hw.limit_type`: `max` | all |
| `hw.energy`                            | counter       | J       | | all |
| `hw.fan.speed`                         | gauge         | rpm     | | AMD, Intel |
| `hw.fan.speed_ratio`                   | gauge         | 1       | | NVIDIA |
| `hw.temperature`                       | gauge         | Cel     | `hw.sensor_location` | all |
| `hw.temperature.limit`                 | gauge         | Cel     | `hw.limit_type`: `high.degraded` (slowdown), `high.critical` (shutdown) | NVIDIA |
| `hw.errors`                            | counter       | {error} | `error.type`: `corrected`, `uncorrected`, `pcie_replay` | NVIDIA, AMD (`corrected`, `uncorrected`) |
| `hw.status`                            | updowncounter | 1       | `hw.state`: `ok`, `predicted_failure`, `failed` | NVIDIA |
| `hw.gpu.uninstrumented.memory.usage`   | updowncounter | By      | | NVIDIA |
| `hw.gpu.uninstrumented.utilization`    | gauge         | 1       | `hw.gpu.task`: `general`, `encoder`, `decoder` | NVIDIA |
| `process.gpu.memory.usage`             | updowncounter | By      | process, service and Kubernetes attributes | NVIDIA |
| `process.gpu.utilization`              | gauge         | 1       | `hw.gpu.task`: `general`, `encoder`, `decoder`; process, service and Kubernetes attributes | NVIDIA |

Notes on what the values mean:

- A value that a GPU or a driver does not report is omitted.
- `hw.energy` and `hw.errors` report the totals that the driver keeps. For
  NVIDIA, the energy and the PCIe replays count since the driver was loaded,
  and the memory errors over the lifetime of the GPU.
- A counter of a GPU that stops answering, or of a source that reports nothing
  while it restarts, keeps the total it reached. Its series stays, so a total
  that merges several GPUs does not go backwards, and an exporter that reports
  a counter as a difference does not lose its baseline. The gauges of that GPU
  are no longer reported.
- `hw.gpu.memory.controller.utilization` is the fraction of time during which
  the GPU memory was being read or written, which `nvidia-smi` shows as memory
  utilization. `hw.gpu.memory.utilization` is the
  fraction of the memory in use.
- `hw.sensor_location` is `die` and `mem` for NVIDIA, the latter only on the
  GPUs that measure their memory temperature, mostly those with HBM memory.
  For AMD and Intel it is the label that the driver gives the sensor, such as
  `edge`, `junction` and `mem` for `amdgpu`.
- `hw.power` of an Intel GPU that only reports its energy is the energy it
  consumed between two readings, divided by the time between them.
- NVML reports the fan speed as a fraction of its maximum, and the AMD and
  Intel drivers in revolutions per minute.
- `hw.gpu.xid.errors` counts the Xid errors, the error reports of the NVIDIA
  driver, since OBI started reading the GPU.
- The GPUs from Ampere on remap a memory row to replace a faulty one, and the
  older ones retire a memory page instead, which `hw.gpu.memory.remapped_rows`
  and `hw.gpu.memory.retired_pages` count.
- `hw.status` reports `1` for the state the GPU is in and `0` for the others. A
  GPU is `predicted_failure` while a memory row remapping or a page retirement
  waits for the GPU to be reset, and `failed` when it ran out of spare rows.
  A GPU that the driver stopped answering for reports no state at all, rather
  than a healthy one that nothing confirms. This includes a GPU older than
  Ampere, which does not remap rows, when it answers nothing else, and a GPU
  in MIG mode, whose remapped rows NVML does not report.
- `hw.gpu.clock.throttled` reports `1` for each reason that currently limits
  the clocks of the GPU and `0` for the others.
- `process.gpu.utilization` is the average utilization of the process since
  the previous reading, also for a process that released its GPU context in
  the meantime and is still running. For NVIDIA, `hw.gpu.utilization` and
  `hw.gpu.memory.controller.utilization` are averages over the same samples.
  The first reading after the helper starts covers the samples that the
  driver kept from before. Without a new sample since the previous reading,
  such as with an `interval` shorter than the sample period of the driver,
  `process.gpu.utilization` is omitted and the GPU reports its current
  utilization. The other utilization metrics are what the GPU reports when it
  is read.
- `hw.gpu.uninstrumented.utilization` and `hw.gpu.uninstrumented.memory.usage`
  add up `process.gpu.utilization` and `process.gpu.memory.usage` over the
  processes that NVML lists on the GPU and that the process metrics leave out:
  those that OBI does not instrument, those of a service whose metrics are not
  exported, and those that exited before the reading. They are `0` when the
  process metrics cover every process, and omitted when NVML reports the
  metric for no process.

Every metric carries `hw.id` and `hw.name`. For NVIDIA, `hw.id` is the NVML
identifier of the GPU, such as `GPU-4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10`. It
is the `uuid` column of `nvidia-smi` and the identifier DCGM uses; the
`cuda.device.uuid` attribute of the CUDA metrics is the same value without the
`GPU-` prefix. The identifier of a MIG device starts with `MIG-` instead. For
AMD it is the `unique_id` that the driver reports, and for Intel, or when the
AMD driver reports none, the PCI address of the GPU.
`hw.name` is the product name of the GPU, or its vendor and PCI ID when the
driver reports no name.

The `hw.gpu.*` and `process.gpu.*` metrics also carry `hw.vendor`
(`nvidia`, `amd` or `intel`), and optionally `hw.model` and
`hw.driver_version`. Those of a MIG device carry `hw.parent`, the `hw.id` of
its GPU; the other devices omit it. The metrics that the semantic conventions
define for any hardware component (`hw.power`, `hw.energy`, `hw.errors`, `hw.status`), and
`hw.power.limit`, carry `hw.type="gpu"` instead.

The process metrics are reported for the processes that OBI instruments and
exports application metrics for. They carry `process.pid`,
`process.executable.name`, `service.name` and `service.namespace`, and
optionally `service.instance.id`. In Kubernetes they also carry the same
Kubernetes attributes as the application metrics, such as the namespace, pod,
container and owner of the process, which makes it possible to tell how much
of a shared GPU each pod uses. The other processes are only reported added
up, per GPU, in the `hw.gpu.uninstrumented.*` metrics.

The OpenTelemetry resource of the GPU metrics carries `host.id` and, in
Kubernetes, `k8s.cluster.name` and `k8s.node.name`. The pods of a node share
its GPUs, so the device metrics carry no namespace, pod or service; the process
metrics do. A resource selection, `enrich.attributes.select.resource`, can
remove the Kubernetes attributes, but not `host.id`. The Prometheus exporter
adds none of these: the scrape configuration labels the series with their
target, and with the cluster if it sets one.

The attributes of every metric can be changed through
`capture.attributes.select`. When a selection removes the attribute that tells
two readings apart, OBI reports them as one series: it adds up counters and
up-down counters, and keeps the highest value of gauges.

### Limitations

- The GPU usage of a process is only reported for NVIDIA GPUs.
- NVML does not report utilization per process, or the samples of the driver
  it is averaged over, on every GPU. Where it does not,
  `process.gpu.utilization` is omitted.
- OBI stops reporting a process once it exits, so the GPU utilization of a
  process that exits between two readings is not reported for the time since
  the previous one. It is added to the `hw.gpu.uninstrumented.*` metrics
  instead.
- The NVIDIA GPUs are listed when the helper starts. A GPU added later is
  reported after the helper restarts. A listed GPU that cannot be opened,
  such as one that fell off the bus, is logged and tried again at every
  reading, while the other GPUs are reported. An AMD or Intel GPU added after OBI
  found another one is not reported until OBI restarts.
- An OpenTelemetry Collector receiver built from OBI sources that do not hold
  the helper reports no NVIDIA metrics.

#### Shared GPUs

OBI reports the devices the drivers expose and attributes the work it sees to
the processes it instruments. It does not know how a GPU was divided among
workloads, so no way of sharing a GPU is reported as such.

- **MIG.** OBI reports each MIG device of a GPU in MIG mode as a device of its
  own, with `hw.parent` set to the GPU. A MIG device reports its memory, the
  memory of its processes, and the Xid errors that NVML attributes to it. The
  processes are reported on the MIG devices they run on, not on the GPU. The
  power, temperature, clocks and other error counters belong to the whole GPU
  and are reported on it, with its memory, which includes that of its MIG
  devices: a sum of the memory over all the devices of a host counts the
  memory of the MIG devices twice. The MIG devices of one GPU instance share
  its memory, so each of them reports all of it. NVML reports no utilization
  while MIG is enabled, neither for the GPU, nor for its MIG devices, nor per
  process, and it does not report the remapped rows of the GPU, so no
  utilization, remapped rows or `hw.status` is reported.
- **Time-slicing.** The processes that share a time-sliced GPU are still
  reported one by one, but the device metrics belong to the whole GPU and
  cannot be divided among them, and nothing says how many replicas the device
  was advertised as, or which share a pod was promised.
- **MPS.** The MPS server owns the CUDA context and runs the work of its
  clients, so NVML attributes the memory and the utilization to
  `nvidia-cuda-mps-server` rather than to the client processes. OBI does not
  instrument that server and does not use the MPS-specific NVML queries, so
  the usage of the clients is missing.
- **vGPU.** A guest sees whatever the hypervisor exposes, usually fewer
  metrics than the physical GPU reports, and OBI does not use the host-side
  vGPU queries that attribute usage to each guest.
- **Fractional schedulers**, such as KAI Scheduler and HAMi. The fraction a
  pod was given lives in the scheduler and in the annotations it writes, which
  OBI does not read, so the usage of a process has nothing to be compared
  against.
- **Kubernetes allocations.** OBI does not report the GPU requests and limits
  of a container (`nvidia.com/gpu`, `amd.com/gpu`, `gpu.intel.com/i915`), nor
  the resource claims of dynamic resource allocation, so usage cannot be
  compared with what was allocated.
- **AMD and Intel partitioning.** Compute and memory partitions, such as the
  SPX, CPX and NPS modes of AMD, and SR-IOV virtual functions are reported as
  the devices the driver exposes, without saying which partition or function a
  device is.

## Testing without a GPU

`TestGPUCudaMetrics` in `internal/test/integration/gpu_metrics_test.go` runs
the whole pipeline without NVIDIA hardware. The test builds fake `libcudart.so`
and `libcuda.so.1` libraries from the stub sources in
`internal/test/integration/components/gpu-cuda-tester/`, and
`docker-compose-gpu.yml` forces `OTEL_EBPF_INSTRUMENT_CUDA=on` so the gpuevent
tracer loads.

The device metrics are tested without a GPU too. The tests in
`pkg/internal/gpuolly/sysfs` read the AMD and Intel files from a sysfs tree in
a temporary directory. The tests in `pkg/internal/nvml/helper` run the helper
code against an NVML library whose functions are Go functions, and
`fixture_linux_test.go` loads a real shared library, built from
`testdata/nvml.c`, the way the helper does on a host. The second GPU of that
library is in MIG mode, with one MIG device.

`TestGPUDeviceMetrics` in `internal/test/integration/gpu_device_metrics_test.go`
runs the device metrics through the whole pipeline and weaver.
`docker-compose-gpu-devices.yml` runs OBI in the PID namespace of the CUDA
target, whose image holds the same `testdata/nvml.c` library under
`/nvml-fixture`. The NVML helper runs against the filesystem of PID 1, so it
loads that library, which reports the target as the process using the GPU.
`hw.fan.speed`, which only the AMD and Intel drivers report, comes from a fake
`amdgpu` card that compose mounts at `/sys/class/drm`. The suite relies on the
agent reading the target filesystem through `/proc/1/root` (`hostRoot` in
`pkg/internal/gpuolly/agent/agent.go`), so a change to that path must change the
suite too. A new metric must also be reported by the fixture library, or the
weaver coverage check reports it as never observed.
