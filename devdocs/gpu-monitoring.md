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
| `cuda.device.uuid`  | Bare device UUID, the `uuid` column of `nvidia-smi` with its `GPU-` prefix removed. Omitted until the process asked CUDA about the device. |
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

### How OBI reads the Kubernetes allocations

The kubelet knows which containers hold the GPUs of its node. OBI asks it every
`interval` through the
[pod resources API](https://kubernetes.io/docs/concepts/extend-kubernetes/compute-storage-net/device-plugins/#monitoring-device-plugin-resources),
which the kubelet serves on `/var/lib/kubelet/pod-resources/kubelet.sock`. OBI
reaches that socket through the filesystem of the host, `/proc/1/root`, so it
needs no volume. Without a socket there is nothing to report.

Kubernetes does not allow the request of a GPU to differ from its limit, and
starts a container only once it holds the GPUs it requests. For a running
container, the allocation is therefore what the pod specification requests.
The names of the container, the pod and the namespace come from the kubelet, and
the other Kubernetes attributes from the Kubernetes API, as those of the
application metrics do. OBI only starts to watch that API for the allocations
once a container of the node holds a GPU.

OBI reports the allocations with the `hw.id` that the other metrics of the same
GPU carry, so they can be joined. How it finds the GPU depends on who offers the
device:

| Offered by                               | How OBI finds the GPU |
|:-----------------------------------------|:----------------------|
| NVIDIA device plugin (`nvidia.com/*`)    | The device is named after the NVML identifier. |
| AMD device plugin (`amd.com/*`)          | The device is named after the PCI address, which OBI looks for among the GPUs it reads from sysfs. |
| Intel device plugin (`gpu.intel.com/i915`, `gpu.intel.com/xe`) | The device is named after the DRM card, which OBI looks for among the GPUs it reads from sysfs. |
| Dynamic resource allocation, DRA (`gpu.nvidia.com`, `gpu.amd.com` and `gpu.intel.com` drivers) | The driver publishes the NVML identifier, or the PCI address for AMD, Intel and VFIO devices, in a `ResourceSlice`. |

A GPU that is offered as several devices, as time-slicing and `shared-dev-num`
do, counts once for each of them.

The kubelet only knows the names of the devices that a container claimed through
DRA, so OBI also needs the `ResourceSlice` objects of its node. It gets them from
the [k8s-cache service](k8s-cache.md#devices-of-the-nodes) when OBI is configured
to use it, so only that service watches them in the Kubernetes API. Otherwise
OBI watches the API itself, like it does for the pods. In both cases it starts
once it finds a GPU on the node, whether the cluster uses DRA or not: without a
claim, OBI only logs a failure at debug level.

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

The Kubernetes allocations need the same access to the filesystem of the host
for the GPUs of every vendor, and Kubernetes 1.23 or later.

The GPUs that are allocated through DRA also need Kubernetes 1.34 or later, the
Kubernetes metadata of OBI to be enabled, and this rule in the cluster role of
the k8s-cache service, or of OBI if it does not use that service:

```yaml
- apiGroups: ["resource.k8s.io"]
  resources: ["resourceslices"]
  verbs: ["list", "watch"]
```

Without it, or with a k8s-cache service that is older than this feature, OBI logs
a warning when a container holds such a GPU, and reports the other allocations.
In both cases, OBI itself needs its usual permission to list pods and nodes, to
find the name of its node.

### Where the code lives

| Piece                                  | Location                          |
|:---------------------------------------|:----------------------------------|
| NVML helper program                    | `pkg/internal/nvml/helper/`       |
| Record the helper sends, and launcher  | `pkg/internal/nvml/`              |
| AMD and Intel backends                 | `pkg/internal/gpuolly/sysfs/`     |
| Kubernetes allocations                 | `pkg/internal/gpuolly/kubelet/`, `pkg/internal/gpuolly/dra/` |
| Devices of the `ResourceSlice` objects | `pkg/internal/kube/resourceslices/`, `pkg/kube/node_devices.go` |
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
| `process.gpu.memory.usage`             | updowncounter | By      | process, service and Kubernetes attributes | NVIDIA |
| `process.gpu.utilization`              | gauge         | 1       | `hw.gpu.task`: `general`, `encoder`, `decoder`; process, service and Kubernetes attributes | NVIDIA |
| `k8s.container.gpu.allocated`          | updowncounter | {device} | Kubernetes attributes | NVIDIA, AMD, Intel |
| `k8s.node.gpu.allocatable`             | updowncounter | {device} | | NVIDIA, AMD, Intel |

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
- `hw.status` reports `1` for the state the GPU is in and `0` for the others. A
  GPU is `predicted_failure` while a memory row remapping is pending, and
  `failed` when it ran out of spare rows. A GPU that the driver stopped
  answering for reports no state at all, rather than a healthy one that
  nothing confirms. This includes a GPU older than Ampere, which does not
  remap rows, when it answers nothing else.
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
- `k8s.container.gpu.allocated` and `k8s.node.gpu.allocatable` count the devices
  that Kubernetes schedules, not physical GPUs. A GPU with a
  `k8s.node.gpu.allocatable` above `1` is shared or partitioned. Without
  partitions, the number of different `hw.id` is the number of GPUs.
- `k8s.node.gpu.allocatable` leaves out the devices that the device plugin
  reports as unhealthy, or that a DRA driver taints. `k8s.container.gpu.allocated`
  keeps the ones that a container still holds.
- `k8s.node.gpu.allocatable` also leaves out the GPUs that a DRA driver offers in
  several ways, because how many containers fit depends on what they claim:
  dynamic MIG, the partitions that the AMD driver creates, the GPUs that several
  claims can share, and every GPU when the NVIDIA driver runs with
  `PassthroughSupport`. Their allocations are reported.
- A resource claim that several containers use counts once for each of them, so
  the containers of a node can hold more devices than it offers.

Every metric carries `hw.id` and `hw.name`. For NVIDIA, `hw.id` is the NVML
identifier of the GPU, such as `GPU-4dd8a2f9-1c57-6a0b-9d3e-2f5b7c8e9a10`. It
is the `uuid` column of `nvidia-smi` and the identifier DCGM uses; the
`cuda.device.uuid` attribute of the CUDA metrics is the same value without the
`GPU-` prefix. For AMD it is the `unique_id` that the driver reports, and for
Intel, or when the AMD driver reports none, the PCI address of the GPU.
`hw.name` is the product name of the GPU, or its vendor and PCI ID when the
driver reports no name. In the `k8s.*` metrics it is empty until NVML reports the
GPU, and for the GPUs and partitions that no other metric has.

The `hw.gpu.*`, `process.gpu.*` and `k8s.*` metrics also carry `hw.vendor`
(`nvidia`, `amd` or `intel`), and optionally `hw.model` and
`hw.driver_version`. The metrics that the semantic conventions define for any
hardware component (`hw.power`, `hw.energy`, `hw.errors`, `hw.status`), and
`hw.power.limit`, carry `hw.type="gpu"` instead.

The process metrics are reported for the processes that OBI instruments and
exports application metrics for. They carry `process.pid`,
`process.executable.name`, `service.name` and `service.namespace`, and
optionally `service.instance.id`. In Kubernetes they also carry the same
Kubernetes attributes as the application metrics, such as the namespace, pod,
container and owner of the process, which makes it possible to tell how much
of a shared GPU each pod uses.

`k8s.container.gpu.allocated` carries the same Kubernetes attributes, for every
container that holds a GPU, whether OBI instruments it or not. When OBI does not
know the pod, or its Kubernetes metadata is disabled, the names of the container,
the pod and the namespace are the only ones with a value.

The OpenTelemetry resource of the GPU metrics carries `host.id` and, in
Kubernetes, `k8s.cluster.name` and `k8s.node.name`. The pods of a node share
its GPUs, so the device metrics carry no namespace, pod or service; the process
and container metrics do. A resource selection, `enrich.attributes.select.resource`, can
remove the Kubernetes attributes, but not `host.id`. The Prometheus exporter
adds none of these: the scrape configuration labels the series with their
target, and with the cluster if it sets one.

The attributes of every metric can be changed through
`capture.attributes.select`. When a selection removes the attribute that tells
two readings apart, OBI reports them as one series: it adds up counters and
up-down counters, and keeps the highest value of gauges.

### Comparing the requested GPUs with their usage

These PromQL queries use the names that the Prometheus exporter gives to the
metrics:

```promql
# Devices that each container requested
sum by (k8s_namespace_name, k8s_pod_name, k8s_container_name) (k8s_container_gpu_allocated)

# Healthy devices that no container requested
sum(k8s_node_gpu_allocatable)
  - (sum(k8s_container_gpu_allocated and on (instance, hw_id) k8s_node_gpu_allocatable) or vector(0))

# Containers that hold a GPU that is doing nothing
k8s_container_gpu_allocated
  and on (instance, hw_id) (hw_gpu_utilization_ratio{hw_gpu_task="general"} == 0)

# Containers that hold an NVIDIA GPU without using its memory
k8s_container_gpu_allocated{hw_vendor="nvidia",hw_id!~"MIG-.*"}
  unless on (hw_id, k8s_namespace_name, k8s_pod_name, k8s_container_name) process_gpu_memory_usage_bytes
```

`instance` is the scrape target, which stands for the node: the GPUs of two nodes
can have the same `hw.id` when it is a PCI address. The last query needs the
process metrics, which only cover the processes that OBI instruments: a container
that OBI does not instrument is also listed.

### Limitations

- The GPU usage of a process is only reported for NVIDIA GPUs.
- NVML does not report utilization per process, or the samples of the driver
  it is averaged over, on every GPU. Where it does not,
  `process.gpu.utilization` is omitted.
- OBI stops reporting a process once it exits, so the GPU utilization of a
  process that exits between two readings is not reported for the time since
  the previous one.
- The NVIDIA GPUs are listed when the helper starts. A GPU added later is
  reported after the helper restarts. A listed GPU that cannot be opened,
  such as one that fell off the bus, is logged and tried again at every
  reading, while the other GPUs are reported. An AMD or Intel GPU added after OBI
  found another one is not reported until OBI restarts.
- An OpenTelemetry Collector receiver built from OBI sources that do not hold
  the helper reports no NVIDIA metrics.

#### Shared GPUs

OBI reports the devices the drivers expose and attributes the work it sees to
the processes it instruments. Of the ways to divide a GPU among workloads, it
only reports the devices that Kubernetes allocates.

- **MIG.** OBI lists the parent devices, so a GPU split into instances is
  reported as one device and the instances are invisible. NVML reports no
  utilization at all while MIG is enabled, neither for the device nor per
  process, so only memory, power, temperature and the error counters are left,
  and they cover the whole GPU. The allocations carry the identifier of the
  instance, `MIG-...`, as `hw.id`, which no other metric has. Dynamic MIG through
  DRA is the exception: the instances have no identifier until they are claimed,
  so the allocations carry the one of their GPU.
- **Time-slicing.** The processes that share a time-sliced GPU are still
  reported one by one, but the device metrics belong to the whole GPU and
  cannot be divided among them. Time-slicing does not limit how much of the GPU
  a container uses, so the number of devices it holds is not a share of the GPU.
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
  against. HAMi also chooses the GPU on its own, whichever device the kubelet
  allocates, so OBI does not report its allocations.
- **Kubernetes allocations.** OBI does not report the pods that wait for a
  GPU, because no kubelet knows them yet. The kubelet does not list the init
  containers, except for sidecars, so a GPU that only an init container requested
  is missing. OBI logs and leaves out the devices whose GPU it cannot find, such
  as those of the device plugin of GKE, and those of the AMD and Intel plugins that
  it does not find in sysfs. It does not find a kubelet whose root directory is not
  `/var/lib/kubelet`, or is an absolute symbolic link.
- **DRA claims.** The kubelet does not tell which devices of a claim each
  container uses when their requests differ, so OBI reports all the devices of the
  claim for each container. It does not tell either which claims have admin
  access, so the GPUs that a monitoring agent claims that way are reported as
  allocated to it. When a driver stops offering a GPU that a container still
  holds, OBI only reports it if it saw the GPU before. OBI finds no claimed GPU
  if it logs that it `could not get any node name`, which can happen when it uses
  the host network of a node whose hostname is not the name of the node.
- **AMD and Intel partitioning.** Compute and memory partitions, such as the
  SPX, CPX and NPS modes of AMD, and SR-IOV virtual functions are reported as
  the devices the driver exposes, without saying which partition or function a
  device is. The AMD device plugin names the first partition of a GPU after its
  PCI address, so its allocations carry the `hw.id` of the GPU. The ones of the
  other partitions carry the name of their kernel device, `amdgpu_xcp_...`, which
  no other metric has.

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
`testdata/nvml.c`, the way the helper does on a host.

`TestGPUDeviceMetrics` in `internal/test/integration/gpu_device_metrics_test.go`
runs the device metrics through the whole pipeline and weaver.
`docker-compose-gpu-devices.yml` runs OBI in the PID namespace of the CUDA
target, whose image holds the same `testdata/nvml.c` library under
`/nvml-fixture`. The NVML helper runs against the filesystem of PID 1, so it
loads that library, which reports the target as the process using the GPU.
`hw.fan.speed`, which only the AMD and Intel drivers report, comes from a fake
`amdgpu` card that compose mounts at `/sys/class/drm`, and the Kubernetes
allocations from `internal/test/integration/components/fakekubelet`, which
serves its socket in the filesystem of the target. The suite relies on the
agent reading the target filesystem through `/proc/1/root` (`hostRoot` in
`pkg/internal/gpuolly/agent/agent.go`), so a change to that path must change the
suite too. A new metric must also be reported by one of the fixtures, or the
weaver coverage check reports it as never observed.
