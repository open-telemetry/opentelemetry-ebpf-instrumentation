# OBI pipeline map

The whole OBI pipeline is divided in two main connected pipelines. The reason for not having a
single pipeline is that there are plans to split OBI into two: a finder/instrumenter executable
with high privileges and a reader/decorator executable with lesser privileges.

The dashed boxes are optional stages that will run only under certain conditions/configurations.

Check the in-code documentation for more information about each symbol.

## Table Of Contents

- [Application instrumentation pipeline](#application-instrumentation-pipeline)
- [Network metrics pipeline](#network-metrics-pipeline)
- [Stat metrics pipeline](#stat-metrics-pipeline)
- [GPU device metrics pipeline](#gpu-device-metrics-pipeline)

## Application instrumentation pipeline

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    subgraph discovery.Finder pipeline
        PW(ProcessWatcher) --> |new/removed processes| KWE
        KWE(WatcherKubeEnricher):::optional --> |process enriched with k8s metadata| DE
        DE(DockerEnricher):::optional --> |process enriched with docker metadata| CM
        CM(CriteriaMatcher) --> |processes matching the selection criteria| ET(ExecTyper)
        ET --> |ELFs and its metadata| CU
        CU(ContainerStoreUpdater):::optional --> |ELFs and its metadata| TA
        TA(TraceAttacher) -.-> EBPF1(ebpf.Tracer)
        TA -.-> |creates one per executable| EBPF2(ebpf.Tracer)
        TA -.-> EBPF3(ebpf.Tracer)
    end
    subgraph Decoration and forwarding pipeline
        EBPF1 -.-> TR
        EBPF2 -.-> |"[]request.Span"| TR
        EBPF3 -.-> TR
        TR(traces.ReadDecorator) --> ROUT(Routes<br/>decorator)
        ROUT:::optional --> DOCKDEC(Docker<br/>decorator)
        ROUT:::optional --> KD(Kubernetes<br/>decorator)
        KD:::optional --> DOCKDEC
        DOCKDEC:::optional --> NR
        NR(Name resolver):::optional --> PM
        PM(Peer metadata):::optional --> AF
        
        AF(Attributes filter):::optional --> OTELT(OTEL/ALLOY<br/> traces<br/> exporter):::optional

        
        AF --> IPD(Unknown IP<br/>dropper):::optional
        IPD --> SNCL(Span Name<br/>cardinality<br/>limiter)
        SNCL --> OTELRM(OTEL<br/>RED metrics<br/> exporter):::optional
        SNCL --> OTELSM(OTEL<br/>span/svc graph<br/>metrics<br/> exporter):::optional
        SNCL --> PROM(Prometheus<br/>HTTP<br/>endpoint):::optional
    end
    CU -.-> |New PIDs| KSTORE
    DE -.-> |Pod info| DOCKAPI(Docker API):::optional
    DOCKDEC -.-> |Pod info| DOCKAPI(Docker API):::optional
    KSTORE(KubeStore):::optional <-.- | Aggregated & indexed Pod info | KD
    IF("Informer<br/>(Kube API)"):::optional -.-> |Pods & ReplicaSets status| KSTORE
    IF -.-> |new Kube objects| KWE
    AF ---> PC
    subgraph process metrics pipeline
        PC("process.Collector"):::optional --> POTEL
        PC --> PPROM
        POTEL("OTEL exporter"):::optional
        PPROM("Prometheus exporter"):::optional
    end
    TA -.-> |Python PID lifecycle| PYTHON
    subgraph Python runtime metrics pipeline
        PYTHON("Generic tracer Python controller"):::optional -.-> |Attaches PID probe| PYBPF("Python GC eBPF probe"):::optional
        PYBPF --> |Ring-buffer snapshots| PYQUEUE("Runtime metrics queue"):::optional
        PYBPF --> PYMAP("Latest snapshot map"):::optional
        PYMAP -.-> |Read on process exit| PYTHON
        PYTHON -.-> |Final snapshot| PYQUEUE
        PYQUEUE --> RMGATE
        RMGATE("Dynamic PID gate"):::optional --> PYOTEL
        RMGATE --> PYPROM
        PYOTEL("OTEL runtime metrics exporter"):::optional
        PYPROM("Prometheus endpoint"):::optional
    end
```

## Network metrics pipeline

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    MT(eBPF<br/>Map Tracer) --> PF
    RT(eBPF<br/>Ringbuf Tracer) --> PF
    PF(Internet<br/>protocol filter):::optional --> DD
    DD(Flow Deduper):::optional --> K8S
    KIN(Kube informer):::optional --> KSTORE
    KSTORE(Kube Store):::optional --> K8S
    K8S(Kubernetes<br/>decorator):::optional --> RDNS
    RDNS(Reverse DNS):::optional --> GeoIP
    GeoIP(Geo IP Provider):::optional --> CIDRS
    CIDRS(CIDRs<br/>redecorator):::optional --> FLTR
    FLTR(Attributes<br/>filter):::optional --> OTEL(OpenTelemetry<br/>metrics<br/>export):::optional
    FLTR --> PROM(Prometheus<br/>metrics<br/>export):::optional
    FLTR --> FlowPrinter(Flow Printer):::optional
```

## Stat metrics pipeline

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    RT(eBPF<br/>Ringbuf Tracer) --> K8S
    KIN(Kube informer):::optional --> KSTORE
    KSTORE(Kube Store):::optional --> K8S
    K8S(Kubernetes<br/>decorator):::optional --> RDNS
    RDNS(Reverse DNS):::optional --> GeoIP
    GeoIP(Geo IP Provider):::optional --> CIDRS
    CIDRS(CIDRs<br/>redecorator):::optional --> FLTR
    FLTR(Attributes<br/>filter):::optional --> OTEL(OpenTelemetry<br/>metrics<br/>export):::optional
    FLTR --> PROM(Prometheus<br/>metrics<br/>export):::optional
    FLTR --> StatPrinter(Stat Printer):::optional
```

## GPU device metrics pipeline

The GPU device metrics do not come from eBPF. OBI runs an embedded helper that
polls NVML for the NVIDIA GPUs, reads the AMD and Intel GPUs from sysfs, asks
the kubelet which containers hold the GPUs, and keeps the most recent
readings of each, which the exporters read each time they collect. See [gpu-monitoring.md](gpu-monitoring.md#device-metrics).

```mermaid
flowchart TD
    classDef optional stroke-dasharray: 3 3;
    HELPER("NVML helper<br/>(child process in the host root)") --> |JSON sample per interval| CONV(gpuolly.Convert)
    PROCS(Instrumented processes<br/>from the application pipeline):::optional -.-> |Service of each GPU process| CONV
    CONV --> SNAP(Readings snapshot)
    SYSFS("sysfs.Sampler<br/>(AMD and Intel)") --> |readings per interval| SNAP
    KUBELET("kubelet.Reader<br/>(Kubernetes allocations)"):::optional --> |allocations per interval| SNAP
    DRA("ResourceSlices of the node<br/>(k8s-cache or Kubernetes API)"):::optional -.-> |GPU of each claimed device| KUBELET
    SNAP --> |read at each collection| OTEL(OpenTelemetry<br/>metrics<br/>export):::optional
    SNAP --> |read at each scrape| PROM(Prometheus<br/>metrics<br/>export):::optional
```
