# ByteBufferExtractor Benchmarks

This directory contains JMH (Java Microbenchmark Harness) benchmarks for the `ByteBufferExtractor` class.

## Running the Benchmarks

### Prerequisites

- JDK 17 or higher (required to run Gradle 9)
- Gradle

Note: benchmark/module bytecode targets Java 8, but the Gradle runtime requires JDK 17+.

### Run all benchmarks

From the Java Gradle project root (`pkg/internal/java`):

```bash
gradle :agent:jmh
```

### Run specific benchmark method

```bash
gradle :agent:jmh -Pjmh.includes=benchmarkFlattenDstByteBufferArray
```

## Benchmark Parameters

The benchmarks test the following scenarios:

### Buffer Types

- **heap**: Standard heap-allocated ByteBuffers (`ByteBuffer.allocate()`)
- **direct**: Direct (off-heap) ByteBuffers (`ByteBuffer.allocateDirect()`)

### Buffer Sizes

- 16 bytes
- 64 bytes
- 256 bytes
- 1024 bytes

### Array Lengths (for array-based benchmarks)

- 2 buffers
- 8 buffers
- 16 buffers

## Benchmarked Methods

1. **flattenDstByteBufferArray**: Flattens an array of destination ByteBuffers
2. **flattenSrcByteBufferArray**: Flattens an array of source ByteBuffers
3. **srcBufferArray**: Creates a buffer from a single source ByteBuffer
4. **bufferKey**: Generates a string key from a ByteBuffer (flip-based)
5. **srcBufferKey**: Generates a string key from a ByteBuffer (remaining-based)

## Interpreting Results

JMH will output results showing:

- **Score**: Average time per operation (in nanoseconds by default)
- **Error**: Margin of error
- **Units**: Time unit (ns/op = nanoseconds per operation)

Lower scores indicate better performance.

## JVM Runtime Metrics Benchmark

`JVMRuntimeMetricsBenchmark` measures management-bean collection and runtime
metric packet encoding:

```bash
gradle :agent:jmh \
  -PjmhIncludes=JVMRuntimeMetricsBenchmark \
  -PjmhProfilers=gc \
  -PjmhForks=5
```

The reference run used JDK 21, one pinned CPU, five JVM forks, three warmup
iterations, and seven measured iterations per fork. It does not measure initial
agent attachment, instrumentation, or the JNI `ioctl` call.

| Measurement | Result |
| --- | ---: |
| Full collection and packet encoding | 60.253 us/sample |
| 99.9% confidence interval | 57.306-63.200 us/sample |
| Allocation | 63.829 KB/sample |

The following cadence costs are derived from the measured per-sample cost:

| Sampling interval | Approximate one-core usage | Allocation rate |
| --- | ---: | ---: |
| 10 ms | 0.603% | 6.38 MB/s |
| 100 ms | 0.060% | 638 KB/s |
| 1 s (default) | 0.006% | 63.8 KB/s |
| 5 s | 0.0012% | 12.8 KB/s |
| 10 s | 0.0006% | 6.4 KB/s |

Results depend on the JVM, operating system, and container configuration. Run
the benchmark in the target environment before selecting a shorter interval.

## Example Output

```text
Benchmark                                                      (bufferSize)  (bufferType)  Mode  Cnt    Score    Error  Units
ByteBufferExtractorBenchmark.benchmarkFlattenDstByteBufferArray         64          heap  avgt    5  123.456 ± 12.345  ns/op
ByteBufferExtractorBenchmark.benchmarkFlattenDstByteBufferArray         64        direct  avgt    5  234.567 ± 23.456  ns/op
```

## Memory Profiling Commands

### GC Profiler (shows garbage collection stats)

```bash
gradle :agent:jmh -Pjmh.profilers=gc
```

### Memory Allocation Profiler

```bash
gradle :agent:jmh -Pjmh.profilers=gc,stack
```

### Heap Allocation Profiler (detailed allocation tracking)

```bash
gradle :agent:jmh -Pjmh.profilers=gc,hs_gc
```

### Multiple Profilers (comprehensive memory analysis)

```bash
gradle :agent:jmh -Pjmh.profilers=gc,stack,hs_gc
```

### Specific benchmark with profiler

```bash
gradle :agent:jmh -Pjmh.includes=benchmarkFlattenDstByteBufferArray -Pjmh.profilers=gc
```

Available Memory-Related Profilers:

- gc - GC profiling (heap allocations, GC time, counts)
- hs_gc - HotSpot GC profiling (more detailed GC info)
- stack - Stack profiling (shows where time is spent)
- pauses - Detects JVM pauses
- safepoints - Shows safepoint information
