// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer

import (
	"context"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	jvmruntime "go.opentelemetry.io/obi/pkg/appolly/app/runtime"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	"go.opentelemetry.io/obi/pkg/appolly/services"
	ebpfcommon "go.opentelemetry.io/obi/pkg/ebpf/common"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/export"
	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/runtimemetrics"
)

func TestSocketFiltersAvoidCurrentPIDHelper(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)
	for name, program := range spec.Programs {
		if program.Type != ebpf.SocketFilter {
			continue
		}
		for _, instruction := range program.Instructions {
			if instruction.IsBuiltinCall() {
				assert.NotEqual(t, asm.FnGetCurrentPidTgid, asm.BuiltinFunc(instruction.Constant),
					"%s must load on the minimum supported kernel", name)
			}
		}
	}
}

func TestLegacyProgramsAvoidBPFLoop(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)
	for _, name := range []string{
		"obi_continue_protocol_http_legacy", "obi_handle_buf_with_args_legacy",
		"obi_protocol_http2_grpc_handle_start_frame_server_legacy",
		"obi_protocol_http2_grpc_handle_start_frame_server_finalize_legacy",
	} {
		program := spec.Programs[name]
		require.NotNil(t, program)
		for _, instruction := range program.Instructions {
			if instruction.IsBuiltinCall() {
				assert.NotEqual(t, asm.FnLoop, asm.BuiltinFunc(instruction.Constant), name)
			}
		}
	}
}

func TestParseJVMMemoryPoolRecordDecoratesServiceByPIDNamespace(t *testing.T) {
	service := svc.Attrs{UID: svc.UID{Name: "orders", Namespace: "prod"}}
	currentPIDsCalls := 0
	tracer := &Tracer{
		pidsFilter: fakeServiceFilter{
			current: map[uint32]map[app.PID]svc.Attrs{
				7:  {1234: {UID: svc.UID{Name: "wrong"}}},
				42: {1234: service},
			},
			currentPIDsCalls: &currentPIDsCalls,
		},
	}

	events, ignore, err := tracer.parseJVMMemoryPoolRecord(&ringbuf.Record{
		RawSample: rawMemoryPoolPayload(t, BpfJvmMemPoolGcEvent{
			Timestamp:  123,
			NsPid:      1234,
			PidNsId:    42,
			GcWhenType: uint32(jvmruntime.RawJVMGCWhenAfter),
			Used:       100,
			Committed:  200,
			MaxSize:    300,
			Pool:       rawJVMString("G1 Eden Space"),
		}),
	})

	require.NoError(t, err)
	require.False(t, ignore)
	require.Len(t, events, 4)
	for _, event := range events {
		assert.Equal(t, service, event.Service)
	}
	assert.Equal(t, 1, currentPIDsCalls)
	assert.Equal(t, jvmruntime.JVMMetricMemoryUsed, events[0].Kind)
	assert.Equal(t, jvmruntime.JVMMetricMemoryCommitted, events[1].Kind)
	assert.Equal(t, jvmruntime.JVMMetricMemoryLimit, events[2].Kind)
	assert.Equal(t, jvmruntime.JVMMetricMemoryUsedAfterLastGC, events[3].Kind)
}

func TestParseJVMMemoryPoolRecordIgnoresUnknownPID(t *testing.T) {
	tracer := &Tracer{
		pidsFilter: fakeServiceFilter{
			current: map[uint32]map[app.PID]svc.Attrs{
				42: {1234: {UID: svc.UID{Name: "orders"}}},
			},
		},
	}

	events, ignore, err := tracer.parseJVMMemoryPoolRecord(&ringbuf.Record{
		RawSample: rawMemoryPoolPayload(t, BpfJvmMemPoolGcEvent{
			NsPid:      9999,
			PidNsId:    42,
			GcWhenType: uint32(jvmruntime.RawJVMGCWhenAfter),
			Used:       100,
			Committed:  200,
			Pool:       rawJVMString("G1 Eden Space"),
		}),
	})

	require.NoError(t, err)
	assert.True(t, ignore)
	assert.Empty(t, events)
}

func TestProcessSharedRingbufRecordConsumesJVMRuntimeMetricRecordsWithoutForwarding(t *testing.T) {
	for _, tt := range []struct {
		name    string
		enabled bool
	}{
		{name: "metrics disabled"},
		{name: "queue missing", enabled: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tracer := &Tracer{cfg: &obi.Config{}}
			if tt.enabled {
				tracer.cfg.Metrics.Features = export.FeatureApplicationRuntime
			}

			span, ignore, err := tracer.processSharedRingbufRecord(context.Background(), nil, &tracer.cfg.EBPF, &ringbuf.Record{
				RawSample: []byte{ebpfcommon.EventTypeJVMMemoryPoolGC},
			})

			require.NoError(t, err)
			assert.True(t, ignore)
			assert.Empty(t, span)
		})
	}
}

func TestProcessSharedRingbufRecordDispatchesRegisteredInternalEvent(t *testing.T) {
	const testInternalEventType uint8 = 0xfe

	eventContext := ebpfcommon.NewEBPFEventContext()
	handled := false
	eventContext.RegisterInternalEventHandler(
		testInternalEventType,
		func(*ringbuf.Record) error {
			handled = true
			return nil
		},
	)
	tracer := &Tracer{
		cfg:      &obi.Config{},
		eventCtx: eventContext,
	}

	span, ignore, err := tracer.processSharedRingbufRecord(
		context.Background(),
		nil,
		&tracer.cfg.EBPF,
		&ringbuf.Record{RawSample: []byte{testInternalEventType}},
	)

	require.NoError(t, err)
	assert.True(t, handled)
	assert.True(t, ignore)
	assert.Empty(t, span)
}

func TestProcessSharedRingbufRecordDispatchesJVMMemoryPoolRecord(t *testing.T) {
	service := svc.Attrs{UID: svc.UID{Name: "orders", Namespace: "prod"}}
	runtimeMetrics := msg.NewQueue[[]runtimemetrics.RuntimeMetricSnapshot](msg.ChannelBufferLen(1))
	received := runtimeMetrics.Subscribe(msg.SubscriberName("jvm-test"))
	tracer := &Tracer{
		cfg: &obi.Config{},
		pidsFilter: fakeServiceFilter{
			current: map[uint32]map[app.PID]svc.Attrs{
				42: {1234: service},
			},
		},
		eventCtx: &ebpfcommon.EBPFEventContext{RuntimeMetrics: runtimemetrics.NewQueueSender(runtimeMetrics)},
	}
	tracer.cfg.Metrics.Features = export.FeatureApplicationRuntime

	span, ignore, err := tracer.processSharedRingbufRecord(context.Background(), nil, &tracer.cfg.EBPF, &ringbuf.Record{
		RawSample: rawMemoryPoolPayload(t, BpfJvmMemPoolGcEvent{
			Type:       ebpfcommon.EventTypeJVMMemoryPoolGC,
			Timestamp:  100,
			NsPid:      1234,
			PidNsId:    42,
			GcWhenType: uint32(jvmruntime.RawJVMGCWhenAfter),
			Used:       100,
			Committed:  200,
			MaxSize:    300,
			Pool:       rawJVMString("G1 Eden Space"),
		}),
	})

	require.NoError(t, err)
	assert.True(t, ignore)
	assert.Empty(t, span)

	batch := readJVMTestBatch(t, received)
	require.Len(t, batch, 4)
	for _, snapshot := range batch {
		assert.Equal(t, service, snapshot.Service)
		require.NotNil(t, snapshot.JVM)
	}
	assert.Equal(t, jvmruntime.JVMMetricMemoryUsed, batch[0].JVM.Kind)
	assert.Equal(t, jvmruntime.JVMMetricMemoryCommitted, batch[1].JVM.Kind)
	assert.Equal(t, jvmruntime.JVMMetricMemoryLimit, batch[2].JVM.Kind)
	assert.Equal(t, jvmruntime.JVMMetricMemoryUsedAfterLastGC, batch[3].JVM.Kind)
}

func TestJVMBPFMapsAreInternallyPinnedAndUseSharedEventsRingBuffer(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)

	require.NotContains(t, spec.Maps, "jvm_gc_heap_summary_events")
	require.NotContains(t, spec.Maps, "jvm_mem_pool_gc_events")
	require.NotContains(t, spec.Maps, "jvm_heap_summary_samples")

	for _, name := range []string{
		"jvm_mem_pool_samples",
		"obi_usdt_specs",
		"obi_usdt_ip_to_spec_id",
	} {
		require.Contains(t, spec.Maps, name)
		assert.Equal(t, ebpfconvenience.PinInternal, spec.Maps[name].Pinning)
	}
	assert.Equal(t, ebpf.LRUHash, spec.Maps["obi_usdt_ip_to_spec_id"].Type)
	require.Contains(t, spec.Maps, "ringbuf_write_stats_storage")
	assert.Equal(t, ebpf.PerCPUArray, spec.Maps["ringbuf_write_stats_storage"].Type)
	assert.Equal(t, ebpfconvenience.PinInternal, spec.Maps["ringbuf_write_stats_storage"].Pinning)
}

func TestRingbufMetricsConstant(t *testing.T) {
	tracer := New(nil, &obi.Config{}, imetrics.NoopReporter{})
	assert.Equal(t, false, tracer.constants(0)["ringbuf_metrics_enabled"])

	tracer = New(nil, &obi.Config{}, struct{ imetrics.NoopReporter }{})
	assert.Equal(t, false, tracer.constants(0)["ringbuf_metrics_enabled"])

	tracer = New(nil, &obi.Config{}, bpfMetricsReporter{})
	assert.Equal(t, true, tracer.constants(0)["ringbuf_metrics_enabled"])
}

// bpfMetricsReporter collects the BPF internal metrics, so it turns the ring buffer accounting on.
type bpfMetricsReporter struct{ imetrics.NoopReporter }

func (bpfMetricsReporter) BpfInternalMetricsScrapeInterval() time.Duration { return time.Second }

func TestWakeupDataBytesUsesScaledRingBufSize(t *testing.T) {
	cfg := &obi.Config{}
	cfg.EBPF.WakeupLen = 500
	cfg.EBPF.MapsConfig.GlobalScaleFactor = -3
	tracer := New(nil, cfg, imetrics.NoopReporter{})

	bundles, err := tracer.LoadSpecs()
	require.NoError(t, err)
	require.Len(t, bundles, 1)

	ebpfconvenience.SetupMapSizes(bundles[0].Spec, cfg.EBPF.MapsConfig.GlobalScaleFactor)
	loadedRingBufSize := bundles[0].Spec.Maps[BpfMapEvents].MaxEntries
	require.Equal(t, uint32(128<<10), loadedRingBufSize)

	wakeup, ok := bundles[0].Constants["wakeup_data_bytes"].(uint32)
	require.True(t, ok)
	assert.Equal(t, loadedRingBufSize/2, wakeup)
}

func TestPythonAsyncMapsScopePointersByProcess(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)

	const pythonAddrKeySize = uint32(unsafe.Sizeof(struct {
		PID  uint64
		Addr uint64
	}{}))

	for _, name := range []string{"python_context_task", "python_task_state"} {
		require.Contains(t, spec.Maps, name)
		assert.Equal(t, pythonAddrKeySize, spec.Maps[name].KeySize)
	}
}

func TestJVMRuntimeMetricsExposeHotSpotUSDTProbes(t *testing.T) {
	tracer := Tracer{cfg: &obi.Config{}}
	assert.Empty(t, tracer.USDTProbes())

	tracer.cfg.Metrics.Features = export.FeatureApplicationRuntime
	assert.NotContains(t, tracer.UProbes(), "libjvm.so")

	probes := tracer.USDTProbes()

	require.Contains(t, probes, "libjvm.so")
	require.Len(t, probes["libjvm.so"], 2)
	assert.Equal(t, "hotspot", probes["libjvm.so"][0].Provider)
	assert.Equal(t, "mem__pool__gc__begin", probes["libjvm.so"][0].Name)
	assert.Equal(t, "hotspot", probes["libjvm.so"][1].Provider)
	assert.Equal(t, "mem__pool__gc__end", probes["libjvm.so"][1].Name)

	fallback := probes["libjvm.so"][0].Fallback
	require.NotNil(t, fallback)
	assert.Same(t, fallback, probes["libjvm.so"][1].Fallback, "both USDT probes must share one fallback so it attaches once")

	var prefixes, suffixes []string
	for _, probe := range fallback.Probes {
		require.True(t, len(probe.Symbols) > 0 || probe.SymbolPrefix != "" || probe.SymbolSuffix != "")
		if probe.SymbolPrefix != "" {
			prefixes = append(prefixes, probe.SymbolPrefix)
		}
		if probe.SymbolSuffix != "" {
			suffixes = append(suffixes, probe.SymbolSuffix)
		}
	}
	require.Len(t, suffixes, 1)
	poolSuffix := suffixes[0]
	for _, poolSymbol := range []string{
		"_ZN10G1EdenPool16get_memory_usageEv",
		"_ZN32ShenandoahGenerationalMemoryPool16get_memory_usageEv",
	} {
		assert.True(t, strings.HasSuffix(poolSymbol, poolSuffix), poolSymbol)
	}
	monitoringSymbol := "_ZN19G1MonitoringSupport23eden_space_memory_usageEmm"
	assert.False(t, strings.HasSuffix(monitoringSymbol, poolSuffix))
	assert.Equal(t, []string{"_ZN15GCMemoryManager8gc_beginE", "_ZN15GCMemoryManager6gc_endE"}, prefixes)
}

func TestJVMRuntimeMetricsConstantOverridesUseApplicationRuntimeAsFeatureGate(t *testing.T) {
	for _, tt := range []struct {
		name             string
		configure        func(*obi.Config)
		samplingInterval time.Duration
		expectedInterval uint64
	}{
		{name: "disabled", samplingInterval: time.Second},
		{
			name: "enabled globally",
			configure: func(cfg *obi.Config) {
				cfg.Metrics.Features = export.FeatureApplicationRuntime
			},
			samplingInterval: 250 * time.Millisecond,
			expectedInterval: uint64((250 * time.Millisecond).Nanoseconds()),
		},
		{
			name: "enabled for instrument selector",
			configure: func(cfg *obi.Config) {
				cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
					{Metrics: perapp.SvcMetricsConfig{Features: export.FeatureApplicationRuntime}},
				}
			},
			samplingInterval: 500 * time.Millisecond,
			expectedInterval: uint64((500 * time.Millisecond).Nanoseconds()),
		},
		{
			name: "enabled for deprecated services selector",
			configure: func(cfg *obi.Config) {
				cfg.Discovery.Services = services.RegexDefinitionCriteria{
					{Metrics: perapp.SvcMetricsConfig{Features: export.FeatureApplicationRuntime}},
				}
			},
			samplingInterval: 750 * time.Millisecond,
			expectedInterval: uint64((750 * time.Millisecond).Nanoseconds()),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tracer := Tracer{cfg: &obi.Config{}}
			if tt.configure != nil {
				tt.configure(tracer.cfg)
			}
			tracer.cfg.JVMRuntimeMetrics.SamplingInterval = tt.samplingInterval

			overrides := tracer.constants(0)

			assert.Equal(t, tt.expectedInterval, overrides["jvm_sampling_interval_ns"])
		})
	}
}

func TestRuntimeMetricsMapsShrinkWhenRuntimeMetricsAreOff(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)

	for _, tt := range []struct {
		name      string
		configure func(*obi.Config)
		enabled   bool
	}{
		{name: "default config"},
		{
			name:      "enabled globally",
			configure: func(cfg *obi.Config) { cfg.Metrics.Features = export.FeatureApplicationRuntime },
			enabled:   true,
		},
		{
			name: "enabled for instrument selector",
			configure: func(cfg *obi.Config) {
				cfg.Discovery.Instrument = services.GlobDefinitionCriteria{
					{Metrics: perapp.SvcMetricsConfig{Features: export.FeatureApplicationRuntime}},
				}
			},
			enabled: true,
		},
		{
			name: "enabled for deprecated services selector",
			configure: func(cfg *obi.Config) {
				cfg.Discovery.Services = services.RegexDefinitionCriteria{
					{Metrics: perapp.SvcMetricsConfig{Features: export.FeatureApplicationRuntime}},
				}
			},
			enabled: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := obi.DefaultConfig
			if tt.configure != nil {
				tt.configure(&cfg)
			}

			bundles, err := New(nil, &cfg, nil).LoadSpecs()
			require.NoError(t, err)
			require.Len(t, bundles, 1)

			for _, name := range runtimeMetricsMaps {
				require.Contains(t, spec.Maps, name)
				want := spec.Maps[name].MaxEntries
				if !tt.enabled {
					want = 1
				}
				assert.Equal(t, want, bundles[0].Spec.Maps[name].MaxEntries, name)
			}
		})
	}
}

// Programs that use a runtime metrics map. None of them is attached with runtime metrics off.
var runtimeMetricsPrograms = []string{
	BpfProgObiUprobePythonGcDone,
	BpfProgObiUsdtHotspotMemPoolGcBegin, BpfProgObiUsdtHotspotMemPoolGcEnd,
	BpfProgObiUprobeHotspotGcBegin, BpfProgObiUretprobeHotspotGcBegin,
	BpfProgObiUprobeHotspotGcEnd, BpfProgObiUretprobeHotspotGcEnd,
	BpfProgObiUprobeHotspotMemoryPoolUsage, BpfProgObiUretprobeHotspotMemoryPoolUsage,
}

func TestRuntimeMetricsMapsHaveNoOtherUsers(t *testing.T) {
	spec, err := LoadBpf()
	require.NoError(t, err)

	// a program left out of runtimeMetricsPrograms could write a shrunk map, where entries evict each other
	for progName, prog := range spec.Programs {
		for _, ins := range prog.Instructions {
			if slices.Contains(runtimeMetricsMaps, ins.Reference()) {
				assert.Contains(t, runtimeMetricsPrograms, progName, "%s uses %s", progName, ins.Reference())
			}
		}
	}

	cfg := obi.DefaultConfig
	assert.Nil(t, New(nil, &cfg, nil).USDTProbes(), "USDT probes fill obi_usdt_specs when attached")
}

func TestRawJVMEventLayoutsUseGeneratedBPFStructs(t *testing.T) {
	assert.Equal(t, 200, int(unsafe.Sizeof(BpfJvmMemPoolGcEvent{})))
	assert.Equal(t, 104, int(unsafe.Sizeof(BpfJvmRuntimeMetricsEvent{})))
	assert.Equal(t, 176, int(unsafe.Sizeof(BpfJvmGcDurationEvent{})))
}

func TestParseJVMGCDurationRecord(t *testing.T) {
	service := svc.Attrs{UID: svc.UID{Name: "orders", Namespace: "prod"}}
	tracer := &Tracer{pidsFilter: fakeServiceFilter{current: map[uint32]map[app.PID]svc.Attrs{
		99: {55: service},
	}}}

	event, ignore, err := tracer.parseJVMGCDurationRecord(&ringbuf.Record{RawSample: rawPayload(
		BpfJvmGcDurationEvent{
			Timestamp:     12345,
			NsPid:         55,
			PidNsId:       99,
			DurationNs:    25_000_000,
			CollectorName: rawJVMString("G1 Young Generation"),
			Action:        rawJVMString("end of minor GC"),
		},
	)})

	require.NoError(t, err)
	assert.False(t, ignore)
	assert.Equal(t, service, event.Service)
	assert.Equal(t, app.PID(55), event.PID)
	assert.Equal(t, uint32(99), event.PIDNamespaceID)
	assert.Equal(t, jvmruntime.JVMMetricGCDuration, event.Kind)
	assert.Equal(t, "G1 Young Generation", event.GCName)
	assert.Equal(t, "end of minor GC", event.GCAction)
	assert.Equal(t, uint64(25_000_000), event.DurationNS)
	assert.False(t, event.Time.IsZero())
}

func TestParseJVMRuntimeRecordUsesGeneratedBPFStruct(t *testing.T) {
	service := svc.Attrs{
		UID:         svc.UID{Name: "orders", Namespace: "prod"},
		SDKLanguage: svc.InstrumentableJava,
	}
	tracer := &Tracer{pidsFilter: fakeServiceFilter{current: map[uint32]map[app.PID]svc.Attrs{
		99: {55: service},
	}}}
	tracer.jvmGenerations.Store(app.PID(101), uint64(17))

	event, ignore, err := tracer.parseJVMRuntimeRecord(&ringbuf.Record{RawSample: rawPayload(
		BpfJvmRuntimeMetricsEvent{
			Timestamp:                12345,
			GlobalPid:                101,
			NsPid:                    55,
			PidNsId:                  99,
			LoadedClassCount:         11,
			TotalLoadedClassCount:    12,
			UnloadedClassCount:       13,
			ThreadCount:              14,
			DaemonThreadCount:        15,
			AvailableProcessorCount:  16,
			ProcessCpuTimeNs:         ^uint64(0),
			RecentCpuUtilizationBits: math.Float64bits(0.25),
		},
	)})

	require.NoError(t, err)
	assert.False(t, ignore)
	assert.Equal(t, service, event.Service)
	assert.Equal(t, app.PID(55), event.PID)
	assert.Equal(t, uint32(99), event.PIDNamespaceID)
	assert.Equal(t, uint64(17), event.Generation)
	assert.Equal(t, jvmruntime.JVMRuntimeValues{
		LoadedClassCount:        11,
		TotalLoadedClassCount:   12,
		UnloadedClassCount:      13,
		ThreadCount:             14,
		DaemonThreadCount:       15,
		AvailableProcessorCount: 16,
		ProcessCPUTimeNS:        -1,
		RecentCPUUtilization:    0.25,
	}, event.Values)
	assert.False(t, event.Time.IsZero())
}

func TestEnsureJVMRuntimeMetricGeneration(t *testing.T) {
	file := exec.New(exec.Init{
		Pid:     101,
		Service: svc.Attrs{SDKLanguage: svc.InstrumentableJava},
	})

	ensureJVMRuntimeMetricGeneration(file)
	first := file.RuntimeMetricGeneration(101)
	second := ensureJVMRuntimeMetricGeneration(file)

	assert.NotZero(t, first)
	assert.Equal(t, first, second)
}

// Ties the clang-compiled layout of struct nodejs_eventloop_event (via the
// bpf2go-generated type) to the size the hand-written mirror in
// pkg/ebpf/common assumes; TestNodejsEventLoopRawABI pins the same number on
// the Go side.
func TestRawNodejsEventLayoutUsesGeneratedBPFStruct(t *testing.T) {
	assert.Equal(t, 120, int(unsafe.Sizeof(BpfNodejsEventloopEvent{})))
}

func rawMemoryPoolPayload(t *testing.T, raw BpfJvmMemPoolGcEvent) []byte {
	t.Helper()

	return rawPayload(raw)
}

func rawPayload[T any](raw T) []byte {
	size := int(unsafe.Sizeof(raw))
	out := make([]byte, size)
	copy(out, unsafe.Slice((*byte)(unsafe.Pointer(&raw)), size))
	return out
}

func rawJVMString(value string) [jvmruntime.JVMRawStringLen]byte {
	var raw [jvmruntime.JVMRawStringLen]byte
	copy(raw[:], []byte(value))
	return raw
}

func readJVMTestBatch(t *testing.T, events <-chan []runtimemetrics.RuntimeMetricSnapshot) []runtimemetrics.RuntimeMetricSnapshot {
	t.Helper()

	select {
	case batch := <-events:
		return batch
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for JVM runtime events")
		return nil
	}
}

// The libruby probes sit on symbols the Ruby runtime exercises as a whole, so
// each symbol set must carry the Ruby version constraint that gates it.
func TestRubyUProbesAreVersionGated(t *testing.T) {
	tracer := &Tracer{}

	var rubyKeys []string
	for lib := range tracer.UProbes() {
		if strings.HasPrefix(lib, "libruby") {
			rubyKeys = append(rubyKeys, lib)
		}
	}

	assert.ElementsMatch(t, []string{"libruby[< 4.0]", "libruby[>= 4.0]"}, rubyKeys)
}

// the Go tracer reads the shared ring buffer when it starts first, and only dispatches internal events
func TestProcessEventsReachTheFilterWhicheverTracerReadsTheRingbuf(t *testing.T) {
	filter := &forkTrackingFilter{}
	tracer := &Tracer{cfg: &obi.Config{}, pidsFilter: filter}
	eventContext := ebpfcommon.NewEBPFEventContext()
	tracer.SetEventContext(eventContext)

	for _, eventType := range []uint8{ebpfcommon.EventTypeProcessFork, ebpfcommon.EventTypeProcessExec} {
		event := ebpfcommon.ProcessEvent{Type: eventType}
		raw := unsafe.Slice((*byte)(unsafe.Pointer(&event)), int(unsafe.Sizeof(event)))
		handled, err := eventContext.HandleInternalEvent(&ringbuf.Record{RawSample: raw})
		require.NoError(t, err)
		assert.True(t, handled)
	}

	assert.Equal(t, 1, filter.forks)
	assert.Equal(t, 1, filter.execs)
}

type forkTrackingFilter struct {
	fakeServiceFilter
	forks, execs int
}

func (f *forkTrackingFilter) AllowForkedChild(request.PidInfo, request.PidInfo, time.Duration) {
	f.forks++
}

func (f *forkTrackingFilter) EndForkedChild(request.PidInfo, time.Duration) { f.execs++ }

type fakeServiceFilter struct {
	current          map[uint32]map[app.PID]svc.Attrs
	currentPIDsCalls *int
	procPIDs         []app.PID
}

func (f fakeServiceFilter) AllowPID(app.PID, uint32, *exec.FileInfo, ebpfcommon.PIDType) {}
func (f fakeServiceFilter) BlockPID(app.PID, uint32)                                     {}
func (f fakeServiceFilter) ValidPID(app.PID, uint32, ebpfcommon.PIDType) bool            { return false }

func (f fakeServiceFilter) Filter(inputSpans []request.Span) []request.Span { return inputSpans }

func (f fakeServiceFilter) CurrentPIDs(ebpfcommon.PIDType) map[uint32]map[app.PID]svc.Attrs {
	if f.currentPIDsCalls != nil {
		(*f.currentPIDsCalls)++
	}
	return f.current
}

func (f fakeServiceFilter) ProcPIDs(ebpfcommon.PIDType) []app.PID { return f.procPIDs }
