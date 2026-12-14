// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package prom

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/export/otel/perapp"
	ebpfconvenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/pipe/global"
)

func TestBPFStatsRuntimeDoesNotLeakFDsAcrossScrapes(t *testing.T) {
	collector := newPrivilegedTestCollector(t)
	loadTestPrograms(t, 1, ebpf.SocketFilter)

	previousGCPercent := debug.SetGCPercent(-1)
	t.Cleanup(func() {
		debug.SetGCPercent(previousGCPercent)
	})

	before := openFDCount(t)

	for range 10 {
		collector.getProbeMetrics()
	}

	require.Equal(t, before, openFDCount(t))
}

func TestGetProbeMetricsCachesProgramMetadataAndDiscoversNewIDs(t *testing.T) {
	collector := newPrivilegedTestCollector(t)
	firstProgram := loadTestPrograms(t, 1, ebpf.SocketFilter)[0]
	firstID := programID(t, firstProgram)

	metrics := collector.getProbeMetrics()

	firstCached, ok := collector.programCache[firstID]
	require.True(t, ok)
	requireProbeMetric(t, metrics, firstID, ebpf.SocketFilter, "metric_0")

	collector.getProbeMetrics()
	require.Same(t, firstCached, collector.programCache[firstID])

	require.NoError(t, firstProgram.Close())
	metrics = collector.getProbeMetrics()
	requireNoProbeMetric(t, metrics, firstID)
	_, ok = collector.programCache[firstID]
	require.False(t, ok)
	_, ok = collector.progs[firstID]
	require.False(t, ok)

	secondProgram := loadTestPrograms(t, 1, ebpf.SocketFilter)[0]
	secondID := programID(t, secondProgram)
	require.Greater(t, secondID, firstID)

	metrics = collector.getProbeMetrics()

	require.Contains(t, collector.programCache, secondID)
	requireProbeMetric(t, metrics, secondID, ebpf.SocketFilter, "metric_0")
}

func TestGetProbeMetricsReportsAllProgramTypes(t *testing.T) {
	collector := newPrivilegedTestCollector(t)
	xdpID := programID(t, loadTestPrograms(t, 1, ebpf.XDP)[0])
	cgroupID := programID(t, loadTestPrograms(t, 1, ebpf.CGroupSKB)[0])
	iterID := programID(t, loadIterProgram(t))

	metrics := collector.getProbeMetrics()

	requireProbeMetric(t, metrics, xdpID, ebpf.XDP, "metric_0")
	requireProbeMetric(t, metrics, cgroupID, ebpf.CGroupSKB, "metric_0")
	requireProbeMetric(t, metrics, iterID, ebpf.Tracing, "metric_iter")
}

func TestInternalCollectorReportsOnlyProgramsLoadedThroughLoadSpec(t *testing.T) {
	collector := newPrivilegedInternalCollector(t)
	ownedID := programID(t, loadOwnedProgram(t, socketFilterSpec("metric_owned")))
	// Held by this process like the eBPF profiler's programs in a Collector, but not
	// loaded through LoadSpec.
	otherID := programID(t, loadTestPrograms(t, 1, ebpf.SocketFilter)[0])

	metrics := collector.getProbeMetrics()

	requireProbeMetric(t, metrics, ownedID, ebpf.SocketFilter, "metric_owned")
	requireNoProbeMetric(t, metrics, otherID)
}

func TestInternalCollectorForgetsClosedPrograms(t *testing.T) {
	collector := newPrivilegedInternalCollector(t)
	program := loadOwnedProgram(t, socketFilterSpec("metric_owned"))
	id := programID(t, program)
	requireProbeMetric(t, collector.getProbeMetrics(), id, ebpf.SocketFilter, "metric_owned")

	require.NoError(t, program.Close())
	requireNoProbeMetric(t, collector.getProbeMetrics(), id)

	require.NotContains(t, ebpfconvenience.LoadedProgramIDs(), id)
	collector.getProbeMetrics()
	require.NotContains(t, collector.programCache, id)
	require.NotContains(t, collector.progs, id)
}

func TestInternalCollectorReportsOnlyMapsLoadedThroughLoadSpec(t *testing.T) {
	collector := newPrivilegedInternalCollector(t)
	ownedID := mapID(t, loadOwnedMap(t, "metric_owned", 1))
	// Held by this process like the eBPF profiler's maps in a Collector, but not loaded
	// through LoadSpec.
	otherID := mapID(t, loadTestMaps(t, 1, ebpf.LRUHash, 1)[0])

	metrics := collector.getMapMetrics()

	requireMapMetric(t, metrics, ownedID, "metric_owned", ebpf.LRUHash, 2, 1)
	requireNoMapMetric(t, metrics, otherID)
}

func TestInternalCollectorForgetsClosedMaps(t *testing.T) {
	collector := newPrivilegedInternalCollector(t)
	bpfMap := loadOwnedMap(t, "metric_owned", 1)
	id := mapID(t, bpfMap)
	requireMapMetric(t, collector.getMapMetrics(), id, "metric_owned", ebpf.LRUHash, 2, 1)

	require.NoError(t, bpfMap.Close())
	requireNoMapMetric(t, collector.getMapMetrics(), id)

	require.NotContains(t, ebpfconvenience.LoadedMapIDs(), id)
	collector.getMapMetrics()
	require.NotContains(t, collector.mapCache, id)
}

func TestInternalCollectorReportsIterators(t *testing.T) {
	collector := newPrivilegedInternalCollector(t)
	id := programID(t, loadOwnedProgram(t, iterSpec()))

	requireProbeMetric(t, collector.getProbeMetrics(), id, ebpf.Tracing, "metric_iter")
}

func TestCollectorShutdownClearsState(t *testing.T) {
	internalMetrics := imetrics.NewPrometheusReporter(
		&imetrics.InternalMetricsConfig{BpfMetricScrapeInterval: time.Hour},
		nil,
		prometheus.NewRegistry(),
	)
	collector := newInternalBPFCollector(
		&global.ContextInfo{Metrics: internalMetrics},
		&PrometheusConfig{},
		&perapp.GlobalMetricsConfig{},
	)
	program := loadOwnedProgram(t, socketFilterSpec("metric_owned"))
	id := programID(t, program)
	loadOwnedMap(t, "metric_owned", 1)

	collector.getProbeMetrics()
	collector.getMapMetrics()
	require.Contains(t, collector.programCache, id)
	require.NotEmpty(t, collector.progs)
	require.NotEmpty(t, collector.mapCache)

	ctx, cancel := context.WithCancel(t.Context())
	collector.startInternalMetrics(ctx)
	cancel()

	require.Eventually(t, func() bool {
		collector.mu.Lock()
		defer collector.mu.Unlock()
		return len(collector.programCache) == 0 &&
			len(collector.mapCache) == 0 &&
			len(collector.progs) == 0
	}, time.Second, 10*time.Millisecond)
	_, err := program.Info()
	require.NoError(t, err)
}

func TestGetMapMetricsCachesMetadataAndEvictsMissingMaps(t *testing.T) {
	collector := newPrivilegedTestCollector(t)
	supportedMap := loadTestMaps(t, 1, ebpf.LRUHash, 3)[0]
	unsupportedMap := loadTestMaps(t, 1, ebpf.Hash, 1)[0]
	supportedID := mapID(t, supportedMap)
	unsupportedID := mapID(t, unsupportedMap)

	metrics := collector.getMapMetrics()

	supportedCached, ok := collector.mapCache[supportedID]
	require.True(t, ok)
	require.True(t, supportedCached.supported)
	unsupportedCached, ok := collector.mapCache[unsupportedID]
	require.True(t, ok)
	require.False(t, unsupportedCached.supported)
	require.Equal(t, ebpf.Hash.String(), unsupportedCached.mapType)
	require.Equal(t, "metric_0", unsupportedCached.mapName)
	require.Equal(t, fmt.Sprintf("%d", unsupportedID), unsupportedCached.mapID)
	require.Equal(t, 2, unsupportedCached.maxEntries)
	requireMapMetric(t, metrics, supportedID, "metric_0", ebpf.LRUHash, 6, 3)

	collector.getMapMetrics()
	require.Same(t, supportedCached, collector.mapCache[supportedID])
	require.Same(t, unsupportedCached, collector.mapCache[unsupportedID])

	require.NoError(t, supportedMap.Close())
	require.NoError(t, unsupportedMap.Close())
	collector.getMapMetrics()

	_, ok = collector.mapCache[supportedID]
	require.False(t, ok)
	_, ok = collector.mapCache[unsupportedID]
	require.False(t, ok)
}

func BenchmarkGetProbeMetrics(b *testing.B) {
	for _, count := range []int{50, 500} {
		b.Run(fmt.Sprintf("programs=%d", count), func(b *testing.B) {
			loadTestPrograms(b, count, ebpf.SocketFilter)
			collector := newPrivilegedTestCollector(b)
			collector.getProbeMetrics()

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				collector.getProbeMetrics()
			}
		})
		runtime.GC()
	}
}

func BenchmarkGetMapMetrics(b *testing.B) {
	for _, count := range []int{50, 500} {
		b.Run(fmt.Sprintf("maps=%d", count), func(b *testing.B) {
			loadTestMaps(b, count, ebpf.LRUHash, 16)
			collector := newPrivilegedTestCollector(b)
			collector.getMapMetrics()

			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				collector.getMapMetrics()
			}
		})
	}
}

func newPrivilegedTestCollector(tb testing.TB) *BPFCollector {
	tb.Helper()

	collector := newCollector(
		&global.ContextInfo{},
		&PrometheusConfig{},
		&perapp.GlobalMetricsConfig{},
		false,
	)
	tb.Cleanup(collector.close)
	return collector
}

func newPrivilegedInternalCollector(tb testing.TB) *BPFCollector {
	tb.Helper()

	collector := newInternalBPFCollector(
		&global.ContextInfo{},
		&PrometheusConfig{},
		&perapp.GlobalMetricsConfig{},
	)
	tb.Cleanup(collector.close)
	return collector
}

func loadTestPrograms(tb testing.TB, count int, programType ebpf.ProgramType) []*ebpf.Program {
	tb.Helper()

	programs := make([]*ebpf.Program, 0, count)
	for index := range count {
		program, err := ebpf.NewProgram(&ebpf.ProgramSpec{
			Name:         fmt.Sprintf("metric_%d", index),
			Type:         programType,
			License:      "Dual MIT/GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		})
		require.NoError(tb, err)
		programs = append(programs, program)
	}
	tb.Cleanup(func() {
		for _, program := range programs {
			_ = program.Close()
		}
	})

	return programs
}

// loadOwnedProgram loads a program the way OBI's tracers do, so the registry records it.
func loadOwnedProgram(tb testing.TB, spec *ebpf.ProgramSpec) *ebpf.Program {
	tb.Helper()

	var objects struct {
		Program *ebpf.Program `ebpf:"owned"`
	}
	collection := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"owned": spec}}
	var mu sync.Mutex
	require.NoError(tb, ebpfconvenience.LoadSpec(collection, &objects, nil, map[string]*ebpf.Map{}, &mu, "", nil))
	tb.Cleanup(func() {
		_ = objects.Program.Close()
	})

	return objects.Program
}

// loadOwnedMap loads an LRU hash map the way OBI's tracers do, so the registry records it.
func loadOwnedMap(tb testing.TB, name string, entries int) *ebpf.Map {
	tb.Helper()

	var objects struct {
		Map *ebpf.Map `ebpf:"owned"`
	}
	collection := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{"owned": {
		Name:       name,
		Type:       ebpf.LRUHash,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: uint32(entries * 2),
	}}}
	var mu sync.Mutex
	require.NoError(tb, ebpfconvenience.LoadSpec(collection, &objects, nil, map[string]*ebpf.Map{}, &mu, "", nil))
	tb.Cleanup(func() {
		_ = objects.Map.Close()
	})

	for entry := range entries {
		require.NoError(tb, objects.Map.Put(uint32(entry), uint32(entry)))
	}

	return objects.Map
}

func socketFilterSpec(name string) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Name:         name,
		Type:         ebpf.SocketFilter,
		License:      "Dual MIT/GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	}
}

func iterSpec() *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Name:         "metric_iter",
		Type:         ebpf.Tracing,
		AttachType:   ebpf.AttachTraceIter,
		AttachTo:     "bpf_map",
		License:      "Dual MIT/GPL",
		Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
	}
}

func loadIterProgram(tb testing.TB) *ebpf.Program {
	tb.Helper()

	program, err := ebpf.NewProgram(iterSpec())
	require.NoError(tb, err)
	tb.Cleanup(func() {
		_ = program.Close()
	})

	return program
}

func loadTestMaps(tb testing.TB, count int, mapType ebpf.MapType, entries int) []*ebpf.Map {
	tb.Helper()

	maps := make([]*ebpf.Map, 0, count)
	for index := range count {
		bpfMap, err := ebpf.NewMap(&ebpf.MapSpec{
			Name:       fmt.Sprintf("metric_%d", index),
			Type:       mapType,
			KeySize:    4,
			ValueSize:  4,
			MaxEntries: uint32(entries * 2),
		})
		require.NoError(tb, err)
		maps = append(maps, bpfMap)

		for entry := range entries {
			require.NoError(tb, bpfMap.Put(uint32(entry), uint32(entry)))
		}
	}
	tb.Cleanup(func() {
		for _, bpfMap := range maps {
			_ = bpfMap.Close()
		}
	})

	return maps
}

func openFDCount(t *testing.T) int {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")
	require.NoError(t, err)
	return len(entries)
}

func programID(tb testing.TB, program *ebpf.Program) ebpf.ProgramID {
	tb.Helper()

	info, err := program.Info()
	require.NoError(tb, err)
	id, ok := info.ID()
	require.True(tb, ok)
	return id
}

func mapID(tb testing.TB, bpfMap *ebpf.Map) ebpf.MapID {
	tb.Helper()

	info, err := bpfMap.Info()
	require.NoError(tb, err)
	id, ok := info.ID()
	require.True(tb, ok)
	return id
}

func requireProbeMetric(
	t *testing.T,
	metrics []ProbeMetrics,
	id ebpf.ProgramID,
	programType ebpf.ProgramType,
	name string,
) {
	t.Helper()

	idString := fmt.Sprintf("%d", id)
	for _, metric := range metrics {
		if metric.probeID == idString {
			require.Equal(t, programType.String(), metric.probeType)
			require.Equal(t, name, metric.probeName)
			return
		}
	}
	require.Failf(t, "probe metric not found", "program ID %d", id)
}

func requireNoProbeMetric(t *testing.T, metrics []ProbeMetrics, id ebpf.ProgramID) {
	t.Helper()

	idString := fmt.Sprintf("%d", id)
	for _, metric := range metrics {
		if metric.probeID == idString {
			require.Failf(t, "unexpected probe metric", "program ID %d", id)
		}
	}
}

func requireNoMapMetric(t *testing.T, metrics []BpfMapMetrics, id ebpf.MapID) {
	t.Helper()

	idString := fmt.Sprintf("%d", id)
	for _, metric := range metrics {
		if metric.mapID == idString {
			require.Failf(t, "unexpected map metric", "map ID %d", id)
		}
	}
}

func requireMapMetric(
	t *testing.T,
	metrics []BpfMapMetrics,
	id ebpf.MapID,
	name string,
	mapType ebpf.MapType,
	maxEntries int,
	entries uint64,
) {
	t.Helper()

	idString := fmt.Sprintf("%d", id)
	for _, metric := range metrics {
		if metric.mapID == idString {
			require.Equal(t, name, metric.mapName)
			require.Equal(t, mapType.String(), metric.mapType)
			require.Equal(t, maxEntries, metric.maxEntries)
			require.Equal(t, entries, metric.entries)
			return
		}
	}
	require.Failf(t, "map metric not found", "map ID %d", id)
}
