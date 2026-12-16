// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

type rustTestLink struct {
	closed bool
	closes int
}

func (l *rustTestLink) Close() error {
	l.closed = true
	l.closes++
	return nil
}

func TestRustPublicSpawnFallback(t *testing.T) {
	for name, runtimeSpawn := range map[string]bool{"missing runtime spawn": false, "runtime attachment fails": true} {
		t.Run(name, func(t *testing.T) {
			var symbols rustProbeSymbols
			symbols.addresses[rustTaskSpawnPublic] = []uint64{1}
			symbols.addresses[rustTaskSchedule] = []uint64{2}
			symbols.addresses[rustTaskScheduleLocal] = []uint64{4}
			if runtimeSpawn {
				symbols.addresses[rustTaskSpawn] = []uint64{3}
			}

			groups := planRustProbes(symbols, BpfRustlsConfigT{})
			require.Len(t, groups, 1)
			_, features, err := attachRustGroups(groups, func(alternative rustProbeSet) ([]io.Closer, error) {
				if len(alternative[rustTaskSpawn]) > 0 {
					return nil, errors.New("runtime spawn unavailable")
				}
				require.NotEmpty(t, alternative[rustTaskSpawnPublic])
				require.NotEmpty(t, alternative[rustTaskSchedule])
				require.NotEmpty(t, alternative[rustTaskScheduleLocal])
				return nil, nil
			})
			require.NoError(t, err)
			require.True(t, features["task-create"])
		})
	}
}

// A build can keep the allocation hook for some task types and not for others, so the
// spawn hooks attach next to it, not instead of it.
func TestRustSpawnHooksAttachWithAllocation(t *testing.T) {
	for name, kind := range map[string]rustProbeKind{"local": rustTaskBindLocal, "blocking": rustTaskSpawnBlocking} {
		t.Run(name, func(t *testing.T) {
			var symbols rustProbeSymbols
			symbols.addresses[rustTaskNew] = []uint64{1}
			symbols.addresses[kind] = []uint64{2}

			var attached []rustProbeSet
			_, features, err := attachRustGroups(planRustProbes(symbols, BpfRustlsConfigT{}), func(alternative rustProbeSet) ([]io.Closer, error) {
				attached = append(attached, alternative)
				return nil, nil
			})
			require.NoError(t, err)
			require.True(t, features["task-create"])
			require.Equal(t, []rustProbeSet{{rustTaskNew: {1}}, {kind: {2}}}, attached)
		})
	}
}

func TestRustlsProbeFallbacks(t *testing.T) {
	var symbols rustProbeSymbols
	for _, kind := range []rustProbeKind{rustlsFlush, rustlsFlushBuffer, rustlsRead, rustlsReaderRead, rustlsChunk, rustlsWrite} {
		symbols.addresses[kind] = []uint64{uint64(kind) + 1}
	}
	require.Empty(t, planRustProbes(symbols, BpfRustlsConfigT{}), "unknown layouts must not attach TLS probes")
	groups := planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1, TlsSendable: 32})
	var failedLinks []*rustTestLink
	var attached []rustProbeKind
	_, features, err := attachRustGroups(groups, func(alternative rustProbeSet) ([]io.Closer, error) {
		for kind := range alternative {
			if kind == rustlsFlush || kind == rustlsRead {
				l := &rustTestLink{}
				failedLinks = append(failedLinks, l)
				return []io.Closer{l}, errors.New("uprobe unavailable")
			}
			attached = append(attached, kind)
		}
		return nil, nil
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []rustProbeKind{rustlsFlushBuffer, rustlsReaderRead, rustlsWrite}, attached)
	require.Equal(t, map[string]bool{"tls-bind": true, "tls-read": true, "tls-write": true}, features)
	require.Len(t, failedLinks, 2)
	for _, l := range failedLinks {
		require.Equal(t, 1, l.closes, "close incomplete probe pairs before attaching the fallback")
	}
}

func TestRustlsFlushReceivers(t *testing.T) {
	for name, kind := range map[string]rustProbeKind{
		"<rustls::conn::CommonState>::write_tls":                                                         rustlsFlush,
		"<rustls::conn::ConnectionCommon<rustls::client::client_conn::ClientConnectionData>>::write_tls": rustlsFlushConnection,
		"<rustls::conn::ConnectionCommon<rustls::server::server_conn::ServerConnectionData>>::write_tls": rustlsFlushConnection,
	} {
		t.Run(name, func(t *testing.T) {
			actual, ok := rustSymbolKind(name)
			require.True(t, ok)
			var symbols rustProbeSymbols
			symbols.addresses[actual] = []uint64{1}
			symbols.addresses[rustlsFlushBuffer] = []uint64{2}
			groups := planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1, TlsCommon: 64, TlsSendable: 32})
			require.Len(t, groups, 1)
			require.Equal(t, []rustProbeAlternative{
				{feature: "tls-bind", probes: rustProbeSet{kind: {1}}},
				{feature: "tls-bind", probes: rustProbeSet{rustlsFlushBuffer: {2}}},
			}, groups[0].alternatives)
		})
	}
}

func TestRustlsReaderConsumeFallback(t *testing.T) {
	for _, name := range []string{
		"<rustls::conn::connection::Reader as std::io::BufRead>::consume",
		"<rustls::conn::connection::Reader as alloc::io::buf_read::BufRead>::consume",
	} {
		t.Run(name, func(t *testing.T) {
			kind, ok := rustSymbolKind(name)
			require.True(t, ok, "the retained Reader::consume must cover an inlined ChunkVecBuffer::consume_first_chunk")
			var symbols rustProbeSymbols
			symbols.addresses[rustlsChunk] = []uint64{1}
			symbols.addresses[kind] = []uint64{2}
			groups := planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1})
			require.Len(t, groups, 1)
			require.Equal(t, []rustProbeAlternative{
				{feature: "tls-read", probes: rustProbeSet{rustlsChunk: {1}, kind: {2}}},
			}, groups[0].alternatives)

			symbols.addresses[rustlsConsume] = []uint64{3}
			groups = planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1})
			require.Equal(t, []rustProbeAlternative{
				{feature: "tls-read", probes: rustProbeSet{rustlsChunk: {1}, rustlsConsume: {3}}},
				{feature: "tls-read", probes: rustProbeSet{rustlsChunk: {1}, kind: {2}}},
			}, groups[0].alternatives, "attach only one consume hook to avoid duplicate capture")
		})
	}
}

func TestRustlsInitialBinding(t *testing.T) {
	for role, process := range map[string][2]rustProbeKind{
		"client": {rustlsClientProcess, rustlsClientLegacyProcess},
		"server": {rustlsServerProcess, rustlsServerLegacyProcess},
	} {
		t.Run(role, func(t *testing.T) {
			for _, test := range []struct {
				name             string
				externalDeframer uint8
				core, legacy     bool
				flush            []rustProbeKind
				failed           []rustProbeKind
				sendable         uint32
				initialBinding   bool
			}{
				{name: "legacy wrapper cannot initialize", legacy: true},
				{name: "core without external deframer cannot initialize", core: true},
				{
					name: "all flush attachments fail", core: true, legacy: true,
					flush:  []rustProbeKind{rustlsFlushConnection, rustlsFlush, rustlsFlushBuffer},
					failed: []rustProbeKind{rustlsFlushConnection, rustlsFlush, rustlsFlushBuffer}, sendable: 32,
				},
				{
					name: "CommonState flush initializes", legacy: true,
					flush: []rustProbeKind{rustlsFlush}, initialBinding: true,
				},
				{
					name: "ConnectionCommon flush initializes", core: true,
					flush: []rustProbeKind{rustlsFlushConnection}, initialBinding: true,
				},
				{
					name: "buffer flush fallback initializes", legacy: true,
					flush:  []rustProbeKind{rustlsFlushConnection, rustlsFlush, rustlsFlushBuffer},
					failed: []rustProbeKind{rustlsFlushConnection, rustlsFlush}, sendable: 32, initialBinding: true,
				},
				{
					name: "buffer flush needs its offset", legacy: true,
					flush: []rustProbeKind{rustlsFlushBuffer},
				},
				{name: "external deframer initializes without flush", externalDeframer: 1, core: true, initialBinding: true},
				{name: "modern wrapper still needs flush", externalDeframer: 1, legacy: true},
				{
					name: "missing core falls back to refresh only", externalDeframer: 1, legacy: true,
					flush: []rustProbeKind{rustlsFlush}, failed: []rustProbeKind{rustlsFlush},
				},
				{
					name: "failed core falls back to refresh only", externalDeframer: 1, core: true, legacy: true,
					failed: []rustProbeKind{process[0]},
				},
				{
					name: "flush supports failed core fallback", externalDeframer: 1, core: true, legacy: true,
					failed: []rustProbeKind{process[0]}, flush: []rustProbeKind{rustlsFlush}, initialBinding: true,
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					var symbols rustProbeSymbols
					kinds := []rustProbeKind{rustlsRead, rustlsWrite}
					if test.core {
						kinds = append(kinds, process[0])
					}
					if test.legacy {
						kinds = append(kinds, process[1])
					}
					kinds = append(kinds, test.flush...)
					for _, kind := range kinds {
						symbols.addresses[kind] = []uint64{uint64(kind) + 1}
					}
					groups := planRustProbes(symbols, BpfRustlsConfigT{
						Enabled: 1, TlsExternalDeframer: test.externalDeframer, TlsSendable: test.sendable,
					})
					attempts := map[rustProbeKind]bool{}
					_, features, _ := attachRustGroups(groups, func(alternative rustProbeSet) ([]io.Closer, error) {
						for kind := range alternative {
							attempts[kind] = true
							if slices.Contains(test.failed, kind) {
								return nil, errors.New("uprobe unavailable")
							}
						}
						return nil, nil
					})
					require.True(t, features["tls-read"])
					require.True(t, features["tls-write"])
					require.Equal(t, test.initialBinding, features["tls-bind"],
						"refreshing an existing association must not enable Rustls capture by itself")
					coreAttached := test.core && !slices.Contains(test.failed, process[0])
					require.Equal(t, test.core, attempts[process[0]])
					require.Equal(t, test.legacy && !coreAttached, attempts[process[1]], "attach the wrapper only as a fallback")
					require.Equal(t, !coreAttached || test.externalDeframer == 0, features["tls-refresh"])
				})
			}
		})
	}
}

func TestRustlsIncompleteCaptureClosesLinks(t *testing.T) {
	for _, test := range []struct {
		name    string
		missing []rustProbeKind
		failed  []rustProbeKind
		keepTLS bool
	}{
		{name: "complete capture", keepTLS: true},
		{name: "binding symbols missing", missing: []rustProbeKind{rustlsFlush}},
		{name: "read symbols missing", missing: []rustProbeKind{rustlsRead}},
		{name: "both write hooks inlined", missing: []rustProbeKind{rustlsWrite, rustlsWriteVectored}},
		{name: "binding attachment fails", failed: []rustProbeKind{rustlsFlush}},
		{name: "read attachment fails", failed: []rustProbeKind{rustlsRead}},
		{name: "both write attachments fail", failed: []rustProbeKind{rustlsWrite, rustlsWriteVectored}},
		{name: "vectored write survives scalar inlining", missing: []rustProbeKind{rustlsWrite}, keepTLS: true},
		{name: "vectored write survives scalar attachment failure", failed: []rustProbeKind{rustlsWrite}, keepTLS: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			independent := []rustProbeKind{rustTaskPoll, rustTaskDealloc, rustHyperSend, rustHyperReceive, rustHyperDrop}
			symbols := rustProbeSymbols{hyperChannels: map[string]rustProbeSet{
				"request": {rustHyperSend: {100}, rustHyperReceive: {101}, rustHyperDrop: {102}},
			}}
			for _, kind := range []rustProbeKind{
				rustTaskPoll, rustTaskDealloc, rustlsClientLegacyProcess, rustlsServerLegacyProcess,
				rustlsFlush, rustlsRead, rustlsWrite, rustlsWriteVectored,
			} {
				if !slices.Contains(test.missing, kind) {
					symbols.addresses[kind] = []uint64{uint64(kind) + 1}
				}
			}
			groups := planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1})
			created := map[rustProbeKind][]*rustTestLink{}
			links, features, err := attachRustGroups(groups, func(probes rustProbeSet) ([]io.Closer, error) {
				var attached []io.Closer
				for kind := range probes {
					// A failed entry probe can leave an already attached return probe.
					first := &rustTestLink{}
					created[kind] = append(created[kind], first)
					attached = append(attached, first)
					if slices.Contains(test.failed, kind) {
						return attached, errors.New("entry probe unavailable")
					}
					second := &rustTestLink{}
					created[kind] = append(created[kind], second)
					attached = append(attached, second)
				}
				return attached, nil
			})
			if len(test.failed) > 0 {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			require.True(t, features["task-poll"])
			require.True(t, features["task-dealloc"])
			require.True(t, features["hyper:request"])
			var retained []io.Closer
			for kind, probes := range created {
				keep := slices.Contains(independent, kind) || (test.keepTLS && !slices.Contains(test.failed, kind))
				for _, probe := range probes {
					if keep {
						require.Zero(t, probe.closes, "keep usable probes attached: %v", kind)
						retained = append(retained, probe)
					} else {
						require.Equal(t, 1, probe.closes, "close unusable Rustls probes: %v", kind)
					}
				}
			}
			require.ElementsMatch(t, retained, links, "only retain links for usable capture")
			closeRustLinks(links)
			for _, probes := range created {
				for _, probe := range probes {
					require.Equal(t, 1, probe.closes, "process cleanup must not close discarded links again")
				}
			}
		})
	}
}

func TestRustHyperQueuePlan(t *testing.T) {
	symbols := rustProbeSymbols{hyperChannels: map[string]rustProbeSet{
		"paired":       {rustHyperSend: {1}, rustHyperReceive: {2}, rustHyperDrop: {3}},
		"no_cleanup":   {rustHyperSend: {4}, rustHyperReceive: {5}},
		"receive_only": {rustHyperReceive: {6}, rustHyperDrop: {7}},
	}}
	groups := planRustProbes(symbols, BpfRustlsConfigT{})
	require.Len(t, groups, 1)
	require.Equal(t, "hyper:paired", groups[0].alternatives[0].feature)
	require.Equal(t, []rustProbeAlternative{{feature: "hyper:paired", probes: rustProbeSet{rustHyperSend: {1}, rustHyperReceive: {2}, rustHyperDrop: {3}}}}, groups[0].alternatives)
}

func TestRustHyperPartialAttachment(t *testing.T) {
	symbols := rustProbeSymbols{hyperChannels: map[string]rustProbeSet{
		"request": {rustHyperSend: {1}, rustHyperReceive: {2}, rustHyperDrop: {5}},
	}}
	symbols.addresses[rustTaskPoll] = []uint64{3}
	symbols.addresses[rustTaskDealloc] = []uint64{4}
	symbols.addresses[rustlsFlush] = []uint64{6}
	symbols.addresses[rustlsRead] = []uint64{7}
	symbols.addresses[rustlsWrite] = []uint64{8}
	partial := &rustTestLink{}
	var retained []*rustTestLink
	links, features, err := attachRustGroups(planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1}), func(probes rustProbeSet) ([]io.Closer, error) {
		if len(probes[rustHyperSend]) > 0 {
			return []io.Closer{partial}, errors.New("sender unavailable")
		}
		link := &rustTestLink{}
		retained = append(retained, link)
		return []io.Closer{link}, nil
	})
	require.True(t, partial.closed)
	require.True(t, features["task-poll"])
	require.True(t, features["task-dealloc"])
	require.False(t, features["hyper:request"])
	require.Empty(t, missingRustlsFeatures(features))
	require.Len(t, links, len(retained))
	for _, link := range retained {
		require.False(t, link.closed, "a failed Hyper hook must not close Tokio or Rustls probes")
	}
	require.Error(t, err)
}

func TestRustHyperReceiveFallbacks(t *testing.T) {
	for _, receive := range []rustProbeKind{rustHyperUnboundedReceive, rustHyperChannelReceive, rustHyperListReceive} {
		for _, scope := range []rustProbeKind{rustHyperPollMessage, rustHyperWrite} {
			for _, cleanup := range []rustProbeKind{rustHyperDrop, rustHyperChannelDrop} {
				hooks := rustProbeSet{rustHyperSend: {1}, receive: {2}, scope: {3}, cleanup: {4}}
				symbols := rustProbeSymbols{hyperChannels: map[string]rustProbeSet{"request": hooks}}
				groups := planRustProbes(symbols, BpfRustlsConfigT{})
				require.Len(t, groups, 1)
				require.Equal(t, []rustProbeAlternative{{feature: "hyper:request", probes: hooks}}, groups[0].alternatives)
				delete(hooks, scope)
				require.Empty(t, planRustProbes(symbols, BpfRustlsConfigT{}), "lower receives require a normal-dispatch scope")
				hooks[scope] = []uint64{3}
				delete(hooks, cleanup)
				require.Empty(t, planRustProbes(symbols, BpfRustlsConfigT{}), "channel reuse requires cleanup")
			}
		}
	}
}

func TestRustHyperReceiveAttachmentFallback(t *testing.T) {
	hooks := rustProbeSet{
		rustHyperSend: {1}, rustHyperDrop: {2}, rustHyperWrite: {3},
		rustHyperReceive: {4}, rustHyperUnboundedReceive: {5}, rustHyperChannelReceive: {6}, rustHyperListReceive: {7},
	}
	symbols := rustProbeSymbols{hyperChannels: map[string]rustProbeSet{"request": hooks}}
	for index, selected := range []rustProbeKind{rustHyperReceive, rustHyperUnboundedReceive, rustHyperChannelReceive, rustHyperListReceive} {
		var failed []*rustTestLink
		calls := 0
		links, features, err := attachRustGroups(planRustProbes(symbols, BpfRustlsConfigT{}), func(alternative rustProbeSet) ([]io.Closer, error) {
			calls++
			link := &rustTestLink{}
			if len(alternative[selected]) == 0 {
				failed = append(failed, link)
				return []io.Closer{link}, errors.New("hook unavailable")
			}
			return []io.Closer{link}, nil
		})
		require.NoError(t, err)
		require.True(t, features["hyper:request"])
		require.Equal(t, index+1, calls, "stop after the first complete path")
		require.Len(t, links, 1)
		for _, link := range failed {
			require.True(t, link.closed, "remove partial probes before falling back")
		}
		require.False(t, links[0].(*rustTestLink).closed)
	}
}
