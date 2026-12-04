// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

type rustTestLink struct{ closed bool }

func (l *rustTestLink) Close() error { l.closed = true; return nil }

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
			_, features, err := attachRustGroups(groups, func(alternative rustProbeAlternative) ([]io.Closer, error) {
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

func TestRustlsProbeFallbacks(t *testing.T) {
	var symbols rustProbeSymbols
	for _, kind := range []rustProbeKind{rustlsFlush, rustlsFlushBuffer, rustlsRead, rustlsReaderRead, rustlsChunk, rustlsWrite} {
		symbols.addresses[kind] = []uint64{uint64(kind) + 1}
	}
	require.Empty(t, planRustProbes(symbols, BpfRustlsConfigT{}), "unknown layouts must not attach TLS probes")
	groups := planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1, TlsSendable: 32})
	var failedLinks []*rustTestLink
	var attached []rustProbeKind
	_, features, err := attachRustGroups(groups, func(alternative rustProbeAlternative) ([]io.Closer, error) {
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
		require.True(t, l.closed, "close incomplete probe pairs before attaching the fallback")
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
				{kind: {1}},
				{rustlsFlushBuffer: {2}},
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
			require.Equal(t, "tls-read", groups[0].feature)
			require.Equal(t, []rustProbeAlternative{{rustlsChunk: {1}, kind: {2}}}, groups[0].alternatives)

			symbols.addresses[rustlsConsume] = []uint64{3}
			groups = planRustProbes(symbols, BpfRustlsConfigT{Enabled: 1})
			require.Equal(t, []rustProbeAlternative{
				{rustlsChunk: {1}, rustlsConsume: {3}},
				{rustlsChunk: {1}, kind: {2}},
			}, groups[0].alternatives, "attach only one consume hook to avoid duplicate capture")
		})
	}
}
