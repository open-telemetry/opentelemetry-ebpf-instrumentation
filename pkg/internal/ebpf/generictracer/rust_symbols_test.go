// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package generictracer // import "go.opentelemetry.io/obi/pkg/internal/ebpf/generictracer"

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRustSymbolSelection(t *testing.T) {
	for name, kind := range map[string]rustProbeKind{
		"<rustls::conn::ConnectionCommon<T> as rustls::conn::connection::PlaintextSink>::write":                    rustlsWrite,
		"<rustls::conn::ConnectionCommon<T> as rustls::conn::PlaintextSink>::write_vectored":                       rustlsWriteVectored,
		"<rustls::conn::ConnectionCore<rustls::client::client_conn::ClientConnectionData>>::process_new_packets":   rustlsClientProcess,
		"<rustls::conn::ConnectionCommon<rustls::server::server_conn::ServerConnectionData>>::process_new_packets": rustlsServerLegacyProcess,
		"<rustls::vecbuf::ChunkVecBuffer>::read":                                                                   rustlsRead,
		"<rustls::conn::connection::Reader as std::io::Read>::read":                                                rustlsReaderRead,
		"<rustls::conn::connection::Reader>::into_first_chunk":                                                     rustlsChunk,
		"<rustls::vecbuf::ChunkVecBuffer>::consume_first_chunk":                                                    rustlsConsume,
		"<rustls::vecbuf::ChunkVecBuffer>::write_to":                                                               rustlsFlushBuffer,
		"<rustls::conn::CommonState>::write_tls":                                                                   rustlsFlush,
		"<rustls::conn::ConnectionCommon<rustls::client::client_conn::ClientConnectionData>>::write_tls":           rustlsFlushConnection,
		"<rustls::conn::ConnectionCommon<rustls::server::server_conn::ServerConnectionData>>::write_tls":           rustlsFlushConnection,
		"<tokio::runtime::scheduler::multi_thread::handle::Handle>::schedule_local":                                rustTaskScheduleLocal,
		"tokio::runtime::task::raw::poll::<T, S>":                                                                  rustTaskPoll,
		"<tokio::runtime::task::core::Cell<T, S>>::new":                                                            rustTaskNew,
		"<tokio::runtime::Runtime>::spawn::<F>":                                                                    rustTaskSpawn,
		"<tokio::runtime::thread_pool::Spawner>::spawn::<F>":                                                       rustTaskSpawn,
		"<tokio::runtime::basic_scheduler::Spawner>::spawn::<F>":                                                   rustTaskSpawn,
		"tokio::task::spawn::spawn::<F>":                                                                           rustTaskSpawnPublic,
		"<tokio::runtime::task::list::OwnedTasks<S>>::bind_inner":                                                  rustTaskBind,
		"<tokio::runtime::thread_pool::worker::Shared>::schedule":                                                  rustTaskSchedule,
		"<alloc::sync::Arc<tokio::runtime::basic_scheduler::Shared> as tokio::runtime::task::Schedule>::schedule":  rustTaskSchedule,
		"<tokio::runtime::scheduler::multi_thread::handle::Handle>::schedule_option_task_without_yield":            rustTaskPublish,
	} {
		actual, ok := rustSymbolKind(name)
		assert.True(t, ok, name)
		assert.Equal(t, kind, actual, name)
	}
	for _, name := range []string{
		"<rustls::conn::ConnectionCore<T>>::process_new_packets",
		"<rustls::vecbuf::ChunkVecBuffer>::read::{closure#0}",
		"<rustls::conn::ConnectionCommon<T> as rustls::conn::PlaintextSink>::write_all",
		"hyper::proto::h1::role::write_headers",
		"<h2::hpack::encoder::Encoder>::encode",
		"core::ptr::drop_glue::<tokio::runtime::task::raw::RawTask>",
		"<tokio::runtime::task::raw::RawTask>::poll",
		"<tokio::runtime::task::core::Cell<T, S>>::new::{closure#0}",
		"<tokio::runtime::Runtime>::spawn::<F>::{closure#0}",
		"<tokio::runtime::thread_pool::Spawner>::spawn::<F>::{closure#0}",
		"tokio::task::spawn::spawn::<F>::{closure#0}",
		"<tokio::runtime::scheduler::multi_thread::handle::Handle>::schedule_local::{closure#0}",
		"<tokio::runtime::task::list::OwnedTasks<S>>::bind::<F>",
		"<tokio::runtime::task::list::OwnedTasks<S>>::bind",
		"<tokio::runtime::task::list::OwnedTasks<S>>::bind_inner::{closure#0}",
		"<tokio::runtime::thread_pool::worker::Shared>::schedule::{closure#0}",
	} {
		_, ok := rustSymbolKind(name)
		assert.False(t, ok, name)
	}
}
