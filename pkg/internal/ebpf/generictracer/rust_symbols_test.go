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

func TestRustSpawnHookSymbols(t *testing.T) {
	for name, kind := range map[string]rustProbeKind{
		"<tokio::runtime::task::list::LocalOwnedTasks<S>>::bind::<T>":                                                                    rustTaskBindLocal,
		"<tokio::runtime::task::list::LocalOwnedTasks<alloc::sync::Arc<tokio::task::local::Shared>>>::bind::<app::handler::{closure#0}>": rustTaskBindLocal,
		"<tokio::runtime::blocking::pool::Spawner>::spawn_task":                                                                          rustTaskSpawnBlocking,
		"<hyper::client::dispatch::Sender<http::request::Request<B>, R>>::send":                                                          rustHyperSend,
		"<rustls::conn::CommonState>::write_tls":                                                                                         rustlsFlush,
	} {
		actual, ok := rustSymbolKind(name)
		assert.True(t, ok, name)
		assert.Equal(t, kind, actual, name)
	}
	for _, name := range []string{
		"<tokio::runtime::task::list::LocalOwnedTasks<S>>::bind::<T>::{closure#0}",
		"<tokio::runtime::task::list::LocalOwnedTasks<S>>::with_inner::<<tokio::runtime::task::list::LocalOwnedTasks<S>>::bind<T>::{closure#0}, ()>",
		"<tokio::runtime::task::list::LocalOwnedTasks<S>>::close_and_shutdown_all",
		"<tokio::runtime::task::list::OwnedTasks<S>>::bind::<T>",
		"tokio::task::local::spawn_local::<F>",
		"tokio::task::local::spawn_local_inner::<F>",
		"<tokio::task::local::LocalSet>::spawn_local::<F>",
		"<tokio::task::local::Context>::spawn::<F>",
		"<tokio::task::local::Shared>::schedule",
		"<alloc::sync::Arc<tokio::task::local::Shared> as tokio::runtime::task::Schedule>::schedule",
		"<tokio::runtime::blocking::pool::Spawner>::spawn_task::{closure#0}",
		"<tokio::runtime::blocking::pool::Spawner>::spawn_thread",
		"<tokio::runtime::blocking::sharded::ShardedImpl>::spawn_task::<F>",
		"tokio::runtime::blocking::pool::spawn_blocking::<F, R>",
		"<hyper::proto::h2::client::ClientTask<B, E, T>>::poll_pipe::{closure#0}",
		"<rustls::conn::ConnectionCommon<T>>::complete_io::<S>",
	} {
		_, ok := rustSymbolKind(name)
		assert.False(t, ok, name)
	}
}

func TestRustHyperQueueSymbols(t *testing.T) {
	const channel = "http::request::Request<http_body_util::combinators::BoxBody<bytes::bytes::Bytes, hyper::error::Error>>, http::response::Response<hyper::body::incoming::Incoming>"
	for name, want := range map[string]rustProbeKind{
		"<hyper::client::dispatch::Sender<" + channel + ">>::try_send":                        rustHyperSend,
		"<hyper::client::dispatch::Sender<" + channel + ">>::send":                            rustHyperSend,
		"<hyper::client::dispatch::Receiver<" + channel + ">>::poll_recv":                     rustHyperReceive,
		"<hyper::client::dispatch::Receiver<" + channel + "> as core::ops::drop::Drop>::drop": rustHyperDrop,
		"core::ptr::drop_glue::<hyper::client::dispatch::Receiver<" + channel + ">>":          rustHyperDrop,
		"core::ptr::drop_in_place::<hyper::client::dispatch::Receiver<" + channel + ">>":      rustHyperDrop,
	} {
		got, ok := rustSymbolKind(name)
		assert.True(t, ok, name)
		assert.Equal(t, want, got)
		assert.Equal(t, channel, rustHyperChannel(name))
	}
	for _, name := range []string{
		"<hyper::client::dispatch::UnboundedSender<" + channel + ">>::try_send",
		"<hyper::client::dispatch::Receiver<" + channel + ">>::try_recv",
		"<hyper::client::dispatch::Sender<u64, u64>>::send",
		"<hyper::client::dispatch::Sender<http::request::Request<Missing",
	} {
		_, ok := rustSymbolKind(name)
		assert.False(t, ok, name)
	}
}

func TestRustHyperFallbackSymbols(t *testing.T) {
	const body = "http_body_util::combinators::BoxBody<bytes::bytes::Bytes, hyper::error::Error>"
	const channel = "http::request::Request<" + body + ">, http::response::Response<hyper::body::incoming::Incoming>"
	const envelope = "hyper::client::dispatch::Envelope<" + channel + ">"
	for name, want := range map[string]rustProbeKind{
		"<tokio::sync::mpsc::unbounded::UnboundedReceiver<" + envelope + ">>::poll_recv":                                                                                                       rustHyperUnboundedReceive,
		"<tokio::sync::mpsc::chan::Rx<" + envelope + ", tokio::sync::mpsc::unbounded::Semaphore>>::recv":                                                                                       rustHyperChannelReceive,
		"<tokio::sync::mpsc::list::Rx<" + envelope + ">>::pop":                                                                                                                                 rustHyperListReceive,
		"<hyper::proto::h1::dispatch::Dispatcher<hyper::proto::h1::dispatch::Client<" + body + ">, " + body + ", reqwest::connect::sealed::Conn, hyper::proto::h1::role::Client>>::poll_write": rustHyperWrite,
		"<hyper::proto::h1::dispatch::Client<" + body + "> as hyper::proto::h1::dispatch::Dispatch>::poll_msg":                                                                                 rustHyperPollMessage,
		"<tokio::sync::mpsc::chan::Rx<" + envelope + ", tokio::sync::mpsc::unbounded::Semaphore> as core::ops::drop::Drop>::drop":                                                              rustHyperChannelDrop,
	} {
		actual, ok := rustSymbolKind(name)
		assert.True(t, ok, name)
		assert.Equal(t, want, actual, name)
		assert.Equal(t, channel, rustHyperChannel(name), name)
	}
	for _, name := range []string{
		"<tokio::sync::mpsc::chan::Rx<" + envelope + ", tokio::sync::mpsc::bounded::Semaphore>>::recv",
		"<tokio::sync::mpsc::list::Rx<u64>>::pop",
		"<tokio::sync::mpsc::chan::Rx<" + envelope + ", tokio::sync::mpsc::unbounded::Semaphore>>::recv_many",
		"<tokio::sync::mpsc::unbounded::UnboundedReceiver<" + envelope + ">>::try_recv",
		"<hyper::proto::h1::dispatch::Dispatcher<hyper::proto::h1::dispatch::Server<S>, B, I, hyper::proto::h1::role::Server>>::poll_write",
		"<hyper::proto::h1::dispatch::Client<" + body + "> as hyper::proto::h1::dispatch::Dispatch>::poll_msg::{closure#0}",
	} {
		_, ok := rustSymbolKind(name)
		assert.False(t, ok, name)
	}
}

func TestRustHyperChannelFunctionType(t *testing.T) {
	const channel = "http::request::Request<app::Body<fn() -> bytes::Bytes>>, http::response::Response<hyper::body::Incoming>"
	assert.Equal(t, channel, rustHyperChannel("<hyper::client::dispatch::Sender<"+channel+">>::send"))
}
