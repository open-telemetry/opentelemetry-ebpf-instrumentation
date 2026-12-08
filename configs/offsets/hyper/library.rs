// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
use hyper::{
    body::{Body, Bytes, Frame},
    rt::{Read, ReadBufCursor, Write},
    Request,
};
use std::{
    convert::Infallible,
    future::Future,
    hint::black_box,
    pin::Pin,
    task::{Context, Poll, Waker},
};

struct Io;
impl Read for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}
impl Write for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
#[repr(align(256))]
struct Aligned([u8; 512]);
impl Body for Aligned {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        black_box(&self.0);
        Poll::Ready(None)
    }
}
fn measure<B: Body + Unpin + 'static>(body: B)
where
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut cx = Context::from_waker(Waker::noop());
    let mut handshake = Box::pin(hyper::client::conn::http1::handshake::<_, B>(Io));
    if let Poll::Ready(Ok((mut sender, connection))) = handshake.as_mut().poll(&mut cx) {
        let mut response = Box::pin(sender.send_request(Request::new(body)));
        let _ = black_box(response.as_mut().poll(&mut cx));
        let _ = black_box(Box::pin(connection).as_mut().poll(&mut cx));
    }
}
struct Empty;
impl Body for Empty {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(None)
    }
}
fn main() {
    measure(Aligned([0; 512]));
    measure(Empty);
}
