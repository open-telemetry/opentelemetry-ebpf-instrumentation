// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full};
use hyper::{body::Incoming, Request, Response, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{convert::Infallible, sync::Arc};
use tokio::{net::TcpListener, sync::Mutex};
#[cfg(feature = "rustls_020")]
use tokio_rustls_020 as tokio_rustls;
#[cfg(feature = "rustls_021")]
use tokio_rustls_021 as tokio_rustls;
#[cfg(feature = "rustls_022")]
use tokio_rustls_022 as tokio_rustls;
#[cfg(feature = "rustls_023")]
use tokio_rustls_023 as tokio_rustls;

#[cfg(any(feature = "rustls_022", feature = "rustls_023"))]
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
#[cfg(any(feature = "rustls_020", feature = "rustls_021"))]
use tokio_rustls::rustls::{Certificate, PrivateKey, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};

enum Client {
    Http1(Mutex<hyper::client::conn::http1::SendRequest<Empty<Bytes>>>),
    Http2(Mutex<hyper::client::conn::http2::SendRequest<Empty<Bytes>>>),
}

async fn fetch(request: Request<Incoming>, downstream: &str) {
    static CLIENT: tokio::sync::OnceCell<Client> = tokio::sync::OnceCell::const_new();
    let uri: Uri = downstream.parse().unwrap();
    let client = CLIENT
        .get_or_init(|| async {
            let cert = std::fs::read(std::env::var("OBI_RUST_CA").unwrap()).unwrap();
            let mut roots = RootCertStore::empty();
            #[cfg(any(feature = "rustls_020", feature = "rustls_021"))]
            roots.add(&Certificate(cert)).unwrap();
            #[cfg(any(feature = "rustls_022", feature = "rustls_023"))]
            roots.add(CertificateDer::from(cert)).unwrap();
            let builder = ClientConfig::builder();
            #[cfg(any(feature = "rustls_020", feature = "rustls_021"))]
            let builder = builder.with_safe_defaults();
            let mut config = builder.with_root_certificates(roots).with_no_client_auth();
            config.alpn_protocols = vec![alpn()];
            let socket =
                tokio::net::TcpStream::connect((uri.host().unwrap(), uri.port_u16().unwrap()))
                    .await
                    .unwrap();
            // Rustls 0.20 only verifies DNS names; the test certificate covers localhost.
            let name = ServerName::try_from("localhost").unwrap();
            let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, socket)
                .await
                .unwrap();
            let io = TokioIo::new(stream);
            if http2() {
                let (sender, connection) =
                    hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
                        .await
                        .unwrap();
                tokio::spawn(async move { connection.await.unwrap() });
                Client::Http2(Mutex::new(sender))
            } else {
                let (sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
                tokio::spawn(async move { connection.await.unwrap() });
                Client::Http1(Mutex::new(sender))
            }
        })
        .await;
    let path = request.uri().path_and_query().unwrap().as_str();
    let target = if http2() {
        format!("{downstream}{path}")
    } else {
        path.to_owned()
    };
    let mut outgoing = Request::builder()
        .uri(target)
        .header("host", uri.authority().unwrap().as_str());
    if let Some(parent) = request.headers().get("x-application-traceparent") {
        outgoing = outgoing.header("traceparent", parent);
    }
    let outgoing = outgoing.body(Empty::new()).unwrap();
    let response = match client {
        Client::Http1(sender) => {
            let mut sender = sender.lock().await;
            sender.ready().await.unwrap();
            sender.send_request(outgoing).await.unwrap()
        }
        Client::Http2(sender) => {
            let mut sender = sender.lock().await;
            sender.ready().await.unwrap();
            let response = sender.send_request(outgoing);
            drop(sender);
            response.await.unwrap()
        }
    };
    response.into_body().collect().await.unwrap();
}

fn http2() -> bool {
    std::env::var_os("OBI_RUST_H2").is_some()
}

fn alpn() -> Vec<u8> {
    if http2() {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }
}

async fn fixture_listener() -> TcpListener {
    // The generic trace map drops the lower sorted port. Keep the listener below
    // EPHEMERAL_PORT_MIN so concurrent clients retain distinct trace keys.
    for port in 18080..18180 {
        match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => return listener,
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(err) => panic!("failed to bind Rustls fixture: {err}"),
        }
    }
    panic!("no available Rustls fixture port in 18080..18180");
}

async fn serve() {
    let listener = fixture_listener().await;
    let downstream = Arc::new(std::env::args().nth(1).expect("downstream URL"));
    let cert = std::fs::read(std::env::var("OBI_RUST_CERT").unwrap()).unwrap();
    let key = std::fs::read(std::env::var("OBI_RUST_KEY").unwrap()).unwrap();
    let builder = ServerConfig::builder();
    #[cfg(any(feature = "rustls_020", feature = "rustls_021"))]
    let builder = builder.with_safe_defaults();
    #[cfg(any(feature = "rustls_020", feature = "rustls_021"))]
    let (cert, key) = (Certificate(cert), PrivateKey(key));
    #[cfg(any(feature = "rustls_022", feature = "rustls_023"))]
    let (cert, key) = (
        CertificateDer::from(cert),
        PrivateKeyDer::try_from(key).unwrap(),
    );
    let mut config = builder
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    config.alpn_protocols = vec![alpn()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    println!("READY {}", listener.local_addr().unwrap());
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let downstream = downstream.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let stream = acceptor.accept(stream).await.unwrap();
            #[cfg(feature = "rustls_023")]
            let stream = {
                let mut stream = stream;
                if std::env::var_os("OBI_RUST_KEY_UPDATE").is_some() {
                    stream.get_mut().1.refresh_traffic_keys().unwrap();
                }
                stream
            };
            let service = hyper::service::service_fn(move |request: Request<Incoming>| {
                let downstream = downstream.clone();
                async move {
                    fetch(request, &downstream).await;
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                }
            });
            if http2() {
                hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            } else {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            }
        });
    }
}

fn main() {
    let mut builder = if std::env::var_os("OBI_RUST_CURRENT_THREAD").is_some() {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(4);
        builder
    };
    builder.enable_all().build().unwrap().block_on(serve());
}
