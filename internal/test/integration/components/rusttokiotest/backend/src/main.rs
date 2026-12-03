// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Downstream service of the Tokio A/B suites: listens on the port given as its only
//! argument and answers any path with the `traceparent` it received.

use axum::http::{HeaderMap, Uri};
use axum::Router;

async fn ping(uri: Uri, headers: HeaderMap) -> String {
    let traceparent = headers
        .get("traceparent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("(none)");
    println!("backend {} traceparent={}", uri.path(), traceparent);
    format!("pong traceparent={}", traceparent)
}

#[tokio::main]
async fn main() {
    let port = std::env::args().nth(1).expect("usage: backend <port>");
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port))
        .await
        .unwrap();
    axum::serve(listener, Router::new().fallback(ping))
        .await
        .unwrap();
}
