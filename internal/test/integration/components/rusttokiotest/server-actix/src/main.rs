// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! actix-web: one current-thread Tokio runtime per worker thread, each inside a
//! LocalSet, so a task never leaves the thread that created it. Same A/B contract as
//! the axum server: every shape has two routes with their own backend path.

use std::future::Future;
use std::sync::OnceLock;

use actix_web::{web, App, HttpResponse, HttpServer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// One backend process per port.
const BACKEND_1: &str = "127.0.0.1:8093";
const BACKEND_2: &str = "127.0.0.1:8094";

type CallResult = Result<String, String>;

fn respond(result: CallResult) -> HttpResponse {
    match result {
        Ok(body) => HttpResponse::Ok().body(body),
        Err(e) => HttpResponse::InternalServerError().body(e),
    }
}

fn url(addr: &str, path: &str) -> String {
    format!("http://{}{}", addr, path)
}

// A client per call: hyper spawns the connection task inside the calling task.
async fn call(addr: &str, path: &str) -> CallResult {
    let response = reqwest::get(url(addr, path))
        .await
        .map_err(|e| e.to_string())?;
    response.text().await.map_err(|e| e.to_string())
}

// One client for all workers: a pooled connection task stays on the runtime that
// opened it and writes the calls of later requests, from any worker.
async fn call_pooled(addr: &str, path: &str) -> CallResult {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

    let client = CLIENT.get_or_init(reqwest::Client::new);
    let response = client
        .get(url(addr, path))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    response.text().await.map_err(|e| e.to_string())
}

// The calling task writes the request on its own socket, so no connection task is
// involved. Connection: close keeps the socket out of any pool.
async fn call_raw(addr: &str, path: &str) -> CallResult {
    let mut socket = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, addr
    );
    socket
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut response = Vec::new();
    socket
        .read_to_end(&mut response)
        .await
        .map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&response).into_owned())
}

// Runs the call on a task spawned on the worker's runtime.
async fn spawned(call: impl Future<Output = CallResult> + Send + 'static) -> CallResult {
    let task = tokio::spawn(async move {
        tokio::task::yield_now().await;
        call.await
    });
    task.await.unwrap_or_else(|e| Err(e.to_string()))
}

// Runs the call on a task spawned on the worker's LocalSet.
async fn spawned_local(call: impl Future<Output = CallResult> + 'static) -> CallResult {
    let task = tokio::task::spawn_local(async move {
        tokio::task::yield_now().await;
        call.await
    });
    task.await.unwrap_or_else(|e| Err(e.to_string()))
}

// The handler makes the call inside the connection's dispatcher task, the one that
// read the request.
async fn direct(addr: &'static str, path: &'static str) -> HttpResponse {
    respond(call(addr, path).await)
}

async fn spawn(addr: &'static str, path: &'static str) -> HttpResponse {
    respond(spawned(call(addr, path)).await)
}

async fn local(addr: &'static str, path: &'static str) -> HttpResponse {
    respond(spawned_local(call_raw(addr, path)).await)
}

// spawn_local, then tokio::spawn inside it: two levels mixing both spawn kinds.
async fn nested(addr: &'static str, path: &'static str) -> HttpResponse {
    respond(spawned_local(spawned(call(addr, path))).await)
}

async fn pooled(addr: &'static str, path: &'static str) -> HttpResponse {
    respond(call_pooled(addr, path).await)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            .route("/direct-a", web::get().to(|| direct(BACKEND_1, "/ping-a")))
            .route("/direct-b", web::get().to(|| direct(BACKEND_2, "/ping-b")))
            .route("/spawn-a", web::get().to(|| spawn(BACKEND_1, "/ping-c")))
            .route("/spawn-b", web::get().to(|| spawn(BACKEND_2, "/ping-d")))
            .route("/local-a", web::get().to(|| local(BACKEND_1, "/ping-e")))
            .route("/local-b", web::get().to(|| local(BACKEND_2, "/ping-f")))
            .route("/nested-a", web::get().to(|| nested(BACKEND_1, "/ping-g")))
            .route("/nested-b", web::get().to(|| nested(BACKEND_2, "/ping-h")))
            .route("/pool-a", web::get().to(|| pooled(BACKEND_1, "/ping-i")))
            .route("/pool-b", web::get().to(|| pooled(BACKEND_2, "/ping-j")))
    })
    .workers(4)
    .bind(("0.0.0.0", 8092))?
    .run()
    .await
}
