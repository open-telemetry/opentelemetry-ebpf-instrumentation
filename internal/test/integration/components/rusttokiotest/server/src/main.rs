// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Axum on a multi-thread, work-stealing Tokio runtime. Each route makes one backend
//! call through a different Tokio shape and returns the backend's answer, which holds
//! the traceparent the call carried. Every shape has an A and a B route with their own
//! backend path.

use std::future::Future;
use std::sync::{mpsc, Arc, Mutex, OnceLock};

use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

// One backend process per port.
const BACKEND_1: &str = "127.0.0.1:8093";
const BACKEND_2: &str = "127.0.0.1:8094";

type CallResult = Result<String, String>;
type Reply = (StatusCode, String);

fn respond(result: CallResult) -> Reply {
    match result {
        Ok(body) => (StatusCode::OK, body),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e),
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

// One client for the process: a pooled connection task outlives the request that
// opened it and writes the calls of later requests.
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

// For threads outside the runtime.
fn call_sync(addr: &str, path: &str) -> CallResult {
    ureq::get(&url(addr, path))
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())
}

// Runs the call on a spawned task. The yield takes the task out of the worker's LIFO
// slot, so an idle worker can steal it.
async fn spawned(call: impl Future<Output = CallResult> + Send + 'static) -> CallResult {
    let task = tokio::spawn(async move {
        tokio::task::yield_now().await;
        call.await
    });
    task.await.unwrap_or_else(|e| Err(e.to_string()))
}

async fn async_spawn(addr: &'static str, path: &'static str) -> Reply {
    respond(spawned(call(addr, path)).await)
}

async fn direct_egress(addr: &'static str, path: &'static str) -> Reply {
    respond(spawned(call_raw(addr, path)).await)
}

async fn pooled_reuse(addr: &'static str, path: &'static str) -> Reply {
    respond(spawned(call_pooled(addr, path)).await)
}

// The call runs on a blocking-pool thread, which never read the request.
async fn spawn_blocking(addr: &'static str, path: &'static str) -> Reply {
    let result = tokio::task::spawn_blocking(move || call_sync(addr, path)).await;
    respond(result.unwrap_or_else(|e| Err(e.to_string())))
}

// A std thread started inside the handler makes the call. It never polls a task.
async fn thread_spawn(addr: &'static str, path: &'static str) -> Reply {
    let (reply, result) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = reply.send(call_sync(addr, path));
    });
    respond(result.await.unwrap_or_else(|e| Err(e.to_string())))
}

struct Job {
    addr: &'static str,
    path: &'static str,
    reply: oneshot::Sender<CallResult>,
}

// Two std threads, started by the first request and kept, make the calls of every
// later request.
fn thread_pool_jobs() -> &'static mpsc::Sender<Job> {
    static JOBS: OnceLock<mpsc::Sender<Job>> = OnceLock::new();

    JOBS.get_or_init(|| {
        let (jobs, queue) = mpsc::channel::<Job>();
        let queue = Arc::new(Mutex::new(queue));
        for _ in 0..2 {
            let queue = queue.clone();
            std::thread::spawn(move || loop {
                let Ok(job) = queue.lock().unwrap().recv() else {
                    return;
                };
                let _ = job.reply.send(call_sync(job.addr, job.path));
            });
        }
        jobs
    })
}

async fn thread_pool(addr: &'static str, path: &'static str) -> Reply {
    let (reply, result) = oneshot::channel();
    let _ = thread_pool_jobs().send(Job { addr, path, reply });
    respond(result.await.unwrap_or_else(|e| Err(e.to_string())))
}

// One long-lived task, spawned by the first request, makes the calls of every later
// request on both sides.
fn channel_worker_jobs() -> &'static tokio::sync::mpsc::UnboundedSender<Job> {
    static JOBS: OnceLock<tokio::sync::mpsc::UnboundedSender<Job>> = OnceLock::new();

    JOBS.get_or_init(|| {
        let (jobs, mut queue) = tokio::sync::mpsc::unbounded_channel::<Job>();
        tokio::spawn(async move {
            while let Some(job) = queue.recv().await {
                let _ = job.reply.send(call_raw(job.addr, job.path).await);
            }
        });
        jobs
    })
}

async fn channel_handoff(addr: &'static str, path: &'static str) -> Reply {
    let (reply, result) = oneshot::channel();
    let _ = channel_worker_jobs().send(Job { addr, path, reply });
    respond(result.await.unwrap_or_else(|e| Err(e.to_string())))
}

// A std-thread HTTP/1 listener beside the runtime. Each request is read on its own
// thread, which makes the backend call itself and never polls a task.
fn serve_sync() {
    let listener = std::net::TcpListener::bind("0.0.0.0:8095").expect("bind the sync listener");
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        std::thread::spawn(move || handle_sync(stream));
    }
}

fn handle_sync(mut stream: std::net::TcpStream) {
    use std::io::{BufRead, BufReader, Write};

    let mut reader = BufReader::new(stream.try_clone().expect("clone the sync stream"));
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
            break;
        }
    }

    let (status, body) = match request_line.split_whitespace().nth(1) {
        Some("/sync-a") => respond(call_sync(BACKEND_1, "/ping-m")),
        Some("/sync-b") => respond(call_sync(BACKEND_2, "/ping-n")),
        _ => (StatusCode::NOT_FOUND, String::new()),
    };
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
}

// Four workers make stealing likely under concurrent load.
#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    std::thread::spawn(serve_sync);

    let app = Router::new()
        .route("/blocking-a", get(|| spawn_blocking(BACKEND_1, "/ping-a")))
        .route("/blocking-b", get(|| spawn_blocking(BACKEND_1, "/ping-b")))
        .route("/thread-a", get(|| thread_spawn(BACKEND_1, "/ping-o")))
        .route("/thread-b", get(|| thread_spawn(BACKEND_1, "/ping-p")))
        .route("/pool-a", get(|| thread_pool(BACKEND_1, "/ping-q")))
        .route("/pool-b", get(|| thread_pool(BACKEND_2, "/ping-r")))
        .route("/ws-direct-a", get(|| direct_egress(BACKEND_1, "/ping-e")))
        .route("/ws-direct-b", get(|| direct_egress(BACKEND_2, "/ping-f")))
        .route("/ws-spawn-a", get(|| async_spawn(BACKEND_1, "/ping-c")))
        .route("/ws-spawn-b", get(|| async_spawn(BACKEND_2, "/ping-d")))
        .route("/ws-chan-a", get(|| channel_handoff(BACKEND_1, "/ping-i")))
        .route("/ws-chan-b", get(|| channel_handoff(BACKEND_2, "/ping-j")))
        .route("/ws-pool-a", get(|| pooled_reuse(BACKEND_1, "/ping-g")))
        .route("/ws-pool-b", get(|| pooled_reuse(BACKEND_2, "/ping-h")));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8092").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
