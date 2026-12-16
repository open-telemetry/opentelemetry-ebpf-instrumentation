// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Copy)]
enum Child {
    Spawn,
    SpawnLocal,
    SpawnBlocking,
}

async fn accept() -> TcpStream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("READY {}", listener.local_addr().unwrap());
    listener.accept().await.unwrap().0
}

fn report() {
    // /proc/thread-self links to <pid>/task/<tid>
    let thread = std::fs::read_link("/proc/thread-self").unwrap();
    println!("CHILD {}", thread.file_name().unwrap().to_string_lossy());
    // Block inside this poll, so the worker keeps the context OBI published for
    // this task while the test reads it.
    let mut ack = [0; 1];
    let _ = std::io::Read::read_exact(&mut std::io::stdin(), &mut ack);
}

// A named function, so the test finds the functions Tokio emits for this future.
async fn child_task() {
    tokio::task::yield_now().await;
    report();
}

async fn handle(stream: TcpStream, child: Child) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        if stream.read_line(&mut line).await.unwrap() == 0 {
            return;
        }
        if line == "\r\n" {
            break;
        }
    }
    match child {
        Child::Spawn => tokio::spawn(child_task()).await,
        Child::SpawnLocal => tokio::task::spawn_local(child_task()).await,
        Child::SpawnBlocking => tokio::task::spawn_blocking(report).await,
    }
    .unwrap();
}

fn main() {
    let child = match std::env::var("OBI_RUST_CHILD").as_deref() {
        Ok("spawn_local") => Child::SpawnLocal,
        Ok("spawn_blocking") => Child::SpawnBlocking,
        _ => Child::Spawn,
    };
    let mut runtime = if std::env::var_os("OBI_RUST_CURRENT_THREAD").is_some() {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut runtime = tokio::runtime::Builder::new_multi_thread();
        runtime.worker_threads(2);
        runtime
    };
    let runtime = runtime.enable_all().build().unwrap();
    if let Child::SpawnLocal = child {
        // spawn_local needs a caller that runs on the LocalSet.
        tokio::task::LocalSet::new().block_on(&runtime, async {
            tokio::task::spawn_local(handle(accept().await, child))
                .await
                .unwrap();
        });
        return;
    }
    runtime.block_on(async {
        tokio::spawn(handle(accept().await, child)).await.unwrap();
    });
}
