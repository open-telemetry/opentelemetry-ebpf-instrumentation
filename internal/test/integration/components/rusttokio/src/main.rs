// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;

async fn serve() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("READY {}", listener.local_addr().unwrap());
    let (stream, _) = listener.accept().await.unwrap();
    tokio::spawn(async move {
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
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            // /proc/thread-self links to <pid>/task/<tid>
            let thread = std::fs::read_link("/proc/thread-self").unwrap();
            println!("CHILD {}", thread.file_name().unwrap().to_string_lossy());
            // Block inside this poll, so the worker keeps the context OBI published for
            // this task while the test reads it.
            let mut ack = [0; 1];
            let _ = std::io::Read::read_exact(&mut std::io::stdin(), &mut ack);
        })
        .await
        .unwrap();
    })
    .await
    .unwrap();
}

fn main() {
    let mut runtime = if std::env::var_os("OBI_RUST_CURRENT_THREAD").is_some() {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut runtime = tokio::runtime::Builder::new_multi_thread();
        runtime.worker_threads(2);
        runtime
    };
    runtime.enable_all().build().unwrap().block_on(serve());
}
