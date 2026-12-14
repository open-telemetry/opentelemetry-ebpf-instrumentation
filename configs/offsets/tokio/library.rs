// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
use std::hint::black_box;
#[repr(align(256))]
struct Aligned([u8; 512]);
fn measure<T>(value: T) {
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    let _ = sender.send(black_box(value));
    black_box(&sender);
    black_box(&receiver);
    let _ = black_box(receiver.try_recv());
}
fn main() {
    measure(1u8);
    let aligned = Aligned([0; 512]);
    black_box(&aligned.0);
    measure(aligned);
}
