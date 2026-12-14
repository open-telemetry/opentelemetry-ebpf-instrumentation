// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use std::hint::black_box;
use std::io::{Cursor, Read, Write};

fn connection(mut connection: rustls::Connection) {
    let mut plaintext = [0u8; 64];
    let mut reader = connection.reader();
    black_box(&mut reader);
    let _ = reader.read(&mut plaintext);
    let _ = connection.writer().write(black_box(b"plaintext"));
    let _ = connection.read_tls(&mut Cursor::new(black_box(b"record")));
    let _ = connection.process_new_packets();
    let _ = connection.write_tls(&mut Vec::new());
    black_box(connection);
}

fn main() {
    black_box(connection as fn(rustls::Connection));
}
