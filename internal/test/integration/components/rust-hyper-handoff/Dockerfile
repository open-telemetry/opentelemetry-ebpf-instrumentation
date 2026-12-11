# Build context must be the repository root.
FROM rust:1.99.0-bookworm@sha256:59037199c44290f2befcdd58dcc540164763fc296950255aaefeef096a1866b0 AS builder

WORKDIR /build
COPY internal/test/integration/components/rust-hyper-handoff .
RUN cargo build --locked --release

FROM debian:bookworm-slim@sha256:74d56e3931e0d5a1dd51f8c8a2466d21de84a271cd3b5a733b803aa91abf4421
WORKDIR /app
COPY --from=builder /build/target/release/rust-hyper-handoff ./rust-hyper-handoff

ENTRYPOINT ["/app/rust-hyper-handoff"]
