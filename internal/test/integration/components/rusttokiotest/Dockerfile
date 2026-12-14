# Build context must be the repository root.
FROM rust:1.99.0-bookworm@sha256:59037199c44290f2befcdd58dcc540164763fc296950255aaefeef096a1866b0 AS builder

# release or debug. The suites run both: release inlines some of the Tokio functions
# OBI attaches to, debug keeps them all out of line.
ARG CARGO_PROFILE=release

WORKDIR /build
COPY internal/test/integration/components/rusttokiotest .

RUN if [ "$CARGO_PROFILE" = "debug" ]; then \
        cargo build --locked; \
    else \
        cargo build --locked --release; \
    fi

FROM debian:bookworm-slim@sha256:74d56e3931e0d5a1dd51f8c8a2466d21de84a271cd3b5a733b803aa91abf4421

ARG CARGO_PROFILE=release

WORKDIR /app
# Both servers are named "server", so every suite sees the same service name.
COPY --from=builder /build/target/${CARGO_PROFILE}/server ./axum/server
COPY --from=builder /build/target/${CARGO_PROFILE}/server-actix ./actix/server
COPY --from=builder /build/target/${CARGO_PROFILE}/backend ./backend

# SERVER selects axum or actix. All processes share the container, as the servers call
# their backends over 127.0.0.1. Each side of a shape calls its own backend path.
CMD ["sh", "-c", "./backend 8093 & ./backend 8094 & exec ./${SERVER:-axum}/server"]
