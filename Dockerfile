FROM rust:1.95-slim-bookworm AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin vitrina-node

FROM debian:bookworm-slim AS runtime
RUN useradd --system --home-dir /data --create-home vitrina

COPY --from=builder /src/target/release/vitrina-node /usr/local/bin/vitrina-node

USER vitrina
VOLUME ["/data"]
EXPOSE 47820/tcp

ENTRYPOINT ["vitrina-node", "--data", "/data"]
