FROM rust:1.97-slim-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY apps ./apps
RUN cargo build --locked --release -p sync-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/sync-server /usr/local/bin/sync-server
ENV PANGOLIN_BIND_ADDR=0.0.0.0:8080
ENV PANGOLIN_DB_PATH=/data/pangolin-sync.db
VOLUME ["/data"]
EXPOSE 8080
CMD ["sync-server"]
