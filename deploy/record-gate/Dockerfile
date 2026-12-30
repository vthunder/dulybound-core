# syntax=docker/dockerfile:1
# record-gate: the Dulybound record's gate. Built in CI and deployed by image
# (`dokku git:from-image`); the host never compiles. Build context = repo root.
#
# cargo-chef layering caches the dependency compile, keyed on Cargo.lock.
# The base is pinned by digest; the tag names the rustc it carries, and the
# release-candidate rust job requires tag = image RUST_VERSION = CI rustc.
FROM rust:1.93.1-bookworm@sha256:7c4ae649a84014c467d79319bbf17ce2632ae8b8be123ac2fb2ea5be46823f31 AS chef
RUN cargo install cargo-chef --version 0.1.78 --locked
WORKDIR /src

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo chef cook --release -p record-gate --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked -p record-gate \
    && cp target/release/record-gate /record-gate

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data
COPY --from=build /record-gate /usr/local/bin/record-gate
WORKDIR /app
# Dokku reads its health check from here.
COPY deploy/app.json app.json
# /data is the dokku storage mount: the gate's key, its copy of the log and
# its stamps.
ENV GATE_BIND=0.0.0.0:5000 \
    GATE_DATA=/data
EXPOSE 5000
CMD ["record-gate"]
