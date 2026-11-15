# syntax=docker/dockerfile:1
#
# Builds one fully static binary (musl) and ships it in a distroless image.
# The same binary is the host artifact:
#
#   docker build -f Containerfile --target binary --output type=local,dest=./dist .
#
# RUST_VERSION must match rust-toolchain.toml.
ARG RUST_VERSION=1.100.0

FROM rust:${RUST_VERSION}-alpine AS build
# aws-lc-rs needs only a C compiler on musl; never pick up a system AWS-LC.
RUN apk add --no-cache build-base
ENV AWS_LC_SYS_USE_SYSTEM=0
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked \
 && cp target/release/secrets-transfer /secrets-transfer

# `--target binary` exports just the executable.
FROM scratch AS binary
COPY --from=build /secrets-transfer /secrets-transfer

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /secrets-transfer /secrets-transfer
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/secrets-transfer"]
