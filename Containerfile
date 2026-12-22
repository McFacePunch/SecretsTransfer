# Builds one fully static binary (musl) and ships it in a distroless image.
#
#   docker build -f Containerfile -t secrets-transfer .
#
# The same binary is the host artifact. This exports it to ./dist:
#
#   docker build -f Containerfile --target binary --output type=local,dest=./dist .
#
# (nerdctl on macOS cannot set the owner of the exported file: there, use
# "--output type=tar,dest=binary.tar" and unpack the archive.)
#
# Built for linux/amd64 the binary is a static position-independent
# executable, which the kernel loads at a random address on every start (CI
# checks this). Built for linux/arm64 it is not: Rust's musl target links
# there at a fixed address, so the address of the program's own code is the
# same on every start, and only stack, heap and mappings are randomised.
#
# The image runs as uid 65532, has no shell and writes no files, so run it
# with a read-only root file system. Without settings the server listens on
# 127.0.0.1:8080 inside the container, where nothing outside can reach it:
# set ST_LISTEN=0.0.0.0:8080 together with ST_TRUSTED_PROXIES, or with
# ST_TLS_CERT and ST_TLS_KEY. deploy/compose/compose.yaml is a complete example.
#
# Every base image is pinned by the digest of its multi-platform index, so
# linux/amd64 and linux/arm64 both resolve. Dependabot keeps tag and digest
# current. The Rust version must be the one in rust-toolchain.toml (CI checks).
#
# Nothing is cached between builds on purpose: each build compiles exactly the
# files in the build context against the crate checksums in Cargo.lock.

FROM rust:1.100.0-alpine@sha256:de1e0058543a81ed7b046629167db587c67a94bdf37cce14eb27f0ec83baaffb AS build
# aws-lc-rs needs only a C compiler on musl, and the image has one, so no
# package is installed. Never pick up a system AWS-LC.
ENV AWS_LC_SYS_USE_SYSTEM=0
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
RUN cargo build --release --locked

# `--target binary` exports just the executable.
FROM scratch AS binary
COPY --from=build /src/target/release/secrets-transfer /secrets-transfer

FROM gcr.io/distroless/static-debian13:nonroot@sha256:aafe993665bf6200db38a02c11a9351e782a84b6a45e7f33b6695638c88e3931
COPY --from=build /src/target/release/secrets-transfer /secrets-transfer
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/secrets-transfer"]
