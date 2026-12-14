# syntax=docker/dockerfile:1

###############################################################################
# Binaric — cloud-serve runtime image
#
# This image builds the standalone `binaric-runtime` binary from source and
# packages it with the bundled sample .bnr fixtures. The default entrypoint
# serves the multi-root `cloud_api` demo over HTTP/1.1 (the stdlib micro-runner,
# `BIRC` bytecode VM by default). The interpreter (`--engine interp`) is also
# available.
#
# The runtime deliberately excludes the editor, content-addressed store, and
# LLVM/clang native compiler, so the shipped image needs no C toolchain.
#
# Note on portability: the full `binaric` crate is currently Linux-only (its
# `os_host.rs` uses raw Linux syscalls and `std::os::fd`). This image therefore
# targets linux/amd64 and linux/arm64 only (see .github/workflows/release.yml).
###############################################################################

# ---- build stage ------------------------------------------------------------
FROM rust:1.89-bookworm AS builder

WORKDIR /app

# The runtime crate depends only on the root `binaric` lib and its two in-repo
# support crates; besides those, it embeds the skill subtree at compile time.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src

# `src/skill.rs` embeds the skill inventory and its fixtures at compile time
# (include_str!), so the builder needs the skill subtree too.
COPY tools/skill ./tools/skill

RUN cargo build --release -p binaric-runtime

# ---- runtime stage ----------------------------------------------------------
FROM debian:bookworm-slim AS runtime

# ca-certificates keeps the outbound `http` capability usable over TLS if a
# bundle is granted `--allow-http`; everything else stays minimal.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Least-privilege, non-root execution. Port 8080 is unprivileged, so this is
# enough for the default serve path.
RUN useradd --system --uid 10001 --create-home --home-dir /nonexistent binaric

WORKDIR /srv/binaric

COPY --from=builder /app/target/release/binaric-runtime /usr/local/bin/binaric-runtime

# Bundled sample fixtures:
#   cloud_api.bnr   -> HTTP demo (root `api_handler`: /health + authed KV counter)
#   hello_world.bnr -> the canonical "hello world" CLI bundle for tire-kicking
COPY tools/samples/cloud_api.bnr /srv/binaric/samples/cloud_api.bnr
COPY tools/samples/hello_world.bnr /srv/binaric/samples/hello_world.bnr

# Mount your own bundle at runtime and point BINARIC_BUNDLE at it, e.g.:
#   docker run --rm -v "$PWD/app.bnr:/srv/binaric/app.bnr:ro" \
#       -e BINARIC_BUNDLE=/srv/binaric/app.bnr -e BINARIC_ROOT=api_handler \
#       -p 8080:8080 ghcr.io/OWNER/binaric-runtime:latest
ENV BINARIC_BUNDLE=/srv/binaric/samples/cloud_api.bnr \
    BINARIC_ROOT=api_handler \
    BINARIC_HOST=0.0.0.0 \
    BINARIC_PORT=8080 \
    BINARIC_ENGINE=birc

EXPOSE 8080

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER binaric

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
