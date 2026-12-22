# syntax=docker/dockerfile:1
# ILIOS management server image: web UI build -> Rust build -> small non-root runtime.
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t ilios-server:local .
# Agents are native (MSI / deb / rpm / binary) and are never containerised.

# Rust version of the build stage: --build-arg RUST_VERSION=1.100.0 (releases name one); default: newest 1.x.
ARG RUST_VERSION=1

# ---------------------------------------------------------------- 1. web UI
FROM node:24-trixie-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---------------------------------------------------------------- 2. server binary
FROM rust:${RUST_VERSION}-trixie AS build
WORKDIR /src
# Optional: --build-arg BUILD_JOBS=2 limits compile parallelism (memory); empty = cargo default.
# Build stage only, the runtime image is unchanged.
ARG BUILD_JOBS=
# The whole workspace is needed for dependency resolution; .dockerignore keeps
# target/, node_modules, data/ and dist/ out of the context.
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
# THIRD-PARTY-LICENSES.txt is generated here because the crate sources only exist in the registry
# cache mount: `cargo fetch` (all platforms, the licence file covers the Windows and Linux builds),
# then the same offline generator as the release scripts, run with the web stage's node and npm tree.
COPY --from=web /usr/local/bin/node /usr/local/bin/node
COPY --from=web /web /web
COPY scripts/build/gen-third-party-licenses.mjs scripts/build/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo fetch --locked \
 && cargo build --release --locked ${BUILD_JOBS:+--jobs $BUILD_JOBS} -p ilios-server \
 && install -D -m 0755 target/release/ilios-server /out/ilios-server \
 && node scripts/build/gen-third-party-licenses.mjs --out /out/THIRD-PARTY-LICENSES.txt --web /web

# ---------------------------------------------------------------- 3. runtime
FROM debian:trixie-slim
ARG ILIOS_UID=10001
# ca-certificates: outbound TLS (LLM providers, notification endpoints) via the system trust store.
# No curl: the health check is the server binary itself (`ilios-server healthcheck`).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid "$ILIOS_UID" ilios \
 && useradd --system --uid "$ILIOS_UID" --gid ilios --home-dir /var/lib/ilios --no-create-home \
      --shell /usr/sbin/nologin ilios \
 && install -d -m 0700 -o ilios -g ilios /var/lib/ilios
COPY --from=build /out/ilios-server /usr/bin/ilios-server
COPY --from=web /web/dist /usr/share/ilios/web
COPY LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/ilios-server/
COPY --from=build /out/THIRD-PARTY-LICENSES.txt /usr/share/doc/ilios-server/

# No config file in the image: built-in defaults + ILIOS_<SECTION>__<KEY> variables.
# The database URL (with its password) must be supplied at run time.
ENV ILIOS_SERVER__DATA_DIR=/var/lib/ilios \
    ILIOS_HTTP__STATIC_DIR=/usr/share/ilios/web \
    ILIOS_HTTP__BIND=0.0.0.0:8443 \
    ILIOS_HTTP__TLS=internal \
    ILIOS_GRPC__BIND=0.0.0.0:8444

USER ilios:ilios
WORKDIR /var/lib/ilios
# master.key, tls/, updates/, plugins/ — key material: back this volume up with the database.
VOLUME ["/var/lib/ilios"]
EXPOSE 8443 8444
# Readiness probe: `ilios-server healthcheck` asks GET /health/ready on the configured bind address
# (0.0.0.0 -> loopback) and trusts exactly the server's own certificate (<data_dir>/tls/server.crt),
# no accept-any mode. Exit 0 only on 200 {"status":"ok"} (database reachable and migrated).
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=4 \
  CMD ["/usr/bin/ilios-server", "healthcheck", "--timeout-secs", "4"]

LABEL org.opencontainers.image.title="ilios-server" \
      org.opencontainers.image.description="ILIOS infrastructure security monitoring - management server" \
      org.opencontainers.image.source="https://github.com/maciejbielecki/ilios" \
      org.opencontainers.image.url="https://github.com/maciejbielecki/ilios" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

ENTRYPOINT ["/usr/bin/ilios-server"]
CMD ["run"]
