# syntax=docker/dockerfile:1
# ILIOS management server image: web UI build -> Rust build -> small non-root runtime.
# Build from the repository root:
#   docker build -f deploy/docker/Dockerfile -t ilios-server:local .
# Agents are native (MSI / deb / rpm / binary) and are never containerised.

# ---------------------------------------------------------------- 1. web UI
FROM node:24-trixie-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---------------------------------------------------------------- 2. server binary
FROM rust:1-trixie AS build
WORKDIR /src
# The whole workspace is needed for dependency resolution; .dockerignore keeps
# target/, node_modules, data/ and dist/ out of the context.
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p ilios-server \
 && install -D -m 0755 target/release/ilios-server /out/ilios-server

# ---------------------------------------------------------------- 3. runtime
FROM debian:trixie-slim
ARG ILIOS_UID=10001
# ca-certificates: outbound TLS (LLM providers, notification endpoints) via the system trust store.
# curl: container health check only.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid "$ILIOS_UID" ilios \
 && useradd --system --uid "$ILIOS_UID" --gid ilios --home-dir /var/lib/ilios --no-create-home \
      --shell /usr/sbin/nologin ilios \
 && install -d -m 0700 -o ilios -g ilios /var/lib/ilios
COPY --from=build /out/ilios-server /usr/bin/ilios-server
COPY --from=web /web/dist /usr/share/ilios/web
COPY LICENSE THIRD-PARTY-NOTICES.md /usr/share/doc/ilios-server/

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
# Loopback readiness probe: 200 + {"status":"ok",...} only when the database is reachable and
# migrated (503 otherwise). -k: the internal CA is not in the container trust store; the probe
# never leaves the container.
HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --retries=4 \
  CMD curl -fsk https://127.0.0.1:8443/health/ready | grep -q '"status":"ok"' || exit 1

LABEL org.opencontainers.image.title="ilios-server" \
      org.opencontainers.image.description="ILIOS infrastructure security monitoring - management server" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

ENTRYPOINT ["/usr/bin/ilios-server"]
CMD ["run"]
