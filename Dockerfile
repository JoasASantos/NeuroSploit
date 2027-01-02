# syntax=docker/dockerfile:1
# NeuroSploit — the console, running on the Kali toolbox.
#
# One container holds the v5 console (API + web app), the Rust engine and the whole
# toolbox, so an agent that reaches for nmap, sqlmap or metasploit finds them on PATH.
# That is the point of this image: a sibling container per command is what the design
# set out to avoid. Picking a stack image in the UI still spawns an isolated container
# through the mounted docker socket — that path is for project code, and is unchanged.
#
# Build order matters: this derives FROM a locally built tag, so build that first.
# ./install.sh does both, in order, and `docker compose build` alone does not.
#
#   docker build -t neurosploit-kali:local -f Dockerfile.kali .
#   docker build -t neurosploit:local -f Dockerfile .

ARG NODE_VERSION=26
# Which toolbox the console sits on.
#   neurosploit-kali:local  the full toolbox, nmap/sqlmap/metasploit on PATH (default)
#   node:26-slim            no toolbox: the offensive terminal has nothing to run
# Build the light one with:  docker build --build-arg BASE=node:26-slim -t neurosploit:local .
ARG BASE=neurosploit-kali:local

# ── the web app ─────────────────────────────────────────────────────────
# Built on the stock Node image. The whole console tree has to be here, not just
# web/: web/tsconfig.json includes ../server/src/engine/reducer.ts and vite aliases
# @shared to ../server/src/engine, so a web-only copy does not compile. console/docs
# is read at build time too — Docs.tsx globs ../../../docs/*.md into the bundle.
FROM node:${NODE_VERSION}-slim AS web-build
WORKDIR /console
COPY console/package.json console/package-lock.json ./
COPY console/server/package.json server/
COPY console/web/package.json web/
RUN npm ci --no-audit --no-fund
COPY console/ .
RUN npm run build

# ── the engine ──────────────────────────────────────────────────────────
# `rust:1-bookworm`, not a pinned minor: the lock file carries crates whose MSRV is
# 1.82 with no headroom, and bookworm's older glibc keeps the binary runnable on Kali.
FROM rust:1-bookworm AS rust-build
WORKDIR /src
COPY neurosploit-rs/ ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --bin neurosploit \
    && strip target/release/neurosploit \
    && cp target/release/neurosploit /out-neurosploit

# ── runtime: the chosen base, plus Node and the console ─────────────────
# One stage for both bases. Every step below is either additive on Kali or a
# no-op on node:26-slim, so the two images differ only by what the base brought.
FROM ${BASE}
USER root

# Node comes from the official image rather than apt: the console runs TypeScript
# without a build step and opens its database through node:sqlite, and Kali's nodejs
# is both unpinned and a de-bundled build that may omit the sqlite built-in. COPY
# merges, so Ghidra's analyzeHeadless symlink in /usr/local/bin survives; on the light
# base this rewrites the same files it came from. Taken from the build stage, so
# node:26-slim is pulled once however you build.
COPY --from=web-build /usr/local /usr/local

# tini so the python3 PTY helpers the Terminal tab spawns are reaped, python3 itself
# for those helpers, and curl for the healthcheck. Kali already has the last two.
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tini python3 curl ca-certificates; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*; \
    node --version; npm --version; python3 --version
# The project sandbox starts sibling containers; the daemon stays on the host.
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker

WORKDIR /app
COPY console/package.json console/package-lock.json ./
COPY console/server/package.json server/
COPY console/web/package.json web/
RUN npm ci --omit=dev --no-audit --no-fund --workspace server && npm cache clean --force

COPY console/server/ server/
COPY console/extension/ extension/
COPY --from=web-build /console/web/dist web/dist
COPY --from=rust-build /out-neurosploit /usr/local/bin/neurosploit
COPY agents_md/ /app/agents_md/

# Everything the console keeps lives here, and it is the only writable path it needs.
# The chown has to happen before VOLUME: writes to a path after its VOLUME line are
# discarded, and a fresh named volume inherits the ownership the image gives it.
RUN mkdir -p /data && chown -R 10001:10001 /data /app
VOLUME ["/data"]

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    NEUROSPLOIT_DATA_DIR=/data \
    NEUROSPLOIT_AGENTS_DIR=/app/agents_md \
    NEUROSPLOIT_BIN=/usr/local/bin/neurosploit \
    NEUROSPLOIT_BASE=/app \
    NEUROSPLOIT_DOCKER=1 \
    CLAUDE_CONFIG_DIR=/data/.claude

USER 10001:10001
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD curl -fsS -o /dev/null http://127.0.0.1:8787/api/health || exit 1

ENTRYPOINT ["tini", "--"]
CMD ["node", "--disable-warning=ExperimentalWarning", "server/src/index.ts"]
