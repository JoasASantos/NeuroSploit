# syntax=docker/dockerfile:1
# NeuroSploit: one container serving the API and the built web app.
# Data (SQLite database, encryption key, uploads, project memory) lives in the /data volume.

ARG NODE_VERSION=26

# ---- build the web app
FROM node:${NODE_VERSION}-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
COPY server/package.json server/
COPY web/package.json web/
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# ---- runtime
FROM node:${NODE_VERSION}-slim
# Subscription CLIs (Claude Code, Codex, OpenCode, Gemini CLI) so "bring your own subscription" works
# inside the container. Build with --build-arg INSTALL_CLIS=false for a smaller, API-keys-only image.
ARG INSTALL_CLIS=true
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    NEUROSPLOIT_DATA_DIR=/data \
    CLAUDE_CONFIG_DIR=/root/.claude
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git tini tzdata \
 && rm -rf /var/lib/apt/lists/*
RUN if [ "$INSTALL_CLIS" = "true" ]; then \
      npm install -g --no-audit --no-fund @anthropic-ai/claude-code @openai/codex opencode-ai @google/gemini-cli \
      && npm cache clean --force; \
    fi
WORKDIR /app
COPY package.json package-lock.json ./
COPY server/package.json server/
COPY web/package.json web/
RUN npm ci --omit=dev --no-audit --no-fund --workspace server && npm cache clean --force
COPY server/ server/
COPY extension/ extension/
COPY --from=build /app/web/dist web/dist
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD curl -s -o /dev/null http://127.0.0.1:8787/api/health || exit 1
ENTRYPOINT ["tini", "--"]
CMD ["node", "--disable-warning=ExperimentalWarning", "server/src/index.ts"]
