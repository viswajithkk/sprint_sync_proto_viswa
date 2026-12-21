# syntax=docker/dockerfile:1
# Build context = the repo root (the folder that contains sprint-sync/ and sprint-sync-agent/).
#   docker build -t sprint-sync:1.0.0 .
# One image runs both the API/web UI and (with a different command) the local Hardhat chain.
ARG NODE_VERSION=22

# ---- stage 1: install production dependencies (better-sqlite3 may need to compile) ----
FROM node:${NODE_VERSION}-bookworm-slim AS deps
WORKDIR /build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
COPY sprint-sync/package.json sprint-sync/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

# ---- stage 2: runtime ----
FROM node:${NODE_VERSION}-bookworm-slim
LABEL org.opencontainers.image.title="Sprint Sync" \
      org.opencontainers.image.description="Verified data erasure with blockchain-anchored certificates" \
      org.opencontainers.image.source="https://github.com/viswajithkk/sprint_sync_proto_viswa"
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000 \
    DATA_DIR=/data \
    HARDHAT_DISABLE_TELEMETRY_PROMPT=true \
    HOME=/tmp
WORKDIR /app

COPY --from=deps /build/node_modules ./node_modules
COPY sprint-sync/package.json sprint-sync/hardhat.config.js ./
COPY sprint-sync/server ./server
COPY sprint-sync/public ./public
COPY sprint-sync/contract ./contract
COPY sprint-sync/docs ./docs

# Files served to computers at /agent/... (installers, service agent, desktop agent). No state files are copied.
COPY sprint-sync-agent/sprint_sync_headless.py \
     sprint-sync-agent/sprint_sync_agent.py \
     sprint-sync-agent/install.sh sprint-sync-agent/install.ps1 \
     sprint-sync-agent/uninstall.sh sprint-sync-agent/uninstall.ps1 \
     sprint-sync-agent/run_agent.bat sprint-sync-agent/README.md \
     ./agent-dist/

# Runtime folders owned by the unprivileged user. /data is the persistent volume (database).
RUN mkdir -p /data /app/wipe-zone \
 && chown -R node:node /data /app/wipe-zone
USER node
EXPOSE 3000
CMD ["node", "server/index.js"]
