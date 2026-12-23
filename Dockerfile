# syntax=docker/dockerfile:1
# Build context = the repo root (the folder that contains sprint-sync/ and sprint-sync-agent/).
#   docker build -t sprint-sync:2.1.0 .                              the API + web UI
#   docker build --target chain -t sprint-sync-chain:2.1.0 .         the local dev blockchain (Hardhat)
# The base image is pinned by digest. To update it: docker pull node:22-bookworm-slim, then copy the new digest here.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS base

# ---- local dev blockchain: separate image, so Hardhat and its packages never ship with the API ----
FROM base AS chain
LABEL org.opencontainers.image.title="Sprint Sync dev chain" \
      org.opencontainers.image.source="https://github.com/viswajithkk/sprint_sync_proto_viswa"
ENV HOME=/tmp
WORKDIR /chain
COPY sprint-sync/chain/package.json sprint-sync/chain/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY sprint-sync/chain/hardhat.config.js ./
USER node
EXPOSE 8545
CMD ["node_modules/.bin/hardhat", "node", "--hostname", "0.0.0.0"]

# ---- API production dependencies (better-sqlite3 may need to compile) ----
FROM base AS deps
WORKDIR /build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
COPY sprint-sync/package.json sprint-sync/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

# ---- automated tests: only used by docker-compose.test.yml, never published ----
FROM deps AS test
ENV HOME=/tmp
COPY sprint-sync/server ./server
COPY sprint-sync/public ./public
COPY sprint-sync/contract ./contract
COPY sprint-sync/docs ./docs
COPY sprint-sync/scripts ./scripts
COPY sprint-sync/test ./test
USER node
CMD ["sh", "-c", "npm test -- --test-reporter=spec && npm run selftest"]

# ---- API runtime (last stage, so it is the default target) ----
FROM base AS api
LABEL org.opencontainers.image.title="Sprint Sync" \
      org.opencontainers.image.description="Verified data erasure with blockchain-anchored certificates" \
      org.opencontainers.image.source="https://github.com/viswajithkk/sprint_sync_proto_viswa"
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000 \
    DATA_DIR=/data \
    HOME=/tmp
WORKDIR /app

COPY --from=deps /build/node_modules ./node_modules
COPY sprint-sync/package.json ./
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
