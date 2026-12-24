# syntax=docker/dockerfile:1
# Build context = the repo root (the folder that contains secure-data-wipe/ and secure-data-wipe-agent/).
#   docker build -t secure-data-wipe:0.9.0-beta .                              the API + web UI
#   docker build --target chain -t secure-data-wipe-chain:0.9.0-beta .         the local dev blockchain (Hardhat)
# The base image is pinned by digest. To update it: docker pull node:22-bookworm-slim, then copy the new digest here.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS base

# ---- local dev blockchain: separate image, so Hardhat and its packages never ship with the API ----
FROM base AS chain
LABEL org.opencontainers.image.title="Secure Data Wipe dev chain" \
      org.opencontainers.image.licenses="MIT"
ENV HOME=/tmp
WORKDIR /chain
COPY secure-data-wipe/chain/package.json secure-data-wipe/chain/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY secure-data-wipe/chain/hardhat.config.js LICENSE ./
USER node
EXPOSE 8545
CMD ["node_modules/.bin/hardhat", "node", "--hostname", "0.0.0.0"]

# ---- API production dependencies (better-sqlite3 may need to compile) ----
FROM base AS deps
WORKDIR /build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
COPY secure-data-wipe/package.json secure-data-wipe/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

# ---- automated tests: only used by docker-compose.test.yml, never published ----
FROM deps AS test
# The desktop agent has a window, so its test needs a virtual screen
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-tk xvfb xauth openssl \
 && rm -rf /var/lib/apt/lists/*
ENV HOME=/tmp
COPY secure-data-wipe/server ./server
COPY secure-data-wipe/public ./public
COPY secure-data-wipe/contract ./contract
COPY secure-data-wipe/docs ./docs
COPY secure-data-wipe/scripts ./scripts
COPY secure-data-wipe/test ./test
COPY secure-data-wipe-agent/secure_data_wipe_agent.py secure-data-wipe-agent/secure_data_wipe_headless.py secure-data-wipe-agent/test_agents.py ./agent/
USER node
CMD ["sh", "-c", "npm test -- --test-reporter=spec && npm run selftest && BASE=$AGENT_BASE xvfb-run -a python3 agent/test_agents.py"]

# ---- API runtime (last stage, so it is the default target) ----
FROM base AS api
LABEL org.opencontainers.image.title="Secure Data Wipe" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.description="Verified data erasure with blockchain-anchored certificates"
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000 \
    DATA_DIR=/data \
    HOME=/tmp
WORKDIR /app

COPY --from=deps /build/node_modules ./node_modules
COPY secure-data-wipe/package.json LICENSE ./
COPY secure-data-wipe/server ./server
COPY secure-data-wipe/public ./public
COPY secure-data-wipe/contract ./contract
COPY secure-data-wipe/docs ./docs

# Files served to computers at /agent/... (installers, service agent, desktop agent). No state files are copied.
COPY secure-data-wipe-agent/secure_data_wipe_headless.py \
     secure-data-wipe-agent/secure_data_wipe_agent.py \
     secure-data-wipe-agent/install.sh secure-data-wipe-agent/install.ps1 \
     secure-data-wipe-agent/uninstall.sh secure-data-wipe-agent/uninstall.ps1 \
     secure-data-wipe-agent/run_agent.bat secure-data-wipe-agent/README.md \
     ./agent-dist/

# Runtime folders owned by the unprivileged user. /data is the persistent volume (database).
RUN mkdir -p /data /app/wipe-zone \
 && chown -R node:node /data /app/wipe-zone
USER node
EXPOSE 3000
CMD ["node", "server/index.js"]
