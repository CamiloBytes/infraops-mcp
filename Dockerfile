FROM node:22-bookworm-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && corepack enable

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY backend/package.json backend/package.json
COPY contracts/package.json contracts/package.json
COPY frontend/package.json frontend/package.json
COPY backend backend
COPY contracts contracts
COPY frontend frontend

RUN pnpm install --frozen-lockfile
RUN DATABASE_URL=postgresql://infraops@localhost:5432/infraops pnpm run build

USER node

CMD ["node", "backend/dist/index.js"]
