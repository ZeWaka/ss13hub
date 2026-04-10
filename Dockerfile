FROM node:22-slim AS frontend

WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ .
RUN npm run build

FROM rust:1.93-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && touch src/lib.rs
RUN cargo build --release --features embed-frontend 2>/dev/null || true
RUN rm -rf src

COPY . .
COPY --from=frontend /app/frontend/dist /app/frontend/dist
RUN touch src/main.rs src/lib.rs
RUN cargo build --release --features embed-frontend

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y ca-certificates curl && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/ss13hub /usr/local/bin/ss13hub
COPY --from=builder /app/migrations /app/migrations

WORKDIR /app

EXPOSE 3000

CMD ["ss13hub"]
