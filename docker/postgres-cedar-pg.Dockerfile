# The lab's PostgreSQL image with the cedar_pg extension (extensions/cedar_pg) installed.
#
#   docker compose -f docker-compose.yml -f docker-compose.cedar-pg.yml up -d --build postgres
#
# The extension is built inside the same pinned image it runs in, so the server headers match.
ARG PG_IMAGE=postgres:17-bookworm@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7

FROM ${PG_IMAGE} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential ca-certificates curl clang libclang-dev pkg-config \
      postgresql-server-dev-17 \
 && rm -rf /var/lib/apt/lists/*
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.97.0
ENV PATH=/root/.cargo/bin:$PATH
RUN cargo install --locked cargo-pgrx --version 0.19.5 \
 && cargo pgrx init --pg17 /usr/lib/postgresql/17/bin/pg_config
WORKDIR /src
COPY extensions/cedar_pg/ ./
RUN cargo pgrx package --pg-config /usr/lib/postgresql/17/bin/pg_config --no-default-features --features pg17

FROM ${PG_IMAGE}
COPY --from=build /src/target/release/cedar_pg-pg17/usr/ /usr/
