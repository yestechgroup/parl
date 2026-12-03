FROM rust:1-bookworm AS build
WORKDIR /lab
COPY . .
RUN cargo build --release --bin lab

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY --from=build /lab/target/release/lab /usr/local/bin/lab
COPY upstream.lock /lab/upstream.lock
ENTRYPOINT ["lab"]
