# Multi-arch image (linux/amd64, linux/arm64):
#   docker buildx build --platform linux/amd64,linux/arm64 -f deploy/Dockerfile -t onyxmail .
#
# Run:
#   docker run --rm -v onyx-conf:/etc/onyxmail -v onyx-data:/data onyxmail \
#     init --hostname mail.example.com --domain example.com --data-dir /data
#   docker run -d --name onyxmail --restart unless-stopped \
#     -v onyx-conf:/etc/onyxmail -v onyx-data:/data -p 25:25 -p 80:80 -p 443:443 onyxmail
#   docker exec -it onyxmail onyx-server user add you@example.com --admin
#
# The web client is built for wasm32 (architecture independent) on the build
# host, then embedded into the server binary.

FROM --platform=$BUILDPLATFORM rust:1-bookworm AS web
WORKDIR /src
RUN rustup target add wasm32-unknown-unknown
COPY . .
RUN WB=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p') \
 && cargo install wasm-bindgen-cli --locked --version "$WB"
RUN crates/onyx-web/build.sh

FROM rust:1-bookworm AS server
WORKDIR /src
COPY . .
COPY --from=web /src/crates/onyx-web/dist crates/onyx-web/dist
RUN cargo build --release -p onyx-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /data --uid 10001 onyxmail \
 && mkdir -p /data /etc/onyxmail && chown onyxmail /data /etc/onyxmail
COPY --from=server /src/target/release/onyx-server /usr/local/bin/onyx-server
ENV ONYX_CONFIG=/etc/onyxmail/onyx.toml ONYX_LOG=info
VOLUME ["/data", "/etc/onyxmail"]
EXPOSE 25 80 443
USER onyxmail
ENTRYPOINT ["/usr/bin/tini", "--", "onyx-server"]
CMD ["serve"]
