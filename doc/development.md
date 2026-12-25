# Development

## Toolchain

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --locked --version "$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')"
```

`wasm-bindgen-cli` must match the `wasm-bindgen` version in `Cargo.lock` exactly. `wasm-opt` (binaryen) is used if installed.

## Build and run locally

```sh
crates/onyx-web/build.sh                 # web client -> crates/onyx-web/dist (PROFILE=dev for a faster debug build)
cargo run -p onyx-server -- -c dev.toml user add me@example.test --admin
cargo run -p onyx-server -- -c dev.toml serve
```

with a `dev.toml` like:

```toml
hostname = "localhost"
domains = ["example.test"]
data_dir = "./data"

[http]
listen = "127.0.0.1:8080"
tls = false

[smtp]
listen = "127.0.0.1:2525"
verify_auth = false

[lmtp]
listen = "127.0.0.1:2424"
```

Open the signup link with `http://127.0.0.1:8080` in place of `http://localhost`. Debug builds of the server read `crates/onyx-web/dist` from disk at runtime, so re-running `build.sh` and reloading the page is enough. Release builds embed the files.

Send yourself mail with `swaks --server 127.0.0.1:2525 --to me@example.test` or Python's `smtplib`.

## Tests

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p onyx-web --target wasm32-unknown-unknown -- -D warnings
cargo fmt --all --check
```

The end-to-end tests start real listeners on random ports:

- `onyx-server/tests/e2e.rs`:
  - signup and login with the real client cryptography;
  - inbound SMTP (asserting no plaintext reaches the disk);
  - internal end-to-end mail;
  - external delivery through a mock relay with DKIM verification;
  - bounces, password change;
  - LMTP hand-over;
  - the admin API;
  - two-factor sign-in (TOTP, replay, recovery codes) and preferences.
- `onyx-server/tests/replication.rs`: two (and three) nodes on localhost. Signup on one and login on the other, message and blob transfer, flags, concurrent delete against flag, folders created twice, move into a deleted folder, password change, catching up after an outage, resync onto a new node, the background puller, and signature checks.
- `onyx-server/tests/addressing.rs`, `quota.rs`, `metrics.rs`, `scheduled.rs`, `autoreply.rs`, `filters.rs`, `webauthn.rs` and `external.rs`: plus addressing and catch-all, storage quotas over SMTP/LMTP/API, the Prometheus endpoint, scheduled and undo send, the vacation reply, server filter rules, passkeys against a software authenticator, and password-protected mail for outside recipients. `replication.rs` also checks that password-protected links work on both servers.
- `onyx-bridge/tests/bridge_e2e.rs`: IMAP (including IDLE push) and SMTP submission against a real server.
- `onyx-bridge/tests/dav_e2e.rs`: contacts and calendars over CardDAV and CalDAV, with changes from both sides, restarts and TLS.
- `onyx-calendar/tests/rules.rs`: recurrence rules compared with the results of python-dateutil.
- ACME is unit-tested. It was also exercised against [Pebble](https://github.com/letsencrypt/pebble): run Pebble with `docker run --network host ghcr.io/letsencrypt/pebble`, then set `[acme] directory = "https://localhost:14000/dir"`, `ca_root` to Pebble's `pebble.minica.pem`, and `redirect_listen = "0.0.0.0:5002"`.

## Real-browser test and screenshots

`tools/screenshots/take.sh` needs Docker. It builds everything, starts a fresh server and drives Chromium through Playwright:

1. Signup.
2. Mail arriving over SMTP and LMTP.
3. The admin portal creating a second user, who signs up in another browser.
4. An end-to-end message between the two users.
5. An external message landing in the queue.
6. Sign out and in, dark mode, and a phone layout.
7. Two-factor enrolment, sign-in with a code and with a recovery code.
8. Hebrew (right to left) with a dark theme and accent, and an HTML reply.

It asserts that remote images in HTML mail never reach a (reachable) tracking server. The screenshots in `screenshots/` come from this run.

## Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`. It builds the web client once, then static binaries for x86_64, aarch64 and armv7 with `cross`, and `.deb` packages for amd64, arm64 and armhf with `cargo-deb`. It publishes everything with `SHA256SUMS` to a GitHub release. The website (`site/` plus `doc/`) is published to GitHub Pages by `.github/workflows/pages.yml` on every push to `main`.
