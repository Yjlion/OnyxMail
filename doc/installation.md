# Installation

OnyxMail is one program (`onyx-server`) plus a data directory. It needs no database server or other services.

## Requirements

- Linux on x86-64, 64-bit ARM (Raspberry Pi 3/4/5 or Zero 2 W with a 64-bit OS) or 32-bit ARMv7. 512 MB of RAM is plenty: the server idles at a few tens of MB.
- A public IPv4 address with **inbound ports 25, 80 and 443** reachable. Many home ISPs and some cloud providers block port 25. If *outbound* port 25 is blocked, deliver through a relay (`[relay]`, see [configuration](configuration.md)).
- A domain where you can create DNS records. Reverse DNS (PTR) for the server's address helps your mail avoid spam folders.

## Option 1: Debian/Ubuntu/Raspberry Pi OS package

Add the OnyxMail APT repository (amd64, arm64 and armhf), so `apt upgrade` brings new releases:

```sh
sudo curl -fsSLo /usr/share/keyrings/onyxmail-archive-keyring.gpg \
  https://yjlion.github.io/OnyxMail/apt/onyxmail-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/onyxmail-archive-keyring.gpg] https://yjlion.github.io/OnyxMail/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/onyxmail.list
sudo apt update
sudo apt install onyxmail
sudo -u onyxmail onyx-server init --hostname mail.example.com --domain example.com
sudo systemctl enable --now onyxmail
```

The repository is signed with the key `B9A8 9710 BBC8 7463 AF05  5B0D 74CA 35C5 9867 3530` and keeps the three newest releases. Without the repository, download the `.deb` for your architecture from the [releases page](https://github.com/Yjlion/OnyxMail/releases) and install it with `sudo apt install ./onyxmail_0.3.0-1_arm64.deb`.

The package:

- installs `onyx-server` and `onyx-bridge` into `/usr/bin`;
- creates the `onyxmail` system user and `/var/lib/onyxmail`;
- installs the hardened systemd unit `onyxmail.service`, which is **not** started until you enable it;
- installs an example configuration at `/etc/onyxmail/onyx.toml.example`.

`init` writes `/etc/onyxmail/onyx.toml`, generates DKIM keys and prints the [DNS records](dns.md) to publish. Continue with [adding users](admin.md#adding-users).

## Option 2: release binaries

Each release has statically linked binaries (musl) for `x86_64`, `aarch64` and `armv7`:

```sh
tar xzf onyxmail-v0.3.0-aarch64-unknown-linux-musl.tar.gz
sudo install -m 0755 onyx-server onyx-bridge /usr/local/bin/
sudo useradd --system --home /var/lib/onyxmail --shell /usr/sbin/nologin onyxmail
sudo mkdir -p /etc/onyxmail /var/lib/onyxmail
sudo chown onyxmail:onyxmail /etc/onyxmail /var/lib/onyxmail
sudo -u onyxmail onyx-server init --hostname mail.example.com --domain example.com
sudo install -m 0644 deploy/onyxmail.service /etc/systemd/system/   # from the source tree
sudo systemctl daemon-reload && sudo systemctl enable --now onyxmail
journalctl -u onyxmail -f
```

The unit runs the server as the unprivileged `onyxmail` user. It grants only `CAP_NET_BIND_SERVICE` (for ports 25/80/443) inside a strict systemd sandbox.

## Option 3: Docker

The image supports `linux/amd64` and `linux/arm64`:

```sh
docker buildx build --platform linux/amd64,linux/arm64 -f deploy/Dockerfile -t onyxmail .

docker run --rm -v onyx-conf:/etc/onyxmail -v onyx-data:/data onyxmail \
  init --hostname mail.example.com --domain example.com --data-dir /data
docker run -d --name onyxmail --restart unless-stopped \
  -v onyx-conf:/etc/onyxmail -v onyx-data:/data -p 25:25 -p 80:80 -p 443:443 onyxmail
docker exec -it onyxmail onyx-server user add you@example.com --admin
```

## Option 4: from source

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --locked --version "$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')"
crates/onyx-web/build.sh                     # web client -> crates/onyx-web/dist
cargo build --release -p onyx-server -p onyx-bridge
```

The web client is embedded into the `onyx-server` binary at build time. To build ARM binaries on a PC, use [`cross`](https://github.com/cross-rs/cross): `cross build --release --target aarch64-unknown-linux-musl -p onyx-server`.

## Behind a reverse proxy

If another web server (Caddy, nginx...) already owns port 443:

```toml
[http]
listen = "127.0.0.1:8080"
tls = false
trust_proxy = true
```

- Proxy everything to `127.0.0.1:8080`, pass `X-Forwarded-For`, and **disable response buffering** for `/api/v1/events` (a server-sent events stream).
- Port 25 is still served by OnyxMail itself. Keep `[acme]` (OnyxMail then needs port 80, or have the proxy forward `/.well-known/acme-challenge/` to it), or point `[tls]` at the proxy's certificate files so SMTP can offer STARTTLS.

## First login

Open `https://mail.example.com/#/signup/…` (the link printed by `user add`). Choose a password of at least 10 characters. Your keys are generated in the browser, so the server never learns your password. **There is no password recovery**, so store it in a password manager.
