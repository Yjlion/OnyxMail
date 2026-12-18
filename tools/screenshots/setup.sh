#!/bin/bash
# Fresh test server for the browser run. Usage: setup.sh <server-binary>
set -e
S=$(dirname "$0"); D=$S/run
pkill -x onyx-server 2>/dev/null || true; sleep 0.5
rm -rf $D && mkdir -p $D
cat > $D/onyx.toml <<CFG
hostname = "mail.onyx.example"
domains = ["onyx.example"]
data_dir = "$D/data"
[http]
listen = "127.0.0.1:18080"
tls = false
[smtp]
listen = "127.0.0.1:12525"
verify_auth = false
[lmtp]
listen = "127.0.0.1:12424"
[webauthn]
rp_id = "localhost"
[relay]
host = "127.0.0.1"
port = 1
security = "none"
CFG
"$1" -c $D/onyx.toml user add alice@onyx.example --admin | grep -o 'http[^ ]*' | sed 's#http://mail.onyx.example#http://127.0.0.1:18080#' > $D/alice.url
(ONYX_LOG=info "$1" -c $D/onyx.toml serve > $D/server.log 2>&1 &)
for i in $(seq 50); do curl -sf http://127.0.0.1:18080/api/v1/info >/dev/null && break; sleep 0.2; done
cat $D/alice.url
