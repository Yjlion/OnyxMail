#!/bin/bash
# Real-browser end-to-end run of the web client, which also refreshes screenshots/.
# Needs Docker. Usage: tools/screenshots/take.sh   (from the repository root)
set -euo pipefail
cd "$(dirname "$0")/../.."
crates/onyx-web/build.sh
cargo build -p onyx-server
URL=$(tools/screenshots/setup.sh "$PWD/target/debug/onyx-server")
mkdir -p tools/screenshots/out
trap 'pkill -x onyx-server || true' EXIT
docker run --rm --network host --ipc=host -v "$PWD/tools/screenshots:/work" -w /work \
  mcr.microsoft.com/playwright/python:v1.56.0-noble \
  bash -c "pip install -q --root-user-action=ignore playwright==1.56.0 && python run.py '$URL' /work/out"
cp tools/screenshots/out/*.png screenshots/
echo "screenshots updated in screenshots/"
