#!/bin/sh
# Builds the browser version into web/: the kernel as WebAssembly plus the
# Alpine aarch64 rootfs it boots. Serve the folder with any static server.
set -eu
cd "$(dirname "$0")/.."
cargo rustc --release --lib --target wasm32-unknown-unknown --crate-type cdylib \
    --config profile.release.debug=0 --config profile.release.strip=true
cp target/wasm32-unknown-unknown/release/unlinux.wasm web/
[ -f web/alpine-minirootfs-aarch64.tar.gz ] || curl -fsSL -o web/alpine-minirootfs-aarch64.tar.gz \
    https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/aarch64/alpine-minirootfs-3.22.8-aarch64.tar.gz
# app bundles (Alpine packages + dependencies) for the launcher
[ -d web/apps ] || python3 web/fetch-apps.py web/alpine-minirootfs-aarch64.tar.gz web/apps
echo "built web/. Serve it with: python3 -m http.server -d web 8000"
