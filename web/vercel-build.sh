#!/bin/sh
# Vercel build: install a Rust toolchain if the image has none, then build web/.
set -eu
if ! command -v cargo >/dev/null 2>&1; then
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --target wasm32-unknown-unknown
    . "$HOME/.cargo/env"
fi
rustup target add wasm32-unknown-unknown
sh web/build.sh
