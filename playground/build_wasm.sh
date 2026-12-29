#!/usr/bin/env sh
set -eu

# Builds Vard interpreter library for WebAssembly (browser playground)
if ! rustup target list --installed | grep -q "wasm32-unknown-unknown"; then
  echo "Installing wasm32-unknown-unknown target..."
  rustup target add wasm32-unknown-unknown
fi

cargo build --lib --release --target wasm32-unknown-unknown
echo "Built target/wasm32-unknown-unknown/release/vard.wasm (or libvard.rlib)"
