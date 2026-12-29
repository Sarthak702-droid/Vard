#!/usr/bin/env sh
set -eu

# Builds pure-Rust Vard for WebAssembly (zero C/clang/ring dependencies).
# Note: src/ has no custom #[no_mangle]/wasm-bindgen exports and playground/index.html
# currently runs a static JS preview without instantiating WebAssembly.
# Cargo.toml declares [[bin]] name = "vard" with no cdylib [lib], so --bin vard
# explicitly builds target/wasm32-unknown-unknown/release/vard.wasm (WASM MVP binary).
if ! rustup target list --installed | grep -q "wasm32-unknown-unknown"; then
  echo "Installing wasm32-unknown-unknown target..."
  rustup target add wasm32-unknown-unknown
fi

cargo build --release --bin vard --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/vard.wasm playground/vard.wasm
head -c 4 playground/vard.wasm | od -An -tx1 | tr -d ' \n' | grep -q '^0061736d$'
echo "Built and verified playground/vard.wasm"
