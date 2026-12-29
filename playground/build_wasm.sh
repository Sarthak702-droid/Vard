#!/usr/bin/env sh
set -eu

# Builds the pure-Rust Vard cdylib for the browser playground (`playground/vard.wasm`).
# Exposes `vard_alloc`, `vard_dealloc`, `vard_free_result`, `vard_check_json`,
# and `vard_run_json` with zero external C/clang/wasm-bindgen dependencies.
if ! rustup target list --installed | grep -q "wasm32-unknown-unknown"; then
  echo "Installing wasm32-unknown-unknown target..."
  rustup target add wasm32-unknown-unknown
fi

cargo build --lib --release --target wasm32-unknown-unknown --locked
cp target/wasm32-unknown-unknown/release/vard.wasm playground/vard.wasm
head -c 4 playground/vard.wasm | od -An -tx1 | tr -d ' \n' | grep -q '^0061736d$'
ls -lh playground/vard.wasm
echo "Built and verified playground/vard.wasm"
