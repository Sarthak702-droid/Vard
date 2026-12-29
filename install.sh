#!/usr/bin/env sh
set -eu

# Vard single-command installer (macOS & Linux)
# Installs the static `vard` binary into ~/.vard/bin/vard and updates PATH.

VARD_HOME="${VARD_HOME:-$HOME/.vard}"
BIN_DIR="$VARD_HOME/bin"
REPO="${VARD_REPO:-Sarthak702-droid/Vard}"
VERSION="${VARD_VERSION:-latest}"

mkdir -p "$BIN_DIR" "$VARD_HOME/cache/store/v1" "$VARD_HOME/registries/index.vard.dev"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "$OS" in
  Linux)
    case "$ARCH" in
      x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
      arm64|aarch64) TARGET="aarch64-unknown-linux-musl" ;;
      *) echo "Unsupported Linux architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  Darwin)
    case "$ARCH" in
      x86_64) TARGET="x86_64-apple-darwin" ;;
      arm64) TARGET="aarch64-apple-darwin" ;;
      *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
    esac
    ;;
  *)
    echo "Unsupported OS: $OS (use Windows Winget installer instead)" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/$REPO/releases/latest/download/vard-$TARGET.tar.gz"
else
  URL="https://github.com/$REPO/releases/download/$VERSION/vard-$TARGET.tar.gz"
fi

echo "Installing Vard ($TARGET) to $BIN_DIR/vard..."
if command -v curl >/dev/null 2>&1 && curl -fsSLI "$URL" >/dev/null 2>&1; then
  TMP_TAR="$(mktemp)"
  curl -fsSL "$URL" -o "$TMP_TAR"
  tar -xzf "$TMP_TAR" -C "$BIN_DIR"
  rm -f "$TMP_TAR"
  chmod +x "$BIN_DIR/vard"
elif command -v cargo >/dev/null 2>&1 && [ -f "Cargo.toml" ]; then
  echo "Prebuilt release not found; building from local source with cargo..."
  cargo build --release
  cp target/release/vard "$BIN_DIR/vard"
  chmod +x "$BIN_DIR/vard"
else
  echo "Could not download $URL and no local Rust workspace found." >&2
  exit 1
fi

PROFILE="$HOME/.profile"
[ -f "$HOME/.zshrc" ] && PROFILE="$HOME/.zshrc"
[ -f "$HOME/.bashrc" ] && PROFILE="$HOME/.bashrc"

if ! grep -q "$BIN_DIR" "$PROFILE" 2>/dev/null; then
  printf '\nexport PATH="%s:$PATH"\n' "$BIN_DIR" >> "$PROFILE"
  echo "Added $BIN_DIR to PATH in $PROFILE"
fi

echo "Vard installed successfully! Run: vard --version"
