#!/usr/bin/env sh
set -eu

# Vard single-command installer (macOS & Linux)
# Installs the static `vard` binary into ~/.vard/bin/vard and optionally updates PATH.

NO_MODIFY_PATH="${VARD_NO_MODIFY_PATH:-0}"
for arg in "$@"; do
  case "$arg" in
    --no-modify-path) NO_MODIFY_PATH=1 ;;
    -h|--help)
      echo "Usage: install.sh [--no-modify-path]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 1
      ;;
  esac
done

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

ARCHIVE="vard-$TARGET.tar.gz"
if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/$REPO/releases/latest/download"
else
  BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
fi
URL="$BASE_URL/$ARCHIVE"
SUMS_URL="$BASE_URL/SHA256SUMS.txt"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
chmod 0700 "$TMP_DIR"

echo "Installing Vard ($TARGET) to $BIN_DIR/vard..."
if command -v curl >/dev/null 2>&1 && curl --proto '=https' --tlsv1.2 -fsSLI "$URL" >/dev/null 2>&1; then
  TMP_TAR="$TMP_DIR/$ARCHIVE"
  STAGE_DIR="$TMP_DIR/stage"
  mkdir -p "$STAGE_DIR"

  curl --proto '=https' --tlsv1.2 -fsSL --max-filesize 104857600 "$URL" -o "$TMP_TAR"

  # Verify SHA-256 checksum when SHA256SUMS.txt is published
  if curl --proto '=https' --tlsv1.2 -fsSL --max-filesize 1048576 "$SUMS_URL" -o "$TMP_DIR/SHA256SUMS.txt" 2>/dev/null; then
    EXPECTED="$(awk -v f="$ARCHIVE" '$2 == f || $2 == "*" f { print tolower($1); exit }' "$TMP_DIR/SHA256SUMS.txt")"
    if ! printf '%s' "$EXPECTED" | grep -Eq '^[0-9a-f]{64}$'; then
      echo "Valid SHA-256 checksum entry for $ARCHIVE not found in SHA256SUMS.txt" >&2
      exit 1
    fi
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL="$(sha256sum "$TMP_TAR" | awk '{ print tolower($1) }')"
    elif command -v shasum >/dev/null 2>&1; then
      ACTUAL="$(shasum -a 256 "$TMP_TAR" | awk '{ print tolower($1) }')"
    else
      echo "Neither sha256sum nor shasum is available to verify download integrity" >&2
      exit 1
    fi
    if [ "$ACTUAL" != "$EXPECTED" ]; then
      echo "SHA-256 checksum mismatch for $ARCHIVE (expected $EXPECTED, got $ACTUAL)" >&2
      exit 1
    fi
  else
    echo "Warning: SHA256SUMS.txt not published for $VERSION; skipping checksum verification." >&2
  fi

  # Validate archive entries before extracting to block traversal or unexpected files
  if tar -tzf "$TMP_TAR" | grep -Eq '(^/|\.\./|/\.\.$|^\.\.$)'; then
    echo "Refusing to extract archive containing unsafe path entries" >&2
    exit 1
  fi
  ENTRY="$(tar -tzf "$TMP_TAR" | awk '$0 == "vard" || $0 == "./vard" { print; exit }')"
  if [ -z "$ENTRY" ]; then
    echo "Expected 'vard' binary not found in archive" >&2
    exit 1
  fi
  tar -xzf "$TMP_TAR" -C "$STAGE_DIR" "$ENTRY"
  if [ ! -f "$STAGE_DIR/vard" ] || [ -L "$STAGE_DIR/vard" ]; then
    echo "Extracted 'vard' is not a regular file" >&2
    exit 1
  fi
  chmod 0755 "$STAGE_DIR/vard"
  mv -f "$STAGE_DIR/vard" "$BIN_DIR/vard"
elif [ "${VARD_BUILD_FROM_SOURCE:-0}" = "1" ] && command -v cargo >/dev/null 2>&1 && [ -f "Cargo.toml" ]; then
  echo "Building from local source because VARD_BUILD_FROM_SOURCE=1..."
  cargo build --release
  STAGE_BIN="$TMP_DIR/vard"
  cp target/release/vard "$STAGE_BIN"
  chmod 0755 "$STAGE_BIN"
  mv -f "$STAGE_BIN" "$BIN_DIR/vard"
else
  echo "Could not download $URL. Set VARD_BUILD_FROM_SOURCE=1 inside a trusted checkout to build with cargo." >&2
  exit 1
fi

if [ "$NO_MODIFY_PATH" != "1" ]; then
  PROFILE="$HOME/.profile"
  [ -f "$HOME/.zshrc" ] && PROFILE="$HOME/.zshrc"
  [ -f "$HOME/.bashrc" ] && PROFILE="$HOME/.bashrc"

  if ! grep -Fq "$BIN_DIR" "$PROFILE" 2>/dev/null; then
    printf '\nexport PATH="%s:$PATH"\n' "$BIN_DIR" >> "$PROFILE"
    echo "Added $BIN_DIR to PATH in $PROFILE"
  fi
fi

echo "Vard installed successfully! Run: vard --version"
