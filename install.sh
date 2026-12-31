#!/usr/bin/env sh
set -eu

# Vard single-command installer (macOS & Linux)
# Installs the `vard` binary into ~/.vard/bin/vard, verifies SHA-256, and updates PATH.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Sarthak702-droid/Vard/v0.1.0/install.sh | sh
#   sh install.sh --version v0.1.0
#   sh install.sh --from-source
#   sh install.sh --uninstall

VARD_HOME="${VARD_HOME:-$HOME/.vard}"
BIN_DIR="$VARD_HOME/bin"
REPO="${VARD_REPO:-Sarthak702-droid/Vard}"
VERSION="${VARD_VERSION:-latest}"
NO_MODIFY_PATH="${VARD_NO_MODIFY_PATH:-0}"
FROM_SOURCE="${VARD_BUILD_FROM_SOURCE:-0}"
UNINSTALL=0

usage() {
  cat <<'EOF'
Vard installer (macOS & Linux)

Options:
  --version <tag>       Install a specific release tag (e.g. v0.1.0, or latest)
  --install-dir <dir>   Override binary install directory (default: ~/.vard/bin)
  --no-modify-path      Do not modify shell profile files
  --from-source         Build and install from the current local Vard source tree
  --uninstall           Remove the installed vard binary
  -h, --help            Show this help message

Environment variables:
  VARD_HOME             Base Vard directory (default: $HOME/.vard)
  VARD_VERSION          Release tag to install (default: latest)
  VARD_REPO             GitHub repo slug (default: Sarthak702-droid/Vard)
  VARD_NO_MODIFY_PATH   Set to 1 to skip modifying shell profile files
  VARD_BUILD_FROM_SOURCE Set to 1 to allow building from local source
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      if [ $# -lt 2 ]; then
        echo "error: --version requires a value (e.g. v0.1.0)" >&2
        exit 1
      fi
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --install-dir)
      if [ $# -lt 2 ]; then
        echo "error: --install-dir requires a directory path" >&2
        exit 1
      fi
      BIN_DIR="$2"
      shift 2
      ;;
    --install-dir=*)
      BIN_DIR="${1#*=}"
      shift
      ;;
    --no-modify-path)
      NO_MODIFY_PATH=1
      shift
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'; then
  echo "error: Invalid repository slug '$REPO' (expected owner/repo)." >&2
  exit 1
fi

if [ "$VERSION" != "latest" ] && ! printf '%s' "$VERSION" | grep -Eq '^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "error: Invalid version '$VERSION' (expected 'latest' or semver like v0.1.0)." >&2
  exit 1
fi

if [ "$UNINSTALL" = "1" ]; then
  if [ -e "$BIN_DIR/vard" ]; then
    rm -f "$BIN_DIR/vard"
    echo "Removed $BIN_DIR/vard"
  else
    echo "No vard binary found at $BIN_DIR/vard"
  fi
  if [ -d "$VARD_HOME" ]; then
    echo "Note: Vard home directory ($VARD_HOME) was preserved. Remove it manually to delete caches."
  fi
  exit 0
fi

fetch_file() {
  _url="$1"
  _out="$2"
  _max_bytes="${3:-104857600}"
  if command -v curl >/dev/null 2>&1; then
    curl --proto "=https" --proto-redir "=https" --tlsv1.2 --max-filesize "$_max_bytes" -fsSL --retry 2 "$_url" -o "$_out"
  elif command -v wget >/dev/null 2>&1; then
    _limit=$((_max_bytes + 1))
    _wget_status="$_out.wget_status"
    (wget --https-only -qO- "$_url" && echo 0 > "$_wget_status" || echo $? > "$_wget_status") | head -c "$_limit" > "$_out"
    _actual_bytes="$(wc -c < "$_out" | tr -d '[:space:]')"
    if [ "$_actual_bytes" -gt "$_max_bytes" ]; then
      rm -f "$_out" "$_wget_status"
      echo "error: Download exceeded maximum allowed size ($_max_bytes bytes): $_url" >&2
      return 1
    fi
    _rc="$(cat "$_wget_status" 2>/dev/null || echo 1)"
    rm -f "$_wget_status"
    if [ "$_rc" != "0" ] || [ "$_actual_bytes" -eq 0 ]; then
      rm -f "$_out"
      return 1
    fi
  else
    echo "error: Either curl or wget is required to download Vard." >&2
    return 1
  fi
}

sha256_file() {
  _file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$_file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$_file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$_file" | awk '{print tolower($NF)}'
  else
    echo "error: No SHA-256 tool found (expected sha256sum, shasum, or openssl)." >&2
    return 1
  fi
}

is_local_vard_repo() {
  [ -f "Cargo.toml" ] && grep -Eq '^name[[:space:]]*=[[:space:]]*"vard"' Cargo.toml
}

build_from_source() {
  if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found. Install Rust via https://rustup.rs first." >&2
    exit 1
  fi
  echo "Building Vard from local source with cargo..."
  cargo build --release --locked --bin vard
  cp "target/release/vard" "$BIN_DIR/vard.tmp"
  chmod 0755 "$BIN_DIR/vard.tmp"
  mv -f "$BIN_DIR/vard.tmp" "$BIN_DIR/vard"
}

detect_target() {
  _os="$(uname -s)"
  _arch="$(uname -m)"

  case "$_os" in
    Linux)
      case "$_arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-musl" ;;
        arm64|aarch64) echo "aarch64-unknown-linux-musl" ;;
        *)
          echo "error: Unsupported Linux architecture: $_arch" >&2
          exit 1
          ;;
      esac
      ;;
    Darwin)
      if [ "$_arch" = "x86_64" ] && command -v sysctl >/dev/null 2>&1; then
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
          _arch="arm64"
        fi
      fi
      case "$_arch" in
        x86_64) echo "x86_64-apple-darwin" ;;
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        *)
          echo "error: Unsupported macOS architecture: $_arch" >&2
          exit 1
          ;;
      esac
      ;;
    MINGW*|MSYS*|CYGWIN*)
      echo "error: Detected Windows shell ($_os). Run the PowerShell installer instead:" >&2
      echo "  irm https://raw.githubusercontent.com/$REPO/main/install.ps1 | iex" >&2
      exit 1
      ;;
    *)
      echo "error: Unsupported OS: $_os" >&2
      exit 1
      ;;
  esac
}

mkdir -p "$BIN_DIR" "$VARD_HOME/cache/store/v1" "$VARD_HOME/registries/index.vard.dev"

TMP_DIR="$(mktemp -d)"
chmod 0700 "$TMP_DIR"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

if [ "$FROM_SOURCE" = "1" ]; then
  if ! is_local_vard_repo; then
    echo "error: --from-source must be run from the root of a Vard repository checkout." >&2
    exit 1
  fi
  build_from_source
else
  TARGET="$(detect_target)"
  ARCHIVE_NAME="vard-$TARGET.tar.gz"

  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/$REPO/releases/latest/download"
  else
    BASE_URL="https://github.com/$REPO/releases/download/$VERSION"
  fi

  ARCHIVE_URL="$BASE_URL/$ARCHIVE_NAME"
  SUMS_URL="$BASE_URL/SHA256SUMS"
  TMP_ARCHIVE="$TMP_DIR/$ARCHIVE_NAME"
  TMP_SUMS="$TMP_DIR/SHA256SUMS"

  echo "Installing Vard ($VERSION, $TARGET) to $BIN_DIR/vard..."

  if fetch_file "$ARCHIVE_URL" "$TMP_ARCHIVE" 104857600 2>/dev/null; then
    if ! fetch_file "$SUMS_URL" "$TMP_SUMS" 1048576 2>/dev/null; then
      echo "error: Downloaded archive but could not fetch SHA256SUMS from $SUMS_URL (refusing unverified install)." >&2
      exit 1
    fi

    EXPECTED_SUM="$(awk -v f="$ARCHIVE_NAME" '$2 == f || $2 == ("*" f) { print tolower($1); exit }' "$TMP_SUMS")"
    if ! printf '%s' "$EXPECTED_SUM" | grep -Eq '^[0-9a-f]{64}$'; then
      echo "error: Missing or invalid SHA-256 entry for $ARCHIVE_NAME in SHA256SUMS." >&2
      exit 1
    fi

    ACTUAL_SUM="$(sha256_file "$TMP_ARCHIVE")"
    if [ "$ACTUAL_SUM" != "$EXPECTED_SUM" ]; then
      echo "error: SHA-256 checksum mismatch for $ARCHIVE_NAME!" >&2
      echo "  expected: $EXPECTED_SUM" >&2
      echo "  actual:   $ACTUAL_SUM" >&2
      exit 1
    fi
    echo "Verified SHA-256 checksum."

    # Reject unsafe tar paths (absolute paths or parent traversal) and symlink/hardlink entries before extracting
    if tar -tzf "$TMP_ARCHIVE" | grep -Eq '(^/|\.\./|/\.\.$|^\.\.$)'; then
      echo "error: Refusing to extract archive $ARCHIVE_NAME containing unsafe path entries." >&2
      exit 1
    fi
    if tar -tvzf "$TMP_ARCHIVE" | grep -Eq '^[lh]'; then
      echo "error: Refusing to extract archive $ARCHIVE_NAME containing symlink or hardlink entries." >&2
      exit 1
    fi

    TMP_EXTRACT="$TMP_DIR/extract"
    mkdir -p "$TMP_EXTRACT"
    tar --no-same-owner --no-same-permissions -xzf "$TMP_ARCHIVE" -C "$TMP_EXTRACT"

    EXTRACTED_BIN="$(find "$TMP_EXTRACT" -type f -name vard | head -n 1)"
    if [ -z "$EXTRACTED_BIN" ] || [ ! -f "$EXTRACTED_BIN" ] || [ -L "$EXTRACTED_BIN" ]; then
      echo "error: Archive $ARCHIVE_NAME did not contain a regular 'vard' binary." >&2
      exit 1
    fi

    cp "$EXTRACTED_BIN" "$BIN_DIR/vard.tmp"
    chmod 0755 "$BIN_DIR/vard.tmp"
    mv -f "$BIN_DIR/vard.tmp" "$BIN_DIR/vard"
  else
    echo "error: Could not download prebuilt release from $ARCHIVE_URL." >&2
    echo "Refusing to silently build from a local checkout; pass --from-source or set VARD_BUILD_FROM_SOURCE=1 in a trusted checkout, or install with Cargo:" >&2
    echo "  cargo install --git https://github.com/$REPO.git --locked" >&2
    exit 1
  fi
fi

# Update shell PATH idempotently with proper shell escaping
SHELL_NAME="$(basename "${SHELL:-sh}")"
PROFILE="$HOME/.profile"
BIN_DIR_SH_ESCAPED="'$(printf '%s' "$BIN_DIR" | sed "s/'/'\\\\''/g")'"
PROFILE_LINE="export PATH=$BIN_DIR_SH_ESCAPED:\$PATH"

case "$SHELL_NAME" in
  zsh)
    PROFILE="$HOME/.zshrc"
    ;;
  bash)
    if [ "$(uname -s)" = "Darwin" ] && [ -f "$HOME/.bash_profile" ]; then
      PROFILE="$HOME/.bash_profile"
    else
      PROFILE="$HOME/.bashrc"
    fi
    ;;
  fish)
    PROFILE="$HOME/.config/fish/config.fish"
    BIN_DIR_FISH_ESCAPED="'$(printf '%s' "$BIN_DIR" | sed -e 's/\\/\\\\/g' -e "s/'/\\\\'/g")'"
    PROFILE_LINE="fish_add_path $BIN_DIR_FISH_ESCAPED"
    ;;
esac

if [ "$NO_MODIFY_PATH" = "0" ]; then
  if [ "$SHELL_NAME" = "fish" ]; then
    mkdir -p "$(dirname "$PROFILE")"
  fi
  if ! grep -Fxq "$PROFILE_LINE" "$PROFILE" 2>/dev/null; then
    printf '\n%s\n' "$PROFILE_LINE" >> "$PROFILE"
    echo "Added $BIN_DIR to PATH in $PROFILE"
  fi
fi

echo ""
echo "Vard installed successfully to $BIN_DIR/vard"
"$BIN_DIR/vard" --version || true

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    echo ""
    echo "To start using vard in this terminal, run:"
    echo "  $PROFILE_LINE"
    ;;
esac
echo "Get started: vard new hello"
