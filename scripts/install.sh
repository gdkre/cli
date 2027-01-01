#!/usr/bin/env sh
# Install the standalone GDK CLI (`gdk`) on macOS and Linux (x64 / arm64).
#
# Usage:
#   curl -fsSL https://gdk.re/cli | sh
#
# Environment overrides:
#   GDK_CLI_VERSION       Pin a specific version (default: latest)
#   GDK_INSTALL_DIR       Target bin directory (default: $HOME/.local/bin)
#   GDK_CLI_MANIFEST_URL  Direct URL to a manifest.json (useful for mirrors/testing)
#   GDK_BASE_URL          Optional API origin (default: https://gdk.re)
#   GDK_GITHUB_REPO       GitHub repo slug (default: gdkre/cli)
#   GDK_NO_MODIFY_PATH    Set to 1 to skip editing shell rc files
#   GDK_ALLOW_UNVERIFIED  Set to 1 to bypass missing SHA-256 checksum errors
set -eu

VERSION="${GDK_CLI_VERSION:-latest}"
REPO="${GDK_GITHUB_REPO:-gdkre/cli}"
BASE_URL="${GDK_BASE_URL:-https://gdk.re}"
MANIFEST_URL="${GDK_CLI_MANIFEST_URL:-}"
INSTALL_DIR="${GDK_INSTALL_DIR:-$HOME/.local/bin}"
NO_MODIFY_PATH="${GDK_NO_MODIFY_PATH:-0}"
ALLOW_UNVERIFIED="${GDK_ALLOW_UNVERIFIED:-0}"

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  linux*)  OS="linux" ;;
  darwin*) OS="macos" ;;
  *)
    echo "error: unsupported OS '$OS_RAW' (use install.ps1 on Windows)" >&2
    exit 1
    ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64)  ARCH="x64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "error: unsupported architecture '$ARCH_RAW'" >&2
    exit 1
    ;;
esac

TARGET="${OS}-${ARCH}"
CLEAN_VER="$(printf '%s' "$VERSION" | sed 's/^v//')"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

MANIFEST_FILE="$TMP_DIR/manifest.json"
RESOLVED_VER=""
RESOLVED_COMMIT=""
DL_URL=""
EXPECTED_SHA=""
FILENAME=""

parse_manifest_file() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$1" "$TARGET" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
tid = sys.argv[2]
art = (data.get("artifacts") or {}).get(tid)
if not art and data.get("releases"):
    art = (data["releases"][0].get("artifacts") or {}).get(tid)
if not art:
    sys.exit(2)
ver = str(data.get("version") or data.get("latest") or "").lstrip("v")
commit = str(data.get("commit") or (data.get("releases") or [{}])[0].get("commit") or "").strip()
fn = art.get("filename") or f"gdk-cli-{tid}.tar.gz"
print(ver)
print(art.get("url", ""))
print(art.get("sha256", ""))
print(fn)
print(commit)
PY
    return $?
  fi

  if command -v jq >/dev/null 2>&1; then
    jq -r --arg t "$TARGET" '
      (.artifacts[$t] // .releases[0].artifacts[$t]) as $a |
      if $a == null then halt_error(2) else
        ((.version // .latest // "") | ltrimstr("v")),
        ($a.url // ""),
        ($a.sha256 // ""),
        ($a.filename // ("gdk-cli-" + $t + ".tar.gz")),
        (.commit // .releases[0].commit // "")
      end
    ' "$1"
    return $?
  fi

  return 3
}

extract_simple_json_field() {
  printf '%s' "$1" | sed -n "s/.*\"$2\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n 1
}

if [ -n "$MANIFEST_URL" ]; then
  echo "Fetching gdk-cli manifest from $MANIFEST_URL..."
  curl -fsSL -H "User-Agent: gdk-cli-installer" -o "$MANIFEST_FILE" "$MANIFEST_URL"
else
  # Try origin download descriptor first when configured, falling back to public GitHub Releases.
  ORIGIN_JSON=""
  if [ -n "$BASE_URL" ]; then
    ORIGIN_URL="${BASE_URL%/}/api/cli/download?version=${VERSION}&target=${TARGET}&format=json"
    ORIGIN_JSON="$(curl -fsSL -H "User-Agent: gdk-cli-installer" "$ORIGIN_URL" 2>/dev/null || true)"
  fi

  if [ -n "$ORIGIN_JSON" ] && printf '%s' "$ORIGIN_JSON" | grep -q '"url"'; then
    RESOLVED_VER="$(extract_simple_json_field "$ORIGIN_JSON" version | sed 's/^v//')"
    RESOLVED_COMMIT="$(extract_simple_json_field "$ORIGIN_JSON" commit)"
    DL_URL="$(extract_simple_json_field "$ORIGIN_JSON" url)"
    EXPECTED_SHA="$(extract_simple_json_field "$ORIGIN_JSON" sha256)"
    FILENAME="$(extract_simple_json_field "$ORIGIN_JSON" filename)"
  else
    if [ "$CLEAN_VER" = "latest" ] || [ -z "$CLEAN_VER" ]; then
      GH_MANIFEST_URL="https://github.com/${REPO}/releases/download/latest/manifest.json"
    else
      GH_MANIFEST_URL="https://github.com/${REPO}/releases/download/v${CLEAN_VER}/manifest.json"
    fi
    echo "Fetching gdk-cli release metadata (${TARGET}, ${VERSION})..."
    curl -fsSL -H "User-Agent: gdk-cli-installer" -o "$MANIFEST_FILE" "$GH_MANIFEST_URL"
  fi
fi

if [ -z "$DL_URL" ]; then
  PARSED="$(parse_manifest_file "$MANIFEST_FILE" || true)"
  if [ -n "$PARSED" ]; then
    RESOLVED_VER="$(printf '%s\n' "$PARSED" | sed -n '1p')"
    DL_URL="$(printf '%s\n' "$PARSED" | sed -n '2p')"
    EXPECTED_SHA="$(printf '%s\n' "$PARSED" | sed -n '3p')"
    FILENAME="$(printf '%s\n' "$PARSED" | sed -n '4p')"
    RESOLVED_COMMIT="$(printf '%s\n' "$PARSED" | sed -n '5p')"
  else
    # Fallback when neither python3 nor jq is installed.
    RESOLVED_VER="$(sed -n 's/.*"latest"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$MANIFEST_FILE" | head -n 1 | sed 's/^v//')"
    RESOLVED_COMMIT="$(sed -n 's/.*"commit"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$MANIFEST_FILE" | head -n 1)"
    if [ -z "$RESOLVED_VER" ]; then
      RESOLVED_VER="$CLEAN_VER"
    fi
    if [ "$CLEAN_VER" = "latest" ] || [ -z "$CLEAN_VER" ]; then
      FILENAME="gdk-cli-${TARGET}.tar.gz"
      DL_URL="https://github.com/${REPO}/releases/download/latest/${FILENAME}"
    else
      FILENAME="gdk-cli-${RESOLVED_VER}-${TARGET}.tar.gz"
      DL_URL="https://github.com/${REPO}/releases/download/v${RESOLVED_VER}/${FILENAME}"
    fi
  fi
fi

if [ -z "$DL_URL" ]; then
  echo "error: failed to resolve gdk-cli download URL for ${TARGET}" >&2
  exit 1
fi

RELEASE_LABEL="${RESOLVED_COMMIT:-v${RESOLVED_VER:-$CLEAN_VER}}"
ARCHIVE="$TMP_DIR/${FILENAME:-gdk-cli.tar.gz}"
echo "Downloading gdk-cli (${RELEASE_LABEL}, ${TARGET})..."
curl -fL --progress-bar -H "User-Agent: gdk-cli-installer" -o "$ARCHIVE" "$DL_URL"

if [ -z "$EXPECTED_SHA" ]; then
  if [ "$ALLOW_UNVERIFIED" != "1" ]; then
    echo "error: release metadata is missing a SHA-256 checksum (set GDK_ALLOW_UNVERIFIED=1 to override)" >&2
    exit 1
  fi
else
  EXPECTED_LOWER="$(printf '%s' "$EXPECTED_SHA" | tr '[:upper:]' '[:lower:]')"
  case "$EXPECTED_LOWER" in
    *[!0-9a-f]*)
      echo "error: invalid SHA-256 checksum format: $EXPECTED_SHA" >&2
      exit 1
      ;;
  esac
  if [ "${#EXPECTED_LOWER}" -ne 64 ]; then
    echo "error: invalid SHA-256 checksum length: $EXPECTED_SHA" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_SHA="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    ACTUAL_SHA="$(shasum -a 256 "$ARCHIVE" | awk '{print $1}')"
  else
    if [ "$ALLOW_UNVERIFIED" != "1" ]; then
      echo "error: neither sha256sum nor shasum found; cannot verify SHA-256 (set GDK_ALLOW_UNVERIFIED=1 to override)" >&2
      exit 1
    fi
    ACTUAL_SHA=""
  fi
  if [ -n "$ACTUAL_SHA" ]; then
    ACTUAL_LOWER="$(printf '%s' "$ACTUAL_SHA" | tr '[:upper:]' '[:lower:]')"
    if [ "$ACTUAL_LOWER" != "$EXPECTED_LOWER" ]; then
      echo "error: SHA-256 mismatch (expected $EXPECTED_LOWER, got $ACTUAL_LOWER)" >&2
      exit 1
    fi
  fi
fi

EXTRACT_DIR="$TMP_DIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE" -C "$EXTRACT_DIR"

BIN_SRC=""
if [ -f "$EXTRACT_DIR/gdk" ]; then
  BIN_SRC="$EXTRACT_DIR/gdk"
else
  BIN_SRC="$(find "$EXTRACT_DIR" -type f -name gdk | head -n 1 || true)"
fi

if [ -z "$BIN_SRC" ] || [ ! -f "$BIN_SRC" ]; then
  echo "error: downloaded archive did not contain the 'gdk' binary" >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR"
STAGED="$INSTALL_DIR/.gdk.new.$$"
cp "$BIN_SRC" "$STAGED"
chmod 0755 "$STAGED"
mv -f "$STAGED" "$INSTALL_DIR/gdk"

if [ "$NO_MODIFY_PATH" != "1" ]; then
  case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      EXPORT_LINE="export PATH=\"${INSTALL_DIR}:\$PATH\""
      SHELL_NAME="$(basename "${SHELL:-}")"
      case "$SHELL_NAME" in
        fish)
          FISH_CFG="${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"
          mkdir -p "$(dirname "$FISH_CFG")"
          if ! grep -F "$INSTALL_DIR" "$FISH_CFG" >/dev/null 2>&1; then
            printf '\n# Added by gdk-cli installer\nfish_add_path "%s"\n' "$INSTALL_DIR" >> "$FISH_CFG"
          fi
          echo "Added $INSTALL_DIR to $FISH_CFG (restart your shell or run: fish_add_path \"$INSTALL_DIR\")"
          ;;
        zsh)
          TARGET_RC="$HOME/.zshrc"
          if ! grep -F "$INSTALL_DIR" "$TARGET_RC" >/dev/null 2>&1; then
            printf '\n# Added by gdk-cli installer\n%s\n' "$EXPORT_LINE" >> "$TARGET_RC"
          fi
          echo "Added $INSTALL_DIR to $TARGET_RC (restart your shell or run: $EXPORT_LINE)"
          ;;
        bash)
          if [ "$OS" = "macos" ] && [ -f "$HOME/.bash_profile" ] && [ ! -f "$HOME/.bashrc" ]; then
            TARGET_RC="$HOME/.bash_profile"
          else
            TARGET_RC="$HOME/.bashrc"
          fi
          if ! grep -F "$INSTALL_DIR" "$TARGET_RC" >/dev/null 2>&1; then
            printf '\n# Added by gdk-cli installer\n%s\n' "$EXPORT_LINE" >> "$TARGET_RC"
          fi
          echo "Added $INSTALL_DIR to $TARGET_RC (restart your shell or run: $EXPORT_LINE)"
          ;;
        *)
          TARGET_RC="$HOME/.profile"
          if ! grep -F "$INSTALL_DIR" "$TARGET_RC" >/dev/null 2>&1; then
            printf '\n# Added by gdk-cli installer\n%s\n' "$EXPORT_LINE" >> "$TARGET_RC"
          fi
          echo "Added $INSTALL_DIR to $TARGET_RC (restart your shell or run: $EXPORT_LINE)"
          ;;
      esac
      ;;
  esac
fi

echo "Installed gdk-cli (${RELEASE_LABEL}) to $INSTALL_DIR/gdk"
echo ""
echo "Next steps:"
echo "  gdk doctor --json"
echo "  gdk auth login"
echo "  gdk engine install latest"
