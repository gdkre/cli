#!/usr/bin/env sh
# Uninstall GDK (CLI, Desktop bundle, PATH entries, and optionally GDK managed data)
# on macOS and Linux when `gdk` is missing or broken.
#
# Usage:
#   curl -fsSL https://gdk.re/uninstall | sh
#   sh uninstall.sh [--wipe] [--include-projects] [--dry-run]
#
# Environment overrides:
#   GDK_DATA_DIR          Custom GDK data directory
#   GDK_INSTALL_DIR       CLI install directory (default: $HOME/.local/bin)
#   GDK_WIPE              Set to 1 to wipe managed GDK data (preserves projects/)
#   GDK_INCLUDE_PROJECTS  Set to 1 with GDK_WIPE=1 to also delete projects/
#   GDK_DRY_RUN           Set to 1 to preview removals without modifying disk
set -eu

WIPE="${GDK_WIPE:-0}"
INCLUDE_PROJECTS="${GDK_INCLUDE_PROJECTS:-0}"
DRY_RUN="${GDK_DRY_RUN:-0}"

for arg in "$@"; do
  case "$arg" in
    --wipe|--purge-data) WIPE=1 ;;
    --include-projects)  INCLUDE_PROJECTS=1 ;;
    --dry-run)           DRY_RUN=1 ;;
    -h|--help)
      echo "Usage: uninstall.sh [--wipe] [--include-projects] [--dry-run]"
      exit 0
      ;;
    *)
      echo "error: unknown flag '$arg'" >&2
      exit 2
      ;;
  esac
done

if [ "$INCLUDE_PROJECTS" = "1" ] && [ "$WIPE" != "1" ]; then
  echo "error: --include-projects requires --wipe" >&2
  exit 2
fi

OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
INSTALL_DIR="${GDK_INSTALL_DIR:-$HOME/.local/bin}"

if [ -n "${GDK_DATA_DIR:-}" ]; then
  DATA_DIR="$GDK_DATA_DIR"
  ISOLATED=1
else
  ISOLATED=0
  case "$OS_RAW" in
    darwin*) DATA_DIR="$HOME/Library/Application Support/negative/gdk" ;;
    *)       DATA_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/negative/gdk" ;;
  esac
fi

remove_path() {
  target="$1"
  if [ -e "$target" ] || [ -L "$target" ]; then
    if [ "$DRY_RUN" = "1" ]; then
      echo "[dry-run] Would remove $target"
    else
      rm -rf "$target"
      echo "Removed $target"
    fi
  fi
}

strip_rc_block() {
  rc="$1"
  [ -f "$rc" ] || return 0
  grep -Fq "# Added by gdk-cli installer" "$rc" || return 0
  if [ "$DRY_RUN" = "1" ]; then
    echo "[dry-run] Would strip gdk-cli PATH block from $rc"
    return 0
  fi
  tmp="${rc}.gdk-uninstall.$$"
  awk '
    /^[[:space:]]*# Added by gdk-cli installer[[:space:]]*$/ { skip=1; next }
    skip==1 && (/^[[:space:]]*export PATH=/ || /^[[:space:]]*fish_add_path /) { skip=0; next }
    { skip=0; print }
  ' "$rc" > "$tmp"
  mv -f "$tmp" "$rc"
  echo "Cleaned gdk-cli PATH block from $rc"
}

# 1. Remove CLI binary and empty bin dir.
remove_path "$INSTALL_DIR/gdk"
remove_path "$INSTALL_DIR/gdk.old"

# 2. Remove shell RC installer PATH blocks (skip when targeting an isolated GDK_DATA_DIR).
if [ "$ISOLATED" = "0" ]; then
  for rc in "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.zshrc" "$HOME/.profile" "${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"; do
    strip_rc_block "$rc"
  done
fi

# 3. Remove managed desktop installs under <data_dir>/desktops and native/Velopack desktop bundles.
remove_path "$DATA_DIR/desktops"
if [ -n "${GDK_VELOPACK_DIR:-}" ]; then
  case "$GDK_VELOPACK_DIR" in
    none|off|0) ;;
    *) remove_path "$GDK_VELOPACK_DIR" ;;
  esac
elif [ "$ISOLATED" = "0" ]; then
  case "$OS_RAW" in
    darwin*)
      remove_path "/Applications/GDK.app"
      remove_path "$HOME/Applications/GDK.app"
      ;;
    *)
      remove_path "${XDG_DATA_HOME:-$HOME/.local/share}/GDK"
      remove_path "${XDG_DATA_HOME:-$HOME/.local/share}/applications/GDK.desktop"
      remove_path "${XDG_DATA_HOME:-$HOME/.local/share}/applications/gdk.desktop"
      ;;
  esac
fi

# 4. Wipe managed data directories only when --wipe is explicitly passed.
if [ "$WIPE" = "1" ]; then
  for d in config licenses engines desktops cache logs symbols signatures plugins removed-plugins agents agent live_modules bin; do
    remove_path "$DATA_DIR/$d"
  done
  for f in backend.txt engine.txt pdb-symbol-servers.txt .uninstall-wipe install-state.json; do
    remove_path "$DATA_DIR/$f"
  done
  if [ "$INCLUDE_PROJECTS" = "1" ]; then
    remove_path "$DATA_DIR/projects"
  fi
  if [ "$ISOLATED" = "0" ]; then
    case "$OS_RAW" in
      linux*)
        XDG_CFG="${XDG_CONFIG_HOME:-$HOME/.config}/negative/gdk"
        if [ "$XDG_CFG" != "$DATA_DIR" ]; then
          remove_path "$XDG_CFG"
        fi
        ;;
    esac
  fi
  if [ "$DRY_RUN" != "1" ] && [ -d "$DATA_DIR" ]; then
    rmdir "$DATA_DIR" 2>/dev/null || true
  fi
else
  echo "Preserved GDK user data under $DATA_DIR (pass --wipe to remove managed data)."
fi
