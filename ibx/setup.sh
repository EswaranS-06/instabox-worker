#!/usr/bin/env bash
set -euo pipefail

# Linux setup script for ibx (InstaBox Rust TUI).
# Checks prerequisites, installs Rust and the instabox CLI if missing,
# builds & installs `ibx`, sets up ~/.config/ibx, and runs `ibx doctor`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info() { printf '\033[1;34m[ibx-setup]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[ibx-setup]\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[1;31m[ibx-setup]\033[0m %s\n' "$*" >&2; exit 1; }

if [[ "$(uname -s)" != "Linux" ]]; then
  fail "This script is for Linux (including WSL). Detected: $(uname -s)"
fi

if [[ ! -f "$SCRIPT_DIR/Cargo.toml" ]]; then
  fail "Run this script from inside the ibx/ directory (Cargo.toml not found)."
fi

# 1. Check basic build tools
missing_tools=()
for cmd in curl cc; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    missing_tools+=("$cmd")
  fi
done

if (( ${#missing_tools[@]} > 0 )); then
  fail "Missing required system tool(s): ${missing_tools[*]}. Install them (e.g. 'sudo apt install -y curl build-essential') and re-run."
fi

# 2. Check / install Rust (cargo + rustc)
if [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck source=/dev/null
  source "$HOME/.cargo/env"
fi

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  info "Rust (cargo/rustc) not found. Installing via rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  # shellcheck source=/dev/null
  source "$HOME/.cargo/env"
else
  info "Rust found: $(rustc --version)"
fi

# 3. Check / install official instabox CLI
if ! command -v instabox >/dev/null 2>&1; then
  if command -v npm >/dev/null 2>&1; then
    info "instabox CLI not found. Installing globally with npm..."
    npm install -g instabox
  else
    fail "instabox CLI not found and npm is not installed. Install Node.js/npm and run 'npm install -g instabox', then re-run."
  fi
else
  info "instabox CLI found: $(instabox --quiet --version 2>/dev/null || echo ok)"
fi

# 4. Prepare ~/.config/ibx with secure permissions (0700)
VAULT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/ibx"
if [[ ! -d "$VAULT_DIR" ]]; then
  mkdir -p "$VAULT_DIR"
fi
chmod 700 "$VAULT_DIR"
info "Vault directory ready: $VAULT_DIR (mode 700)"

# 5. Build and install ibx
info "Building and installing ibx from $SCRIPT_DIR..."
cargo install --path "$SCRIPT_DIR" --locked

# 6. Verify installation
IBX_BIN="${CARGO_HOME:-$HOME/.cargo}/bin/ibx"
if command -v ibx >/dev/null 2>&1; then
  info "Running 'ibx doctor'..."
  ibx doctor || true
elif [[ -x "$IBX_BIN" ]]; then
  info "Running '$IBX_BIN doctor'..."
  "$IBX_BIN" doctor || true
  warn "Add '${CARGO_HOME:-$HOME/.cargo}/bin' to your PATH (e.g. 'export PATH=\"\$HOME/.cargo/bin:\$PATH\"')."
else
  fail "ibx binary not found after cargo install."
fi

info "Setup complete! Run 'ibx' to launch the TUI, then use 'account add' to add your InstaBox API key."
