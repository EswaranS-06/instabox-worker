#!/usr/bin/env bash
set -euo pipefail

# Per-user installer and updater for ibx on Linux.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/EswaranS-06/instabox-worker/main/ibx/setup.sh | bash

_IBX_SETUP_TMP=""

_ibx_cleanup() {
  if [ -n "${_IBX_SETUP_TMP:-}" ] && [ -d "${_IBX_SETUP_TMP}" ]; then
    rm -rf "${_IBX_SETUP_TMP}"
  fi
}

main() {
  local repo="EswaranS-06/instabox-worker"
  local install_dir="${HOME}/.local/bin"
  local bin_path="${install_dir}/ibx"
  local vault_dir="${XDG_CONFIG_HOME:-${HOME}/.config}/ibx"
  local from_source="${IBX_FROM_SOURCE:-0}"
  local req_version="${IBX_VERSION:-}"
  local req_ref="${IBX_REF:-main}"
  local repo_url="${IBX_REPO_URL:-https://github.com/${repo}.git}"
  local api_url="${IBX_RELEASES_API_URL:-https://api.github.com/repos/${repo}/releases?per_page=20}"

  info() { printf '[ibx-setup] %s\n' "$*"; }
  warn() { printf '[ibx-setup] WARN: %s\n' "$*" >&2; }
  fail() { printf '[ibx-setup] ERROR: %s\n' "$*" >&2; return 1; }

  trap _ibx_cleanup EXIT INT TERM

  if [ "$(uname -s)" != "Linux" ]; then
    fail "This script is for Linux. Detected: $(uname -s)"
  fi

  command -v curl >/dev/null 2>&1 || fail "curl is required."

  local arch asset_name=""
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) asset_name="ibx-linux-x86_64" ;;
    aarch64|arm64) asset_name="ibx-linux-arm64" ;;
    *)
      warn "Unsupported CPU architecture for prebuilt binary: ${arch}"
      asset_name=""
      ;;
  esac

  _IBX_SETUP_TMP="$(mktemp -d)"
  local tmp_dir="${_IBX_SETUP_TMP}"

  if pgrep -x ibx >/dev/null 2>&1; then
    warn "ibx is currently running; close running sessions after update to use the new binary."
  fi

  local installed_ver=""
  if [ -x "${bin_path}" ]; then
    installed_ver="$("${bin_path}" --version 2>/dev/null | awk '{print $2}' || true)"
  fi

  local built_bin=""
  local target_ver=""

  if [ "${from_source}" != "1" ] && [ -n "${asset_name}" ]; then
    local release_tag=""
    if [ -n "${req_version}" ]; then
      target_ver="${req_version#ibx-v}"
      release_tag="ibx-v${target_ver}"
    else
      local http_code
      http_code="$(curl -sS -w '%{http_code}' -o "${tmp_dir}/releases.json" \
        -H "Accept: application/vnd.github+json" \
        -H "User-Agent: ibx-setup" \
        "${api_url}" || printf '000')"

      if [ "${http_code}" = "000" ]; then
        fail "Network error contacting GitHub Releases. Check your internet connection."
      elif [ "${http_code}" = "403" ] || [ "${http_code}" = "429" ]; then
        fail "GitHub API rate limit reached (HTTP ${http_code}). Retry later or set IBX_VERSION=x.y.z."
      elif [ "${http_code}" != "200" ]; then
        warn "GitHub Releases lookup returned HTTP ${http_code}; falling back to source build."
      else
        release_tag="$(parse_latest_ibx_tag "${tmp_dir}/releases.json")"
        if [ -n "${release_tag}" ]; then
          target_ver="${release_tag#ibx-v}"
        fi
      fi
    fi

    if [ -n "${release_tag}" ]; then
      if [ -n "${installed_ver}" ] && [ "${installed_ver}" = "${target_ver}" ]; then
        info "ibx ${installed_ver} is already up to date."
      else
        local base_dl="https://github.com/${repo}/releases/download/${release_tag}"
        local sums_file="${tmp_dir}/SHA256SUMS"
        local dl_bin="${tmp_dir}/${asset_name}"
        info "Downloading ${release_tag} (${asset_name})..."
        if curl -fsSL -o "${sums_file}" "${base_dl}/SHA256SUMS" && \
           curl -fsSL -o "${dl_bin}" "${base_dl}/${asset_name}"; then
          verify_sha256 "${dl_bin}" "${sums_file}" "${asset_name}" || fail "SHA256 verification failed for ${asset_name}."
          chmod +x "${dl_bin}"
          built_bin="${dl_bin}"
        else
          warn "Release binary download failed for ${release_tag}; falling back to source build."
        fi
      fi
    fi
  fi

  if [ -z "${built_bin}" ] && { [ -z "${installed_ver}" ] || [ "${from_source}" = "1" ] || [ -z "${target_ver}" ]; }; then
    info "Building ibx from source (ref: ${req_ref})..."
    command -v git >/dev/null 2>&1 || fail "git is required to build from source."
    command -v cc >/dev/null 2>&1 || fail "A C compiler (cc/gcc) is required to build from source. Install build-essential."

    if [ -f "${HOME}/.cargo/env" ]; then
      # shellcheck source=/dev/null
      . "${HOME}/.cargo/env"
    fi
    if ! command -v cargo >/dev/null 2>&1; then
      info "Installing Rust toolchain via rustup..."
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path
      # shellcheck source=/dev/null
      . "${HOME}/.cargo/env"
    fi

    local src_dir="${tmp_dir}/src"
    git clone --depth 1 --filter=blob:none --sparse --branch "${req_ref}" \
      "${repo_url}" "${src_dir}"
    git -C "${src_dir}" sparse-checkout set ibx
    (cd "${src_dir}/ibx" && cargo build --release)
    built_bin="${src_dir}/ibx/target/release/ibx"
  fi

  if [ -n "${built_bin}" ]; then
    mkdir -p "${install_dir}"
    local stage_bin="${install_dir}/.ibx.tmp.$$"
    cp "${built_bin}" "${stage_bin}"
    chmod 0755 "${stage_bin}"
    mv -f "${stage_bin}" "${bin_path}"
    info "Installed ibx to ${bin_path}"
  fi

  ensure_linux_path "${install_dir}"

  if [ ! -d "${vault_dir}" ]; then
    mkdir -p "${vault_dir}"
    chmod 0700 "${vault_dir}"
  fi

  ensure_runtime_deps

  "${bin_path}" --version
  "${bin_path}" doctor
}

parse_latest_ibx_tag() {
  local json_file="$1"
  grep -o '"tag_name"[[:space:]]*:[[:space:]]*"ibx-v[^"]*"' "${json_file}" \
    | head -n 1 \
    | sed -E 's/.*"([^"]+)"$/\1/' || true
}

verify_sha256() {
  local file_path="$1"
  local sums_file="$2"
  local asset_name="$3"
  local expected actual

  expected="$(awk -v name="${asset_name}" '$2 == name || $2 == "*" name { print $1; exit }' "${sums_file}")"
  if [ -z "${expected}" ]; then
    return 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${file_path}" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "${file_path}" | awk '{print $1}')"
  else
    return 1
  fi
  [ "${expected}" = "${actual}" ]
}

ensure_linux_path() {
  local dir="$1"
  case ":${PATH}:" in
    *":${dir}:"*) ;;
    *) export PATH="${dir}:${PATH}" ;;
  esac

  local line="export PATH=\"\$HOME/.local/bin:\$PATH\""
  local rc
  for rc in "${HOME}/.profile" "${HOME}/.bashrc" "${HOME}/.zshrc"; do
    if [ -f "${rc}" ] || [ "${rc}" = "${HOME}/.profile" ]; then
      if [ ! -f "${rc}" ] || ! grep -Fq ".local/bin" "${rc}"; then
        printf '\n%s\n' "${line}" >> "${rc}"
      fi
    fi
  done
}

ensure_runtime_deps() {
  if ! command -v ssh >/dev/null 2>&1; then
    printf '[ibx-setup] WARN: ssh not found on PATH. Install openssh-client to use ibx ssh.\n' >&2
  fi

  if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
    printf '[ibx-setup] WARN: Node.js/npm not found. Install Node.js LTS, then run: npm install -g instabox\n' >&2
    return 0
  fi

  if ! command -v instabox >/dev/null 2>&1; then
    printf '[ibx-setup] Installing instabox CLI via npm...\n'
    if ! npm install -g instabox >/dev/null 2>&1; then
      mkdir -p "${HOME}/.local"
      npm install -g --prefix "${HOME}/.local" instabox
    fi
  fi
}

main "$@"
