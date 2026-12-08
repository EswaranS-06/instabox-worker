# ibx — InstaBox Rust TUI

Fast terminal UI front-end for the official `instabox` CLI, multi-account API key management, and syncing accounts with the InstaBox Slack Relay Worker.

---

## What It Is

- **Hybrid CLI discovery**: Parses `instabox --quiet __complete` and `--help` output into a cached command catalog with fuzzy palette search (`nucleo-matcher`), live value hints, and `F1`/`?` help panels.
- **Multi-account encrypted vault**: Stores multiple InstaBox accounts locally in `~/.config/ibx/vault.json` encrypted with AES-256-GCM (`~/.config/ibx/master.key`), and injects `INSTABOX_API_KEY` per subprocess without modifying `HOME` or global CLI config.
- **Worker sync & onboarding**: Guides account onboarding (creating/testing webhooks and running `scripts/add-account.mjs` in the Worker repo), rotating keys in D1 (`sync-to-worker`), and checking `GET /health` (`worker-health`).

---

## Requirements

- **Rust** toolchain (`cargo`, `rustc`)
- **Official `instabox` CLI** installed and on `PATH` (`instabox --quiet --version`)
- **Node.js + Wrangler** (only needed for `account onboard` / `sync-to-worker` when running `scripts/add-account.mjs` against Cloudflare D1)

---

## Build and Install

### One-line install & update (recommended)

**Linux** (installs prebuilt `ibx-v*` binary to `~/.local/bin/ibx`, verifies SHA256, checks `ssh`/`node`/`instabox`, or builds from source if needed):

```bash
curl -fsSL https://raw.githubusercontent.com/EswaranS-06/instabox-worker/main/ibx/setup.sh | bash
```

**Windows 10/11** (PowerShell 5.1 or 7; installs `ibx.exe` to `%LOCALAPPDATA%\Programs\ibx`, verifies SHA256, sets `%APPDATA%\ibx` ACLs):

```powershell
irm https://raw.githubusercontent.com/EswaranS-06/instabox-worker/main/ibx/setup.ps1 | iex
```

Re-running the same command updates `ibx` safely (skips if already up to date, never touches `vault.json` or `master.key`).

Optional environment variables for testing or source builds:
- `IBX_FROM_SOURCE=1` — sparse, shallow clone of `ibx/` and build with `cargo build --release`
- `IBX_VERSION=x.y.z` — install a specific `ibx-v<version>` release
- `IBX_REF=<branch>` — branch/tag to clone when building from source

Note: setup runs per-user without `sudo` or Administrator privileges unless a missing system prerequisite (such as `build-essential` on Linux or `winget` Node.js on Windows) prompts for elevation.

### Manual build (Linux)

```bash
git clone --filter=blob:none --sparse https://github.com/EswaranS-06/instabox-worker.git
cd instabox-worker
git sparse-checkout set ibx
cd ibx && cargo install --path . --locked
```

```bash
cargo build --release
```

The release binary is written to `ibx/target/release/ibx`. Install it onto your `PATH` (for example):

```bash
cargo install --path .
```

Run diagnostics before first use:

```bash
ibx doctor
```

---

### Windows (Windows 10/11, PowerShell & Windows Terminal)

Requirements:
- Rust toolchain (`winget install Rustlang.Rustup` or from https://rustup.rs) + Visual Studio C++ Build Tools
- Node.js (`winget install OpenJS.NodeJS.LTS`) and `npm install -g instabox` (`instabox.cmd` on `PATH`)

Build & install in PowerShell:

```powershell
git clone --filter=blob:none --sparse https://github.com/EswaranS-06/instabox-worker.git
cd instabox-worker
git sparse-checkout set ibx
cd ibx
cargo install --path . --locked
ibx doctor
```

Vault files on Windows are stored under `%APPDATA%\ibx` with user-only ACLs (`icacls`).

## Vault and Key Safety

- **Location**: `~/.config/ibx/vault.json` on Linux/macOS (directory mode `0700`, files `0600`) or `%APPDATA%\ibx\vault.json` on Windows (user-only ACL via `icacls`), encrypted with AES-256-GCM using `master.key`.
- **Never commit `vault.json` or `master.key`**: Both are gitignored in the repository root. Back up `master.key` safely; losing it makes `vault.json` unreadable.
- **Memory & log redaction**: Keys are wrapped in `zeroize::Zeroizing<String>` and scrubbed by `src/redact.rs` (`ibk_...`, `whsec_...`, and sensitive env vars) before appearing in UI output, errors, or command history.

---

## Account Commands

Inside the `ibx` TUI command palette:

| Command | Action |
|---|---|
| `account add` | Prompt for account name and `ibk_...` key, verify org ID via `GET /v1/orgs` (with `whoami` fallback), and save to the local vault. |
| `account import <file.json>` | Bulk import accounts from a JSON file (`{"NAME":"ibk_..."}`), supporting `--replace` and `--dry-run`. |
| `account rotate` | Replace the active account's API key (warns if the new key resolves to a different `org_id`). |
| `account remove` | Remove an account from the local vault. |
| `account org` | Show or refresh the active account's resolved `org_id`. |
| `account list` | List stored accounts and active selection. |
| `account switch` (`Ctrl+A`) | Switch the active account used for `instabox` CLI commands. |
| `account test` | Verify the active API key against InstaBox. |

### Bulk Import (`account import`)

Create a temporary JSON file (never commit it — `accounts*.json` is gitignored):

```json
{
  "E02": "ibk_...",
  "E27": "ibk_..."
}
```

Preview with `--dry-run`, then import (or pass `--replace` to overwrite existing names/orgs):

```bash
ibx account import accounts.json --dry-run
ibx account import accounts.json
```

You can also run `account import` from the TUI command palette (type `account import accounts.json` or select `account import` to open the import dialog). Delete the JSON file once imported.

---

## Sync with the Worker

`ibx` locates the Worker repository root automatically (via `IBX_WORKER_DIR` / `WORKER_DIR`, or by walking up from the current directory / binary to find `scripts/add-account.mjs`).

Set the Worker URL and Cloudflare/encryption environment variables before syncing:

```bash
export IBX_WORKER_URL="https://<your-worker-subdomain>.workers.dev"
export CLOUDFLARE_API_TOKEN="<your-token>"
export CLOUDFLARE_ACCOUNT_ID="<your-account-id>"
export ENCRYPTION_KEY="<worker-encryption-key>"
```

- **`worker-health`**: Calls `GET $IBX_WORKER_URL/health` and displays `ok`, account count, and missing settings.
- **`account onboard`**: Verifies the account's `org_id`, creates and tests an InstaBox webhook pointing to `$IBX_WORKER_URL/`, runs `node scripts/add-account.mjs` in the Worker root, waits for the 60s cache window, and re-checks `/health`.
- **`sync-to-worker`**: Re-runs `node scripts/add-account.mjs` for the active account (keeping existing `whsec_enc` in D1 when rotating keys).

> **When `ENCRYPTION_KEY` is not available locally**: Because Cloudflare Worker secrets are write-only, use the Slack **`/add`** command instead. `/add` encrypts the API key and webhook secret directly inside the Worker using the live `ENCRYPTION_KEY` secret without needing it on your laptop.

---

## Tests

Run formatting, lint, unit/integration tests, and release build from `ibx/`:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

---

## Troubleshooting

- **`Worker URL is not configured`**: Export `IBX_WORKER_URL` (or `WORKER_URL`) before running `worker-health` or `account onboard`.
- **`Missing required environment variable(s)` during sync**: `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, and `ENCRYPTION_KEY` are required by `scripts/add-account.mjs`. If you do not have `ENCRYPTION_KEY`, use Slack `/add` instead.
- **`ibx doctor` warns about permissions**: Run `chmod 700 ~/.config/ibx && chmod 600 ~/.config/ibx/vault.json ~/.config/ibx/master.key`.
- **`instabox CLI: FAIL`**: Ensure `instabox` is installed and on `PATH`.
