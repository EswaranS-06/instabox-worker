# InstaBox Slack Relay Worker

Cloudflare Worker that relays InstaBox webhook events to Slack, syncs machine state into Cloudflare D1, and provides Slack slash commands, interactive cards, and modals to manage InstaBox sandboxes and snapshots across multiple accounts.

---

## What It Does

- **Webhook alerts (`POST /`)**: Verifies Standard Webhooks HMAC-SHA256 signatures (trying the org's encrypted D1 secret first, then `WHSEC_LIST`), updates D1 machine state with timestamp ordering, triggers background reconciliation on `sandbox.created` / `sandbox.deleted`, and posts collapsible Slack container cards (with classic-block fallback on HTTP 400).
- **Slack interactivity (`POST /slack`)**: Verifies Slack `v0` signatures, authorizes caller (`SLACK_ALLOWED_USERS`) and channel (`SLACK_ALLOWED_CHANNEL`), and handles slash commands, alert card buttons, `/menu` control panels, and modals.
- **D1 state sync + hourly cron (`scheduled`)**: Stores encrypted account credentials, machine lifecycle state (`state`, `deleted_at`, `last_event_at`, `purpose`, `project`, `notes`), and audit logs (`actions_log`). An hourly cron (`0 * * * *`) reconciles all configured accounts (max 5 concurrent) against `GET /v1/machines?limit=20`.
- **Health & status icons (`GET /health`, `GET /icon/<name>.png`)**: Reports missing configuration (names only, never values) and loaded account count; serves embedded PNG status icons for container cards.

---

## Architecture

```
src/
├── index.js      Fetch router, hourly scheduled() cron, and __test exports
├── config.js     Shared JSDoc types, constants, text/map/list helpers, redaction
├── crypto.js     AES-GCM secret encrypt/decrypt, Standard Webhooks & Slack v0 verify
├── accounts.js   D1 + env var account loading (60s cache), sorting, authorize()
├── db.js         D1 queries/upserts, syncMachineOnWebhook, reconcileOrg (DB.batch), actions_log
├── instabox.js   InstaBox REST client, error explanations, quota & input validators
├── slack-ui.js   Event view-models, container + classic renderers, icons, response_url, modals API
├── modals.js     Builders & view_submission handlers for /note, /snap, /create, /delete, /add
├── commands.js   Slash commands, card buttons, /menu jobs, /machines, refreshMachines
└── webhook.js    InstaBox webhook handler and /health endpoint
```

### Design Principles

- **InstaBox API is truth, D1 is a copy**: Webhooks update D1 immediately (rejecting older timestamps and never reviving `state = 'deleted'`), while `/machines refresh` and the hourly cron reconcile D1 against `GET /v1/machines?limit=20` via `env.DB.batch`.
- **Container cards everywhere**: Alert cards, error replies, denials, `/machines`, `/note`, and command panels all use Slack container cards with status icons and classic-block fallback. Result cards start collapsed (`default_collapsed: true`); input panels stay open (`default_collapsed: false`). Long lists split into multiple cards (max 10 child blocks per container).
- **No secret logging**: `safeLog` and `safeError` redact `ibk_*` and `whsec_*` tokens before logging.

---

## Slash Commands

All slash commands require the user ID to be in `SLACK_ALLOWED_USERS` and the channel ID to match `SLACK_ALLOWED_CHANNEL`.

| Command | Behavior |
|---|---|
| `/menu` | Opens the full multi-account control panel (Status, Start, Stop, Pause, Resume, Wake, SSH 1h/24h, Snapshots, Save snapshot, Status of all). |
| `/ssh` | Opens a panel to pick TTL (`1h` or `24h`) and accounts; replies ephemerally with the SSH command. |
| `/mstatus` | Opens a panel to check live machine status for selected or all accounts. |
| `/start`, `/stop`, `/resume`, `/wake` | Opens a single-action control panel for selected accounts (`/stop` includes a confirmation prompt). |
| `/machines` | Lists one entry per configured account from D1 (machine + state, project, purpose, staleness flags, or `no machine`). |
| `/machines refresh` | Reconciles all accounts in parallel (max 5) against the InstaBox API and posts per-account results or errors. |
| `/note` | Opens a modal to pick a live machine and edit `project`, `purpose`, and `notes`. |
| `/note <account> [project=<name> \|] <purpose>` | Inline shortcut to save a note directly to D1. |
| `/snap` | Opens a 2-step modal to save a new snapshot or delete an existing snapshot (with exact-name confirmation and `X-Confirm-Delete`). |
| `/create` | Opens a modal to create a machine on any account (marks busy accounts as `has machine`, re-checks API quota on submit, supports blank or snapshot source). |
| `/delete` | Opens a modal to permanently delete a machine (requires typing the exact machine name; sends `X-Confirm-Delete` and `Idempotency-Key`; logs to `actions_log`). |
| `/add` | Opens a modal to add or rotate an InstaBox account (validates key via `/v1/me`, `/v1/orgs`, `/v1/usage`, encrypts secrets into D1, optionally creates & tests webhook). |

The Slack app manifest template is in [slack-manifest.yaml](slack-manifest.yaml).

---

## Webhook Events

Handled in `EVENT_CATALOG` (`src/config.js`):

- **Sandbox events** (`sandbox.created`, `sandbox.started`, `sandbox.stopped`, `sandbox.suspended`, `sandbox.error`, `sandbox.deleted`):
  - Synced into `machines` via `syncMachineOnWebhook` using `event.createdAt` as `last_event_at`.
  - `sandbox.deleted` sets `state = 'deleted'` and `deleted_at = eventTime` (row is retained, never revived).
  - Older events (`julianday(excluded.last_event_at) < julianday(machines.last_event_at)`) are ignored.
  - Card footer includes `db : updated | matched | old event ignored | FAILED`. A D1 failure never blocks posting the Slack card.
- **Snapshot events** (`snapshot.created`, `snapshot.failed`, `snapshot.deleted`): Posted to Slack with snapshot metadata and error details if present.
- **Test event** (`webhook.test`): Confirms relay connectivity.

---

## D1 Schema and Migrations

Schema is defined in [schema.sql](schema.sql) and incremental migrations live in `migrations/`:

- `0001_baseline.sql`: Creates `accounts`, `machines`, and `actions_log` tables.
- `0002_lifecycle.sql`: Adds `machines.state`, `machines.deleted_at`, and `idx_machines_org_deleted`.
- `0003_last_event_at.sql`: Adds `machines.last_event_at` for out-of-order webhook protection.

Apply migrations to remote D1 before deploying Worker changes that depend on new columns:

```bash
npx wrangler d1 migrations apply DB --remote
```

---

## Secrets and Environment Variables

Set via Cloudflare Worker Secrets / Variables (never commit real values):

| Variable | Required | Description |
|---|---|---|
| `SLACK_URL` | Yes | Slack Incoming Webhook URL for alert cards. |
| `SLACK_SIGNING_SECRET` | Yes | Slack App Signing Secret for `POST /slack` verification. |
| `SLACK_ALLOWED_USERS` | Yes | Allowed Slack user IDs (`["U..."]` or `U1,U2`). |
| `SLACK_ALLOWED_CHANNEL` | Yes | Allowed Slack channel ID (`C...`). |
| `ENCRYPTION_KEY` | Yes (for D1 accounts) | 32-byte base64 AES-GCM key (`node scripts/gen-key.mjs`). |
| `SLACK_BOT_TOKEN` | For modals | Bot User OAuth Token (`xoxb-...`) for `views.open` / `views.update`. |
| `WHSEC_LIST` | Fallback | Comma-separated or JSON array of `whsec_...` webhook secrets. |
| `INSTABOX_KEYS` | Fallback | JSON map or `org_id=ibk_...` pairs (D1 `accounts` overrides env). |
| `ORG_NAMES` | Fallback | JSON map or `org_id=LABEL` pairs (D1 `accounts` overrides env). |
| `PUBLIC_URL` | Optional | Public Worker origin override for icon and webhook URLs. |
| `INSTABOX_API_URL` | Optional | InstaBox API base URL (default `https://api.instabox.sh`). |

---

## API Key Scopes

InstaBox API keys stored per account should include:

- `machines:read` — `/mstatus`, `/machines refresh`, `/create` quota check, `/delete` verification, hourly cron.
- `machines:write` — `/start`, `/stop`, `/pause`, `/resume`, `/wake`, `/ssh`, `/create`.
- `machines:delete` — `/delete` (`DELETE /v1/machines/{id}`).
- `images:read` / `images:write` — `/snap` list, save, and delete snapshots, `/create` from snapshot.
- `webhooks:write` — `/add` automatic webhook creation and test.

---

## Adding an Account

1. **Via Slack (`/add`)**: Run `/add` in the allowed Slack channel, enter the account label, `ibk_...` API key, and optional `whsec_...` secret. The Worker validates the key, resolves the organization, encrypts secrets with `ENCRYPTION_KEY` into D1 `accounts`, and optionally creates and tests the webhook.
2. **Via CLI (`scripts/add-account.mjs`)**: Run `node scripts/add-account.mjs` to encrypt and insert/update an account in D1, or `node scripts/migrate-from-env.mjs` to migrate legacy env vars into D1.
3. **Via Rust TUI ([ibx/README.md](ibx/README.md))**: Manage local multi-account keys and sync/onboard accounts with the Worker from the terminal.

---

## Deploy and Verification

Run checks locally before deploying:

```bash
npm run typecheck
npm test
npm run check
npx wrangler deploy --dry-run
```

Deploy to Cloudflare Workers:

```bash
npx wrangler d1 migrations apply DB --remote
npm run deploy
```

Note: `wrangler.toml` holds the D1 `database_id` and hourly cron trigger (`0 * * * *`).

---

## Troubleshooting

- **`/health` shows `ok: false`**: Check `missing` in the `GET /health` JSON response and set the listed Cloudflare Worker secrets/variables.
- **Modals fail to open (`missing_slack_bot_token` or `not_authed`)**: Set `SLACK_BOT_TOKEN` (`xoxb-...`) and ensure the Slack app has the `commands` scope and interactivity enabled at `<worker-url>/slack`.
- **Webhook returns `401 bad signature`**: Verify the org's `whsec_enc` in D1 `accounts` or add the signing secret to `WHSEC_LIST`.
- **D1 footer shows `db : FAILED`**: Confirm `DB` binding is configured in `wrangler.toml` and all migrations (`0001`–`0003`) are applied to `--remote`.
- **`/delete` returns 403**: The account's InstaBox API key is missing the `machines:delete` scope. Rotate the key with `/add`.
- **Container cards fall back to classic layout**: If Slack rejects a `container` block with HTTP 400, the Worker logs `using classic layout` and automatically retries with standard Section/Header blocks.
