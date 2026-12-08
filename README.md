# instabox-worker

Cloudflare Worker (`src/index.js`) that relays InstaBox webhooks to Slack and controls InstaBox machines from Slack buttons and slash commands (`/menu`, `/ssh`, `/mstatus`, `/start`, `/stop`, `/resume`, `/wake`, `/note`, `/machines`, `/snap`, `/create`, `/delete`, `/add`). Also runs an hourly cron (`0 * * * *`) to reconcile D1 with the InstaBox API.

## API Key Scopes

- `/mstatus`, `/machines refresh`: `machines:read`
- `/menu` status / start / stop / pause / resume / wake / SSH: `machines:read`, `machines:write`
- `/snap` (list / save / delete): `images:read`, `images:write`, `images:delete`, plus `machines:read` (for live machine & usage check)
- `/create` (create machine): `machines:write`, `machines:read` (plus `images:read` when creating from a snapshot)
- `/delete` (delete machine): `machines:delete`, `machines:read`
- `/add` (onboard or rotate an account from Slack):
  - Minimum to verify & sync machines: `machines:read` (or `images:read` for `/v1/usage`; `/v1/me` and `/v1/orgs` accept any scoped key)
  - Auto-create & test org webhook: `machines:write` on an org owner or admin key (workspace keys are admins of their workspace; personal keys work on their personal org). If missing, the account is still saved and manual webhook steps are shown.
  - Recommended scoped key for full Worker functionality: `machines:read`, `machines:write`, `machines:delete`, `images:read`, `images:write`, `images:delete`

## Security Notes (`/add` & Logging)

- Keys submitted through `/add` are sent over Slack TLS to `/slack` (verified with `SLACK_SIGNING_SECRET`, `SLACK_ALLOWED_USERS`, and `SLACK_ALLOWED_CHANNEL`), immediately encrypted with AES-256-GCM (`ENCRYPTION_KEY`) before saving to D1 `accounts`, and never posted to the Slack channel.
- Multi-step `/add` modals (ambiguous org picker, key-rotation confirm) store credentials in `private_metadata` **only** as AES-GCM ciphertext, never plaintext.
- Worker logging scrubs `/ibk_[A-Za-z0-9_-]+/` and `/whsec_[A-Za-z0-9+/=_-]+/`, `/slack` request bodies are never logged, and `actions_log` stores no secrets or key fragments.

Per-account InstaBox API keys and webhook signing secrets are stored encrypted (AES-256-GCM) in Cloudflare D1 (`DB`), merged with legacy environment variables (`INSTABOX_KEYS`, `ORG_NAMES`, `WHSEC_LIST`) so unmigrated accounts keep working per account until each account is migrated to D1.

`wrangler.toml` sets `keep_vars = true` so `wrangler deploy` does not delete plain-text variables configured in the Cloudflare dashboard.

## Required Worker Secrets

Set these in Cloudflare Workers (`wrangler secret put <NAME>`):

- `SLACK_URL` — Slack incoming-webhook URL
- `SLACK_SIGNING_SECRET` — Slack app signing secret
- `SLACK_ALLOWED_USERS` — JSON array (`["U012..."]`) or comma-separated Slack user IDs
- `SLACK_ALLOWED_CHANNEL` — Slack channel ID where interactions are accepted
- `ENCRYPTION_KEY` — 32-byte base64 AES-GCM key (generated via `node scripts/gen-key.mjs`)

## Headless Authentication

On a headless machine, authenticate `wrangler` using the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` environment variables instead of `wrangler login`:

```bash
export CLOUDFLARE_API_TOKEN="<your-api-token>"
export CLOUDFLARE_ACCOUNT_ID="<your-account-id>"
```

Required token permissions:
- **Workers Scripts: Edit**
- **D1: Edit**

## Setup & Migration

### 1. Create the D1 database

```bash
npx wrangler d1 create instabox-monitor
```

Copy the returned `database_id` into `wrangler.toml` (replace `REPLACE_WITH_DB_ID`). Keep your real `database_id` local or commit only if intended — never commit secrets.

### 2. Apply the schema

```bash
npx wrangler d1 execute DB --remote --file=schema.sql
```

### 3. Generate and set `ENCRYPTION_KEY` (and Slack secrets)

> **Important:** Back up `ENCRYPTION_KEY` securely (e.g., in a password manager). Cloudflare Workers secrets cannot be read back once set, and you will need the same key to add or migrate accounts later.

```bash
export ENCRYPTION_KEY="$(node scripts/gen-key.mjs)"
printf "%s" "$ENCRYPTION_KEY" | npx wrangler secret put ENCRYPTION_KEY
```

Set the remaining required secrets if not already configured:

```bash
npx wrangler secret put SLACK_URL
npx wrangler secret put SLACK_SIGNING_SECRET
npx wrangler secret put SLACK_ALLOWED_USERS
npx wrangler secret put SLACK_ALLOWED_CHANNEL
```

### 4. Deploy the Worker

```bash
npx wrangler deploy
```

### 5. Migrate existing accounts into D1

Create a local gitignored `accounts.local.json` (each org needs its own `whsec` value):

```json
{
  "orgs": [
    {
      "org": "org_example",
      "label": "E27",
      "apiKey": "ibk_...",
      "whsec": "whsec_..."
    }
  ]
}
```

Run the migration script with `ENCRYPTION_KEY` in your environment:

```bash
node scripts/migrate-from-env.mjs
```

To add or update a single account later without writing secrets to disk:

```bash
node scripts/add-account.mjs
```

### 6. Delete old environment variables

Once D1 accounts are verified working, remove the legacy variables from the Worker:

```bash
npx wrangler secret delete INSTABOX_KEYS
npx wrangler secret delete ORG_NAMES
npx wrangler secret delete WHSEC_LIST
```

Delete your local `accounts.local.json` file when done.
