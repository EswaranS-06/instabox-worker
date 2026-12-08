// =============================================================================
//  InstaBox <-> Slack relay   (Cloudflare Worker)
//
//  Alerts:   InstaBox webhook --POST /--------> this Worker --> Slack incoming webhook
//  Actions:  Slack button click --POST /slack--> this Worker --> InstaBox API (start/stop/...)
//  Panel:    /menu (same /slack URL) -> tick accounts -> Status, Start, Stop, Pause, Resume, Wake,
//            SSH 24h, Snapshots, Save snapshot.  Needs keys with machines:write + images:write.
//
//  Cloudflare variables (Settings -> Variables and Secrets):
//    SLACK_URL              Slack incoming-webhook URL                       (use type Secret)
//    WHSEC_LIST             InstaBox signing secrets, comma separated        (use type Secret)
//    ORG_NAMES              org id -> label.  JSON {"org_a":"E27"} or "org_a=E27,org_b=Fin"
//    -- action buttons (all optional; buttons only appear when all are set) --
//    INSTABOX_KEYS          org id -> InstaBox API key (machines:write).     (type Secret)
//                           JSON {"org_a":"ibk_..."}  (empty value = no buttons for that account)
//    SLACK_SIGNING_SECRET   Slack app signing secret                         (type Secret)
//    SLACK_ALLOWED_USERS    who may click: JSON ["U012..."] or "U012,U034"
//    SLACK_ALLOWED_CHANNEL  the only channel id where clicks are accepted
//    -- optional --
//    PUBLIC_URL             icon base URL override (default: this Worker's own origin)
//    INSTABOX_API_URL       default https://api.instabox.sh
//
//  Sections:
//    1. Types              6. Slack renderers (container + classic fallback)
//    2. Settings           7. Icons (served at /icon/<name>.png)
//    3. Signature checks   8. Action buttons (what to offer per state)
//    4. Text + config      9. Slack interactions (button clicks)
//    5. Event view-model  10. Request handler
//    (section 9 also serves the slash commands: /menu /ssh /mstatus /start /stop /resume /wake)
// =============================================================================

// ------------------------------- 1. TYPES ------------------------------------

/**
 * @typedef {Object} Env
 * @property {any} [DB]
 * @property {string} [ENCRYPTION_KEY]
 * @property {string} [SLACK_URL]
 * @property {string} [WHSEC_LIST]
 * @property {unknown} [ORG_NAMES]
 * @property {unknown} [INSTABOX_KEYS]
 * @property {string} [SLACK_SIGNING_SECRET]
 * @property {string} [SLACK_BOT_TOKEN]
 * @property {unknown} [SLACK_ALLOWED_USERS]
 * @property {string} [SLACK_ALLOWED_CHANNEL]
 * @property {string} [PUBLIC_URL]
 * @property {string} [INSTABOX_API_URL]
 */

/**
 * @typedef {Object} AccountsData
 * @property {Record<string, string>} keys
 * @property {Record<string, string>} orgNames
 * @property {string[]} whsecs
 * @property {Record<string, string>} whsecByOrg
 * @property {Record<string, number>} [sortOrders]
 */

/** @typedef {{ waitUntil(promise: Promise<any>): void }} Ctx */

/**
 * @typedef {Object} EventMeta
 * @property {string} title
 * @property {string} icon        icon file name (without .png)
 * @property {"sandbox"|"snapshot"|"test"} kind
 * @property {boolean} collapsed  card starts collapsed?
 */

/**
 * @typedef {Object} View
 * @property {string} title
 * @property {string} subtitle
 * @property {string} icon
 * @property {boolean} collapsed
 * @property {boolean} [isPanel]    input panel that stays open by default
 * @property {any[]} body         child blocks shown when expanded (incl. buttons)
 * @property {any} footer         context block with the ids
 * @property {string} fallback    plain text for notifications
 */

// ------------------------------ 2. SETTINGS ----------------------------------

const MAX_TITLE = 150;      // Slack limit: container title / subtitle
const MAX_TEXT = 3000;      // Slack limit: section text
const FOOTER_LABEL_WIDTH = 8;
const DEFAULT_API_URL = "https://api.instabox.sh";

/** @type {Record<string, EventMeta>} */
const EVENT_CATALOG = {
  "sandbox.created":   { title: "Sandbox created",   icon: "created",   kind: "sandbox",  collapsed: true },
  "sandbox.started":   { title: "Sandbox started",   icon: "started",   kind: "sandbox",  collapsed: true },
  "sandbox.stopped":   { title: "Sandbox stopped",   icon: "stopped",   kind: "sandbox",  collapsed: true },
  "sandbox.suspended": { title: "Sandbox suspended", icon: "suspended", kind: "sandbox",  collapsed: true },
  "sandbox.error":     { title: "Sandbox ERROR",     icon: "error",     kind: "sandbox",  collapsed: false },
  "sandbox.deleted":   { title: "Sandbox deleted",   icon: "deleted",   kind: "sandbox",  collapsed: true },
  "snapshot.created":  { title: "Snapshot created",  icon: "snapshot",  kind: "snapshot", collapsed: true },
  "snapshot.failed":   { title: "Snapshot FAILED",   icon: "error",     kind: "snapshot", collapsed: false },
  "snapshot.deleted":  { title: "Snapshot deleted",  icon: "deleted",   kind: "snapshot", collapsed: true },
  "webhook.test":      { title: "Webhook test OK",   icon: "test",      kind: "test",     collapsed: false },
};

/** events whose payload carries an error text */
const FAILURE_EVENTS = new Set(["sandbox.error", "snapshot.failed"]);

/** @type {Record<string, string>} */
const REASONS = {
  user: "You (manual)",
  idle: "Idle auto-pause",
  archive: "Archived",
  wake: "Woken by activity",
  admin: "Admin",
  system: "System (crash / server)",
};

/**
 * Buttons: name -> InstaBox endpoint (POST /v1/machines/{id}/<path>) and look.
 * @type {Record<string, { path: string, label: string, style?: string, confirm?: string }>}
 */
const ACTIONS = {
  start:  { path: "start",   label: "Start",  style: "primary" },
  stop:   { path: "stop",    label: "Stop",   style: "danger", confirm: "The machine shuts down. Memory and running processes are lost; files stay." },
  pause:  { path: "suspend", label: "Pause" },
  resume: { path: "resume",  label: "Resume", style: "primary" },
  wake:   { path: "wake",    label: "Wake",   style: "primary" },
};

/** card buttons: the machine actions plus the SSH and Note shortcuts (not machine endpoints)
 * @type {Record<string, { path?: string, label: string, style?: string, confirm?: string }>} */
const CARD_ACTIONS = { ...ACTIONS, ssh: { label: "SSH 1h" }, note: { label: "Note" } };

/** order of the machine names in the pickers (others follow in INSTABOX_KEYS order) */
const ACCOUNT_ORDER = ["E02", "E06", "E20", "E27", "E38", "FIN", "VPN", "S555"];

const MACHINE_ID = /^m_[a-z0-9]+$/;
const ORG_ID = /^org_[a-z0-9]+$/;

// --------------------------- 3. SIGNATURE CHECKS -----------------------------

/** @param {string} b64 */
const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

/** @param {Uint8Array} bytes */
function bytesToB64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/**
 * Imports a 32-byte base64 AES-GCM key from env.ENCRYPTION_KEY.
 * @param {string} b64Key
 * @param {("encrypt" | "decrypt")[]} usages
 * @returns {Promise<CryptoKey>}
 */
async function importAesKey(b64Key, usages) {
  const raw = b64ToBytes(String(b64Key).trim());
  if (raw.length !== 32) throw new Error("ENCRYPTION_KEY must decode to 32 bytes");
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, usages);
}

/**
 * Encrypts plaintext with AES-GCM and a random 12-byte IV ("iv:ciphertext" in base64).
 * @param {string} plaintext
 * @param {string | CryptoKey} keyOrB64
 * @returns {Promise<string>}
 */
async function encryptSecret(plaintext, keyOrB64) {
  const key = typeof keyOrB64 === "string" ? await importAesKey(keyOrB64, ["encrypt"]) : keyOrB64;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  return `${bytesToB64(iv)}:${bytesToB64(new Uint8Array(ct))}`;
}

/**
 * Decrypts a value formatted as base64 "iv:ciphertext" using AES-GCM.
 * @param {string} encValue
 * @param {string | CryptoKey} keyOrB64
 * @returns {Promise<string>}
 */
async function decryptSecret(encValue, keyOrB64) {
  const parts = String(encValue).split(":");
  if (parts.length !== 2) throw new Error("invalid encrypted secret format");
  const iv = b64ToBytes(parts[0]);
  if (iv.length !== 12) throw new Error("invalid IV length");
  const ct = b64ToBytes(parts[1]);
  const key = typeof keyOrB64 === "string" ? await importAesKey(keyOrB64, ["decrypt"]) : keyOrB64;
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new TextDecoder().decode(pt);
}

/** @param {ArrayBuffer} buf */
const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

/** constant-time string compare @param {string} a @param {string} b */
const safeEqual = (a, b) => {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
};

/**
 * InstaBox -> Worker: Standard Webhooks scheme (HMAC-SHA256, base64).
 * @param {string} body raw request body
 * @param {Headers} headers
 * @param {string[]} secrets list of whsec_... values; any one may match
 */
async function isValidSignature(body, headers, secrets) {
  const id = headers.get("webhook-id");
  const timestamp = headers.get("webhook-timestamp");
  const signatures = headers.get("webhook-signature");
  if (!id || !timestamp || !signatures) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false; // 5 min window

  const given = signatures.split(" ").filter((s) => s.startsWith("v1,")).map((s) => s.slice(3));
  const signedContent = new TextEncoder().encode(`${id}.${timestamp}.${body}`);

  for (const secret of secrets) {
    try {
      const key = await crypto.subtle.importKey(
        "raw",
        b64ToBytes(secret.replace(/^whsec_/, "")),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
      const mac = await crypto.subtle.sign("HMAC", key, signedContent);
      const expected = btoa(String.fromCharCode(...new Uint8Array(mac)));
      if (given.some((g) => safeEqual(g, expected))) return true;
    } catch {
      // malformed secret in WHSEC_LIST: skip it and try the next one
    }
  }
  return false;
}

/**
 * Slack -> Worker: "v0:<timestamp>:<raw body>" signed with the app's signing secret.
 * @param {string} rawBody @param {Headers} headers @param {string} signingSecret
 */
async function isValidSlackSignature(rawBody, headers, signingSecret) {
  const timestamp = headers.get("x-slack-request-timestamp");
  const signature = headers.get("x-slack-signature");
  if (!timestamp || !signature) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false; // replay guard

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(signingSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`v0:${timestamp}:${rawBody}`));
  return safeEqual(signature, `v0=${toHex(mac)}`);
}

// --------------------------- 4. TEXT + CONFIG HELPERS ------------------------

/**
 * Redacts InstaBox API keys and webhook secrets from log strings.
 * @param {unknown} value @returns {string}
 */
function redactSecrets(value) {
  return String(value ?? "")
    .replace(/ibk_[A-Za-z0-9_-]+/g, "ibk_[REDACTED]")
    .replace(/whsec_[A-Za-z0-9+/=_-]+/g, "whsec_[REDACTED]");
}

/** @param {...unknown} args */
const safeLog = (...args) => console.log(...args.map(redactSecrets));

/** @param {...unknown} args */
const safeError = (...args) => console.error(...args.map(redactSecrets));

/** escape Slack mrkdwn control characters @param {unknown} s */
const esc = (s) => String(s ?? "-").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/**
 * safe to put inside inline code or code blocks (no stray backticks)
 * @param {unknown} s
 */
const safeCode = (s) => esc(s).replace(/`/g, "'");

/** @param {string} s @param {number} n */
const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

/** @param {string} label @param {string} value */
const field = (label, value) => ({ type: "mrkdwn", text: `*${label}*\n${value}` });

/** Slack renders this in the reader's own timezone @param {string|undefined} iso */
function whenText(iso) {
  const ms = iso ? new Date(iso).getTime() : Date.now();
  const unix = Math.floor((Number.isNaN(ms) ? Date.now() : ms) / 1000);
  return `<!date^${unix}^{date_short_pretty} at {time_secs}|${esc(iso ?? "now")}>`;
}

/**
 * Reads a "map" setting. Accepts a JSON object (already parsed or as text)
 * or the comma form "key=value,key2=value2".
 * @param {unknown} value @returns {Record<string, string>}
 */
function parseMap(value) {
  /** @type {Record<string, string>} */
  const map = {};
  if (!value) return map;
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value)) map[k] = String(v ?? "").trim();
    return map;
  }
  const text = String(value).trim();
  if (text.startsWith("{")) {
    try {
      return parseMap(JSON.parse(text));
    } catch {
      return map;
    }
  }
  for (const part of text.split(",")) {
    const i = part.indexOf("=");
    if (i < 1) continue;
    map[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return map;
}

/**
 * Reads a "list" setting: JSON array (parsed or text) or "a,b,c".
 * @param {unknown} value @returns {string[]}
 */
function parseList(value) {
  if (!value) return [];
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  const text = String(value).trim();
  if (text.startsWith("[")) {
    try {
      return parseList(JSON.parse(text));
    } catch {
      return [];
    }
  }
  return text.split(",").map((s) => s.trim()).filter(Boolean);
}

const ACCOUNTS_CACHE_TTL_MS = 60_000;
/** @type {{ expiresAt: number, data: AccountsData } | null} */
let accountsCache = null;

/**
 * Fallback to legacy env vars (INSTABOX_KEYS, ORG_NAMES, WHSEC_LIST).
 * @param {Env} env @returns {AccountsData}
 */
function fallbackAccounts(env) {
  return {
    keys: parseMap(env.INSTABOX_KEYS),
    orgNames: parseMap(env.ORG_NAMES),
    whsecs: parseList(env.WHSEC_LIST),
    whsecByOrg: {},
  };
}

/**
 * Loads accounts by merging legacy env vars with D1 rows (D1 wins; enabled = 0 removes).
 * Caches the merged result in memory for 60s. Never throws on D1/key errors.
 * @param {Env} env @returns {Promise<AccountsData>}
 */
async function loadAccounts(env) {
  const now = Date.now();
  if (accountsCache && now < accountsCache.expiresAt) return accountsCache.data;

  const base = fallbackAccounts(env);
  const keys = { ...base.keys };
  const orgNames = { ...base.orgNames };
  /** @type {Record<string, string>} */
  const whsecByOrg = { ...base.whsecByOrg };
  /** @type {Record<string, number>} */
  const sortOrders = {};

  if (env.DB && env.ENCRYPTION_KEY) {
    try {
      const aesKey = await importAesKey(env.ENCRYPTION_KEY, ["decrypt"]);
      const { results } = await env.DB.prepare(
        "SELECT org_id, label, sort_order, enabled, api_key_enc, whsec_enc FROM accounts ORDER BY sort_order ASC, label ASC"
      ).all();

      if (Array.isArray(results)) {
        for (const row of results) {
          const orgId = String(row.org_id ?? "").trim();
          if (!orgId) continue;

          if (Number(row.enabled) === 0) {
            delete keys[orgId];
            delete orgNames[orgId];
            delete whsecByOrg[orgId];
            delete sortOrders[orgId];
            continue;
          }

          orgNames[orgId] = String(row.label ?? orgId).trim();
          const parsedOrder = Number(row.sort_order);
          sortOrders[orgId] = Number.isFinite(parsedOrder) ? parsedOrder : 100;

          if (row.api_key_enc) {
            try {
              const apiKey = (await decryptSecret(row.api_key_enc, aesKey)).trim();
              if (apiKey) keys[orgId] = apiKey;
            } catch {
              safeError(`failed to decrypt api_key_enc for ${orgId}`);
            }
          }

          if (row.whsec_enc) {
            try {
              const whsec = (await decryptSecret(row.whsec_enc, aesKey)).trim();
              if (whsec) whsecByOrg[orgId] = whsec;
            } catch {
              safeError(`failed to decrypt whsec_enc for ${orgId}`);
            }
          }
        }
      }
    } catch (err) {
      safeError("D1 loadAccounts failed, using env-only data:", String(err));
      accountsCache = { expiresAt: now + ACCOUNTS_CACHE_TTL_MS, data: base };
      return base;
    }
  } else if (env.DB && !env.ENCRYPTION_KEY) {
    safeError("ENCRYPTION_KEY is not set; using env-only data");
    accountsCache = { expiresAt: now + ACCOUNTS_CACHE_TTL_MS, data: base };
    return base;
  }

  const whsecs = Array.from(new Set([...base.whsecs, ...Object.values(whsecByOrg)]));
  const data = { keys, orgNames, whsecs, whsecByOrg, sortOrders };
  accountsCache = { expiresAt: now + ACCOUNTS_CACHE_TTL_MS, data };
  return data;
}

/**
 * Runs an async worker over items with bounded concurrency.
 * @template T, R
 * @param {T[]} items @param {number} limit @param {(item: T, index: number) => Promise<R>} fn
 * @returns {Promise<R[]>}
 */
async function mapWithConcurrency(items, limit, fn) {
  /** @type {R[]} */
  const results = new Array(items.length);
  let next = 0;
  const count = Math.max(1, Math.min(limit, items.length));
  const workers = Array.from({ length: count }, async () => {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await fn(items[idx], idx);
    }
  });
  await Promise.all(workers);
  return results;
}

/**
 * Upserts a machine row on sandbox.* webhooks (first_seen on insert only, last_started on sandbox.started).
 * Applies only if the row is not state='deleted' and the event is not older than last_event_at.
 * Never throws so it cannot block Slack delivery.
 * @param {Env} env
 * @param {{ machineId: string, orgId: string, name: string | null, state?: string | null, isStarted?: boolean, isDeleted?: boolean, now: string }} info
 * @returns {Promise<{ ok: boolean, changes: number }>}
 */
async function upsertMachineOnWebhook(env, { machineId, orgId, name, state = null, isStarted = false, isDeleted = false, now }) {
  if (!env.DB) return { ok: false, changes: 0 };
  const nextState = isDeleted
    ? "deleted"
    : (typeof state === "string" && state.trim()
      ? state.trim()
      : (isStarted ? "running" : null));
  const deletedAt = isDeleted ? now : null;
  try {
    const res = await env.DB.prepare(
      `INSERT INTO machines (machine_id, org_id, name, first_seen, last_started, last_seen, updated_at, state, deleted_at, last_event_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(machine_id) DO UPDATE SET
         org_id = excluded.org_id,
         name = COALESCE(excluded.name, machines.name),
         state = COALESCE(excluded.state, machines.state),
         deleted_at = excluded.deleted_at,
         last_started = COALESCE(excluded.last_started, machines.last_started),
         last_seen = excluded.last_seen,
         updated_at = excluded.updated_at,
         last_event_at = excluded.last_event_at
       WHERE COALESCE(machines.state, '') != 'deleted'
         AND (machines.last_event_at IS NULL
              OR julianday(excluded.last_event_at) >= julianday(machines.last_event_at))`
    ).bind(machineId, orgId, name, now, isStarted ? now : null, now, now, nextState, deletedAt, now).run();
    return { ok: true, changes: Number(res?.meta?.changes ?? 0) };
  } catch (err) {
    safeError("machine upsert failed:", String(err));
    return { ok: false, changes: 0 };
  }
}

/**
 * Reads row, upserts on sandbox.* webhook, reads row back, and returns { machineRow, dbStatus }.
 * Never throws so a DB failure cannot block the Slack card.
 * @param {Env} env
 * @param {{ machineId: string, orgId: string, name: string | null, state: string | null, isStarted: boolean, isDeleted: boolean, now: string }} info
 * @returns {Promise<{ machineRow: any, dbStatus: "updated" | "matched" | "old event ignored" | "FAILED" }>}
 */
async function syncMachineOnWebhook(env, info) {
  if (!env.DB) return { machineRow: null, dbStatus: "FAILED" };
  try {
    const readRow = async () => {
      const { results } = await env.DB.prepare(
        `SELECT machine_id, org_id, name, purpose, project, notes, state, deleted_at, last_event_at, first_seen, last_started, last_seen, updated_by, updated_at
         FROM machines WHERE machine_id = ? LIMIT 1`
      ).bind(info.machineId).all();
      return results?.[0] ?? null;
    };

    const beforeRow = await readRow();
    const res = await upsertMachineOnWebhook(env, info);
    if (!res.ok) {
      return { machineRow: beforeRow, dbStatus: "FAILED" };
    }
    const afterRow = (await readRow()) ?? beforeRow;

    if (res.changes === 0) {
      if (beforeRow?.state === "deleted" && info.isDeleted) {
        return { machineRow: afterRow, dbStatus: "matched" };
      }
      return { machineRow: afterRow, dbStatus: "old event ignored" };
    }

    if (!beforeRow) {
      return { machineRow: afterRow, dbStatus: "updated" };
    }
    const sameState = (beforeRow.state ?? null) === (afterRow?.state ?? null);
    const sameName = (beforeRow.name ?? null) === (afterRow?.name ?? null);
    const sameDeleted = (beforeRow.deleted_at ?? null) === (afterRow?.deleted_at ?? null);
    return {
      machineRow: afterRow,
      dbStatus: sameState && sameName && sameDeleted ? "matched" : "updated",
    };
  } catch (err) {
    safeError("syncMachineOnWebhook failed:", String(err));
    return { machineRow: null, dbStatus: "FAILED" };
  }
}

/**
 * Counts live (non-deleted) machines for an org in D1.
 * @param {Env} env @param {string} orgId @returns {Promise<number>}
 */
async function liveMachineCount(env, orgId) {
  if (!env.DB || !orgId) return 0;
  try {
    const { results } = await env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM machines WHERE org_id = ? AND deleted_at IS NULL"
    ).bind(orgId).all();
    return Number(results?.[0]?.cnt ?? 0);
  } catch (err) {
    safeError("liveMachineCount failed:", String(err));
    return 0;
  }
}

/**
 * Reconciles live machines for one org against GET /v1/machines?limit=20 using env.DB.batch.
 * Upserts every returned machine (reviving ghosts unless permanently state='deleted')
 * and marks unreturned rows of that org as deleted_at = now. Returns failure reason on error.
 * @param {Env} env @param {string} orgId @param {AccountsData | null} [accountsData]
 * @returns {Promise<{ ok: boolean, live: number, removed: number, machines: { id: string, name: string, state: string }[], reason?: string }>}
 */
async function reconcileOrg(env, orgId, accountsData = null) {
  if (!env.DB) return { ok: false, live: 0, removed: 0, machines: [], reason: "no_db" };
  if (!orgId) return { ok: false, live: 0, removed: 0, machines: [], reason: "missing org_id" };
  try {
    const accounts = accountsData ?? (await loadAccounts(env));
    const key = accounts.keys?.[orgId];
    if (!key) return { ok: false, live: 0, removed: 0, machines: [], reason: "no API key" };

    const res = await instabox(env, key, "GET", "/v1/machines?limit=20");
    if (!res.ok) {
      const code = String(res.data?.code ?? res.data?.error?.code ?? "").trim();
      const reason = code ? `HTTP ${res.status} (${code})` : `HTTP ${res.status}`;
      return { ok: false, live: 0, removed: 0, machines: [], reason };
    }
    if (!Array.isArray(res.data?.machines)) {
      return { ok: false, live: 0, removed: 0, machines: [], reason: "invalid API response" };
    }

    const now = new Date().toISOString();
    const rawMachines = res.data.machines;
    /** @type {string[]} */
    const liveIds = [];
    /** @type {{ id: string, name: string, state: string }[]} */
    const returned = [];
    /** @type {any[]} */
    const stmts = [];

    for (const m of rawMachines) {
      if (!m?.id) continue;
      const machineId = String(m.id);
      liveIds.push(machineId);
      const name = typeof m.name === "string" ? m.name : null;
      const state = typeof m.state === "string" && m.state.trim() ? m.state.trim() : null;
      returned.push({ id: machineId, name: name ?? machineId, state: state ?? "unknown" });
      const lastStarted = typeof m.runStartedAt === "string"
        ? m.runStartedAt
        : (m.state === "running" ? now : null);
      stmts.push(
        env.DB.prepare(
          `INSERT INTO machines (machine_id, org_id, name, first_seen, last_started, last_seen, updated_at, state, deleted_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
           ON CONFLICT(machine_id) DO UPDATE SET
             org_id = excluded.org_id,
             name = COALESCE(excluded.name, machines.name),
             state = CASE WHEN machines.state = 'deleted' THEN 'deleted' ELSE COALESCE(excluded.state, machines.state) END,
             deleted_at = CASE WHEN machines.state = 'deleted' THEN machines.deleted_at ELSE excluded.deleted_at END,
             last_started = COALESCE(excluded.last_started, machines.last_started),
             last_seen = excluded.last_seen,
             updated_at = excluded.updated_at`
        ).bind(machineId, orgId, name, now, lastStarted, now, now, state)
      );
    }

    if (liveIds.length > 0) {
      const placeholders = liveIds.map(() => "?").join(",");
      stmts.push(
        env.DB.prepare(
          `UPDATE machines
           SET deleted_at = ?, updated_at = ?
           WHERE org_id = ? AND deleted_at IS NULL AND machine_id NOT IN (${placeholders})`
        ).bind(now, now, orgId, ...liveIds)
      );
    } else {
      stmts.push(
        env.DB.prepare(
          `UPDATE machines
           SET deleted_at = ?, updated_at = ?
           WHERE org_id = ? AND deleted_at IS NULL`
        ).bind(now, now, orgId)
      );
    }

    let removed = 0;
    if (typeof env.DB.batch === "function") {
      const batchRes = await env.DB.batch(stmts);
      const delRes = batchRes?.[batchRes.length - 1];
      removed = Number(delRes?.meta?.changes ?? 0);
    } else {
      let lastRes = null;
      for (const stmt of stmts) lastRes = await stmt.run();
      removed = Number(lastRes?.meta?.changes ?? 0);
    }

    return { ok: true, live: liveIds.length, removed, machines: returned };
  } catch (err) {
    const msg = String(/** @type {any} */ (err)?.message ?? err).slice(0, 120);
    safeError(`reconcileOrg failed for ${orgId}:`, msg);
    return { ok: false, live: 0, removed: 0, machines: [], reason: `DB/network error: ${msg}` };
  }
}

/**
 * Fetches machine rows by machine_id from D1, returning a map machine_id -> row.
 * @param {Env} env @param {string[]} ids @returns {Promise<Record<string, any>>}
 */
async function getNotes(env, ids) {
  const clean = [...new Set((ids ?? []).filter((id) => typeof id === "string" && id.trim()))];
  if (!env.DB || clean.length === 0) return {};
  try {
    const placeholders = clean.map(() => "?").join(",");
    const { results } = await env.DB.prepare(
      `SELECT machine_id, org_id, name, purpose, project, notes, state, deleted_at, first_seen, last_started, last_seen, updated_by, updated_at
       FROM machines WHERE machine_id IN (${placeholders})`
    ).bind(...clean).all();
    /** @type {Record<string, any>} */
    const map = {};
    for (const row of results ?? []) {
      if (row?.machine_id) map[String(row.machine_id)] = row;
    }
    return map;
  } catch (err) {
    safeError("getNotes failed:", String(err));
    return {};
  }
}

/** mapped -> label, unmapped -> the raw org id (so you can copy it into ORG_NAMES)
 * @param {Record<string, string>} orgNames @param {string|undefined} orgId */
const accountLabel = (orgNames, orgId) => {
  const name = orgNames[orgId ?? ""];
  return name ? name.toUpperCase() : (orgId ?? "unknown org"); // unmapped: raw id, so it can be copied
};

// ------------------------- 5. EVENT VIEW-MODEL --------------------------------
// Turns the raw InstaBox event into plain "what to show". The renderers below
// decide the final Slack layout.

/** @param {string} type @returns {EventMeta} */
function metaFor(type) {
  const known = EVENT_CATALOG[type];
  if (known) return known;
  return {
    title: type || "Unknown event",
    icon: "info",
    kind: type.startsWith("snapshot.") ? "snapshot" : "sandbox",
    collapsed: false,
  };
}

/** "`prev` → *state*" @param {any} d */
function stateText(d) {
  if (!d.state) return "-";
  return d.previousState ? `\`${safeCode(d.previousState)}\` → *${esc(d.state)}*` : `*${esc(d.state)}*`;
}

/** "prev → state" (plain) @param {any} d */
function statePlain(d) {
  if (!d.state) return "";
  return d.previousState ? `${d.previousState} → ${d.state}` : String(d.state);
}

/** @param {any} value @returns {string} */
const asText = (value) => (typeof value === "string" ? value : JSON.stringify(value));

/** @param {any} d @param {any} obj */
function findError(d, obj) {
  return d.error ?? d.lastError ?? obj.lastError ?? null;
}

/**
 * @param {any} ev  parsed InstaBox event
 * @param {Env} env
 * @param {AccountsData} accounts
 * @param {any} [machineRow]
 * @param {string | null} [dbStatus]
 * @returns {View}
 */
function buildView(ev, env, accounts, machineRow = null, dbStatus = null) {
  const type = String(ev.type ?? "");
  const meta = metaFor(type);
  const d = ev.data ?? {};
  const isSnapshot = meta.kind === "snapshot";
  const isTest = meta.kind === "test";
  const obj = (isSnapshot ? d.snapshot : d.sandbox) ?? {};
  const name = obj.name ?? obj.id ?? "unknown";
  const account = accountLabel(accounts.orgNames, ev.orgId);

  /** @type {any[]} */
  const fields = [];
  /** @type {any[]} */
  const body = [];
  /** @type {string[]} */
  const subtitleParts = [account];

  if (isTest) {
    subtitleParts.push("relay working");
    body.push({
      type: "section",
      text: { type: "mrkdwn", text: "*Relay is working.* Events from this account will show up here." },
      fields: [field("When", whenText(ev.createdAt))],
    });
  } else if (isSnapshot) {
    subtitleParts.push(String(name));
    fields.push(field("Snapshot", `\`${safeCode(name)}\``));
    if (obj.status && type !== "snapshot.deleted") {
      fields.push(field("Status", `\`${safeCode(obj.status)}\``));
      subtitleParts.push(String(obj.status));
    }
    if (obj.sourceSandboxId) fields.push(field("Source sandbox", `\`${safeCode(obj.sourceSandboxId)}\``));
    fields.push(field("When", whenText(ev.createdAt)));
    body.push({ type: "section", fields });
    if (obj.description) {
      body.push({
        type: "section",
        text: { type: "mrkdwn", text: `*Description*\n${cut(esc(obj.description), MAX_TEXT)}` },
      });
    }
  } else {
    subtitleParts.push(String(name));
    if (d.state) subtitleParts.push(statePlain(d));

    const purpose = String(machineRow?.purpose ?? "").trim();
    const project = String(machineRow?.project ?? "").trim();
    const notes = String(machineRow?.notes ?? "").trim();

    fields.push(field("Sandbox", `\`${safeCode(name)}\``));
    fields.push(field("State", stateText(d)));
    if (d.reason) fields.push(field("Why", esc(REASONS[d.reason] ?? d.reason)));
    fields.push(field("When", whenText(ev.createdAt)));
    fields.push(field("Project", project ? cut(esc(project), 1900) : "-"));
    fields.push(field("Purpose", purpose ? cut(esc(purpose), 1900) : "_No purpose set - use /note_"));
    if (notes) fields.push(field("Notes", cut(esc(notes), 1900)));

    body.push({ type: "section", fields });
    if (obj.metadata && Object.keys(obj.metadata).length > 0) {
      body.push({
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(`*Metadata*\n\`\`\`${safeCode(JSON.stringify(obj.metadata))}\`\`\``, MAX_TEXT),
        },
      });
    }
  }

  // error details (only on failure events, or whenever an error text exists)
  const errorValue = findError(d, obj);
  if (FAILURE_EVENTS.has(type) || errorValue) {
    const detail = errorValue ? safeCode(asText(errorValue)) : "no error text in payload";
    body.push({
      type: "section",
      text: { type: "mrkdwn", text: cut(`*What went wrong*\n\`\`\`${detail}\`\`\``, MAX_TEXT) },
    });
  }

  // action buttons (only when the account has a key and the click handler is set up)
  const buttons = buildActionsBlock(env, accounts, ev.orgId, obj.id, name, account, actionNamesFor(type, d));
  if (buttons) body.push(buttons);

  return {
    title: cut(meta.title, MAX_TITLE),
    subtitle: cut(subtitleParts.join("  ·  "), MAX_TITLE),
    icon: meta.icon,
    collapsed: meta.collapsed,
    body: body.slice(0, MAX_CARD_CHILDREN),
    footer: buildFooter(ev, type, isSnapshot, obj, dbStatus),
    fallback:
      `${meta.title}: ${isTest ? "test" : name} [${account}]` + (d.state ? ` (${statePlain(d)})` : ""),
  };
}

/** aligned "key : value" lines, easy to copy
 * @param {any} ev @param {string} type @param {boolean} isSnapshot @param {any} obj @param {string | null} [dbStatus] */
function buildFooter(ev, type, isSnapshot, obj, dbStatus = null) {
  /** @type {[string, unknown][]} */
  const rows = [
    ["type", type],
    [isSnapshot ? "snapshot" : "sandbox", obj.id],
    ["org", ev.orgId],
    ["event", ev.id],
  ];
  if (dbStatus) rows.push(["db", dbStatus]);
  const lines = rows
    .filter(([, value]) => value)
    .map(([label, value]) => `${label.padEnd(FOOTER_LABEL_WIDTH)}: ${safeCode(value)}`);
  return { type: "context", elements: [{ type: "mrkdwn", text: `\`\`\`${lines.join("\n")}\`\`\`` }] };
}

// ------------------------- 6. SLACK RENDERERS --------------------------------

/** Preferred: collapsible container card with a status icon.
 * @param {View} view @param {string} iconUrl */
function renderContainer(view, iconUrl) {
  return {
    text: view.fallback,
    blocks: [
      {
        type: "container",
        title: { type: "plain_text", text: view.title },
        subtitle: { type: "plain_text", text: view.subtitle },
        icon: { type: "image", image_url: iconUrl, alt_text: view.title },
        is_collapsible: true,
        default_collapsed: view.isPanel ? false : true,
        child_blocks: [...view.body, view.footer],
      },
    ],
  };
}

/** Fallback if Slack rejects the container block: ordinary blocks, same content.
 * @param {View} view */
function renderClassic(view) {
  return {
    text: view.fallback,
    blocks: [
      { type: "header", text: { type: "plain_text", text: view.title } },
      { type: "section", text: { type: "mrkdwn", text: `_${esc(view.subtitle)}_` } },
      ...view.body,
      view.footer,
    ],
  };
}

// ----------------------------- 7. ICONS ---------------------------------------
// Small PNG status icons, served from this Worker so Slack can load them.

/** @type {Record<string, string>} */
const ICONS_B64 = {
  started:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEUttXwAAAD4/PowvIExtXoxw4YttnwA//8ttXwA/39V/6oAf38xvIRkyZ+o4MkuvIA7LSr5AAAAEHRSTlP+AP/6D/+YAV8CAwIo//9mBPfLUgAAAslJREFUeNqNVV1IVEEU/u7M3XR1rR10Fay1ZSnqZeUuaQiR2Y9P9eBqhQRBEgVGD0kvRUERSU9CEOhDCdprlCv5llRWQvlDV8VcBcU0csnUNJd+trvbw+56596dy3pehnPON+d8M3POHMrsSbk84eiPDwO4+OHt6qHllJkgKY3t0RNlSwpAP5b1dw20puwSS6xUq+ypeZo0lkffuRU16bADAHLOxJcLXqV2fV0MjUbag3wEZcI9CF7qSh9oHIBiNQqj1KxC1VPc8jtCJsC0a/ofAIAxxq4XKkgT2tDGGGNgjBVJFyCQ084mxhgBsOZaFAG6AjsByAAqdj0UAaKRuwmS9Ht+SATA1KnsMGSg5csNoR/RX5MAtcd7FxbEAGRtD2UTyHfcFn6M7q0CQctK0AoQXZkEinopLEUZbKLbnhwLWQKW/lTgSpWul6Yh5CwyUq2r6z4z4GQeejgKXu+8mcRxqWCHqgOAGdOTVhLiMVi8qkElHqnqhyECHISHUInAuAXrGq9pIEfNxCOzvFZG5tLOfoRXSkgs/f54orMS5XJ6kytHVCGa4Ak4oioRPlJEv3MxAJH5DAAczADI3bgMWeh36PuIsOAec8c8J/A/03t5iywg0cf1gYeUpBPk+2SOxrnHYwAQm+LRYQLT3+FwGkoO5JPH6gAAQM6SmKE+MGMMGJslHWO84aWJsC8Hh5u5evCZGdUXZGw9FBfWWHe3raEzY/uDdTZbA+qLGcFVZpnDxvaA2mN9ktUn5v/5OptAaqm1irB70glqx4uBavEnZNsnhyEDms8lDhB4riWK9n23kKYt92ayaLd+E4YIdDmTZf/3WrdooOTe69iYWbfXhoNpDD//3tRQSxS15ssvN/rr/GMqP1jX6pdchWE9f233+KPg5kZzqm+0xjf2PFqnALRcGbnvblXN3d123tYzlK8Cmn/oQGD/pZT9P5RbygZoKMnlAAAAAElFTkSuQmCC",
  stopped:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEXT1NiWmZ+Kj5h/f3+Lj5j///+Ok5x/f7F/f/9Vqqq9wMWJjpcAAAD+/v6MkZqTmaNI64tiAAAAEHRSTlP/FpgDYAHXBQID//4A//z/S4qjsQAAAqtJREFUeNqNlkFIFGEUx//z5kuZRJlDHaJAQYRSNjd2a9UkFrxkpFiXSiMKuunWhoZYFy9WoNGECHXqklmHQiqyqGgUDYMd2GUPQRAUKQURTHoYN2fdDs63O64zX73Tx/f/zfvem+/NeyMl4NjwZetYRetgeqWnclV7dIJvM74Yujo39kk1DTQYub62Z61Tzr7keLCUw53aryQAQN5ndQ3HtQ2AdffFZzvJvUGOVt/v19xA/EadSwfkaHu/4gKstQtv3Dogh2urtEKQH2YS+gYdWWN+AQBAADByYLJIB+yy8684kJmNvcUmS7xv1hxg9EECHmZ073GAhZjuBdjvD61nYeUaPQGwmKqBAadCPZ467HkDkBLWWsDwBhDaW6UR1i6V++hIlX4BQ1dI9wPslAHKbL8HX/tzXCP7drk/kNqhS6ffJfk1hQo34WzJy9uYHuZ6sJCMzMEWg+2s5JvpxbPOcutv03lq6ak0Xcs91GTzHjI/nLV8hiSVnxBwRc8XkkrPTQgsd5AeQmhXKJgU6VmZvoo9VFBODJgUFQOMOsTAFgqIgTQlxUCW8A+joFiXKS0GAjQpBlZJFwM2SWJApUoxsERJYRpylk6KPVyjo6pIl+Yox0su6aq9knzJmVIk0uYct3IkD3QPOldUd5Mt8pLK7n9diI1fYUW769OTg16fnjQtNfq/TBYziV1c9k+i/nuUSn+e8wdKnsQJ499865bVd4FAt3zPqM9UgUHp8GuDKBkvAwMmfBtpg6pBSgDx5RFPIJJS1nv1rlHPMFnTjNPMY51hzz479tEBSptHWzbr4abZeH5m6TOPi+NkNQssP5IQ6Q0XVZ4cauhzTV4lPsaCRWNxQikMNeD6nWoWdOvVAwP/OZr5cFeGXs7tnm8xDYSkXO/U5uHu+3vwF7F452xKL6ewAAAAAElFTkSuQmCC",
  suspended:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEVUpv9Oo/9Knv8A//9Knv8tf//R5v90f/8AAP87sv9///+Xx/8/mf9Jnf8AAAD8/f+g2vW/AAAAEHRSTlP5FZgBYAP/AwEEAv///gD/pkxOZQAAAmhJREFUeNqVlk1oE0EUx//7HCu1jBWlB6Gidf0gWnVJCyKaWD9AxAqhl4BS7KV4ELQHUTwUPHhRPMSDB1vUUFHIwQ8oHgSVkK30koRFixddDPgBpaakDCUmxsbDZuMm3Z3V/2WYeb/9vzezy7xV5lHTyRfFvWvmoGNg08bYozP2smIDR1+r7TnAhApQu7ntYxNQbN3+A2ZtUcXhJyOxBqAUnZnnhm0LoXWlxkcAAGStXHnsjIMbn8+fczr8+nko74gDEMHOa5G6Q/nt2aY4ePZ7f7wODPQmm+IArxzrsIHFr2ETy2TOhCM1IDqVh4uyp4YtoLw1bLgBfOZIHCDg93VXAyB7wgAYsH+L4Q7wD5MAoaQn4aFKKAZC+Tb3AozWOBhCXhkAbppgiz3P4KlKb4CW/mZQVQ0AhKrWc2zIUfRA/f1Uq7MaIB5Uqzl77eGwcn/iXm0SLAALeZQCwIJ9Mju+0cskJKrcoptcBhgJUiDVWtojB94TN2RxbpAqd+ihnBxYIvjI38GQA5xCckD3d/AtUpPHBelyIOTvsNmnBP8ifR1MOZAhIa1SaPRO7rCbqnKgQJeFLK5F2fHZ5mecE3aJxky7yjSADLDaGqwaM2Msoeyyt6wAJsCtwdJggdGFehFmwwAAWkeAtWX6vGtkaU7Qg55HJdQQCC0XPTeqFYfAsGqfZw6mcxAwPeGRQ+wcBRiw4up6dyD4JQEQ0PIp5Wohut8MWbd94qCrRXByvNYO2jpTLpeA2p16bnecp+m+ZUkEezX3700NK0enGj89ofVPR5x988bpdU5CaF137v5fa/Zv7p6/B38AynnVsbl5lEwAAAAASUVORK5CYII=",
  error:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEXiHVrtEWPypb3hHVr/BQXhHln40Ny/AD/nUH5/AH+qAFX/AKr/AP/gHloAAAD+/f75svYDAAAAEHRSTlP7EP+YAWD/BP8CAwMB/gD/3zP4+QAAA1dJREFUeNqNlkFoHGUUx38zO0lI6VeEHHIIDYYxLSi7+VwJhsRpFPSkxWKhFwmN5FxczM2bNz1Il148SHBhEbEQCCyeZKEwptiD4WO3io0ZCSh42kV4zaYxbvEw3+zMbras77Jv33v8/+/N9//mjdPG2o27J4XZ/TAIN2bzpRt3k7CTFFzfrt3e1gYQdWn64aV9G/fs78n25SeIaINo9RMb++VSH4K03qqjI1vtK174vmgAcOPQ1nSdIMkThRx89IBMwcnG2wSGnqmQr18tpxSd5dWqyuQB0T+fv1VJmlzbfXEgjzKna78kU3SiqxIxYMrP/b5eiXtY2zWKM2a6a/fjJjvB1UGCmGS3uQ5OG3EvRgwz/8qhwYNg1QzNo744D05b+FcPrxD1BsaFov8sBH8KXILAjuBn2O0gD0O8zuY78T+NJMMmrvp1adGdeC8uFz5FM+D68yXnzUc1BeCPn3xQicdNXf3DpjNbrMc93ikfT2MA4avy8V8x1uKBt/mhApClYyandgCCoy6T1c8NwOmSey1Kh2wEGiTMp4NGY84fyXO+U4a5HYU+6oKlwL/iPPd3rzOQGUJuGuj16zgX7yUSWjAwV2e+C3IhOd/H3uv2IJRqAo0LLACFRCAy5jaThsI9Dep514C0giRa8HpaUvoIaARAIexFjaNIxhRuxq7MZGKe0f0Q/QAoJ6M2C5EBAJw+vc53gbl6VlUuI8wzWYo8QCNLoTxSxQZHXQAVH6rV7cgx3d6UBEUDokFNhb1gzpUeWpgHCs1EF1a/br4f4PBpP0TDu2fpRBaAQsQ80EiOWz12xV4SPW5AWlr2NKh1y+zrkZJzn8Z5ealsdRDuaZisxm1Gh+6Onw5aCA2ooJk+J/905MUZefXcb+7HFGbis5LVSerKrY+dP7eT6y+9d13qvrbotHXShJ+Ky7qyeKCcthRb0TPE4r/cMi7sRXp4XqIWeCi9Gg4vCH4M1egXqQu5L/VQDsl9q8GFc2FNhlSIXsnbt311RcvZAp2rLtuVdM6vqTMQYlZeqSQ7q7pybZBE9Fh1OV2LJ/+8W8kuNSTozKyX0q03sfUdoc7mef9B6f8tVrua1fhvl58o0cogWhk+2Sqb/t09cf1R7bZSBpTpW+7OqM+D/wDMCH5vt8GZ9wAAAABJRU5ErkJggg==",
  created:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEU1xfAAAAD3/P4b4/Y1xfBMy/E1xvFn//89vvoAf38/v79Vqv8AAP8Af/9/f/9VqqqNvaE3AAAAEHRSTlP+AP8PmP9gAgkCBAMBAgIDbtdTsAAAAlpJREFUeNqtlk1oE0EUx/87u00atOrYgmAlrUHXHDxs6weIaDZWQQUlFDy2lPRcEMGj4MGjlIAnL8GLp4LUiyc/oh7sQXQJUm0lumrVKLEJGG2+NvWQj53Zzu4q+C67s+83b9/7M2/fShRt27cUDG+5D+DkUDh1abbzWOoA6vLHc5n2vXI0m0y370n7Glre29fxo/F4PJ3iI2wekJ+DtTHjoc5GuPaZ9+PB+TNshCCiGR6AcgWpLkAmi7fgtADdaXYANVfARouPpgHIIYBcf2cKgBVzsNRKcs90RuBHQz3RqmLT2f0Q2tPb84AcAllYFAPNQ1iAHMJE2BAD+PLKAmi4H6428oESWLvdge0GJDolEMkWq6aQyIx7hFqkIu2wOBUvYI5TU5OjfXnmwfjLrwOrzPpTlTQ1docBWOxaNklyQ4oJNgmVXIWnVYjkDWwju7yBJwQ+RjRvv0xMb6ApeMU8t7KLSGRZBevdd9iasPu2xt44ehM9blX4lvn/gLpvBE7SZlcMSc/Ypw31LIADgH3uFMXeNQcgAqDOSUmGfXIkhjdg+Ze54u0/Tta9gZLfqe6V86fZNCmAZ2z3lh1laECTK2LY0bw9CV6nuIb+G14pHBmRe4ei7loFKj9ABw+6Bxi7Swnk9+7AqgaJwv0jFaA1SBTBRsEFiOspEECZ0cV+5bUOKMCvezkxcGw00RoHxXRe1MJK9XupBawvLv0WALFTj9oDBcVJgViBcqH0N0OtdaqrqcvOABM31/5psJa/5Q6z/ukXszrfemvq259dvZTYneRF5/R3+z34AwtjpvblotmUAAAAAElFTkSuQmCC",
  deleted:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEWWmZ+Lj5iKjpeRlp/h4uR/f7F/f/9VqqqJjpcAAACNkpv9/f2TmaJ/f3////+LkJna1ZtPAAAAEHRSTlMWYKDc/wUCA/4A/P//AwGPFFAv9AAAAsRJREFUeNqNVl1IFFEYPfPNlcpYsyzBkm1aZfHnoT8xorDNJRdLMaIiIvFBA6sNfFGQEIKI6IcQWS0JIhCCKMQgMoNsyKICI3vIQNZlHCoQAk2zHxxme9i5y+w6d+p7mZl7zpzz3e9+d+5IvbCi5hFr+l7Vov95MPVWfbWLD0ucEBr6dGFQ0WLwkdn9pqv1ahqBGc07O2MaAIB8v85eDqgWYF1q/PeNYeslM0pP/f0WQ64FAFQMnDA0JCM+5TlZaCbkEgKDt+w4YKr3wgFbDmMP+1WkBlu3ICcVassH0nEYKxs/ckJGQf0wlkR03HfQSvJA0aK2lICpMx25CYX5etUBhzG+OWHBhkbhGM+uBQAGhHPCzgTj5uAKSL1sfn3MmQBfw5hKmK/0CnDohVvA0C5yAIzIe7CM1xMiB2C6I0pzL4QOgJ6vSNMb72hCAv30krJWjMPcO0ejLg6A/k72B2ddCAs9RIqbAily5gY3BUSlzNuam0IuZbvhMCW2JrkyKQiv7iZmcrHUgiuWsMayrRFv/nkbHg/xnSdd4RIjLXYFj5aQUIgXkqXg4E868UmYgmkQ/hHJSguYRDpvr05HgpcG+MRTluT3ISu3RcbH9boZe25eixBn3NtU7KUkPilFZjus2xSLeLLzada9YeJU7V6GbtrjrvCDTPeG0Whflxsh7zAry3EjeLeT9s0lCXqeJedXlYqzkPvusqxtEy4OnzV5/5GRciGhqHiScOlxQISzcDsInmFd6BAdg1xrtgo9ikq/gIBIm8CDNVcDDDBCBY6fYgRXq4le9fQ5SrCSD1YzPzld5ihw45xFWJzsq1yKF5bEBv77SEJZW1PaklF5c9B2bhrVElPsa0aBuohq33EvjzUyxY77L+6G/WA1o8GGr6fiidanguXH8yrUFALMUPGyo5NbpRn4clZFeq63+tNPf9HvwV8LNeZiBlscNAAAAABJRU5ErkJggg==",
  snapshot:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEU1xfAAAAD7/v4b4/ZXzvKl5fg1xfA1xvFn//89vvoAf38/v79Vqv8AAP8Af/9/f/9+te3WAAAAEHRSTlP+AP8P//+YYAIJAgQDAQICp0+CnQAAAtZJREFUeNqVlk1IVFEUx3/vvnHUSPJmSFKajNRE9vEaokAQjZBqIUS4CKJQgjZRhC6DkKBNgSTtokRo0aZCcBO4sYKwFjKRylQoFpIm1Rszv3LGafHm3XdH3ys7q3PP/b//Pefcc+55hiQruxMFFQfuAReLKtpvXHfNhguIvv95rjurh/d8au1YBdgwv+s1nrR1dTfnAIpK8t6gy4WeQQsA4azvfsnd58H5Gp2hgOPduQDCt2lXAHHFvsNqyZdl4y4gOjbNWmmJdABmIYj7c3EfwEhiW9Jh8CdwKaQs72z23Sdc9lbKEKRu+hPw+0Q/GJKrPiG4gSyB3FFCoByckYJ0VTAgFseQwSdAvlwKici5YIalyIKxdUWPIVRPql9PRaUZ3TjlrRtWbHvm2IhneDcjVuq1/VGAwSaNcdx46LmQV55V9vcoW435YkEtTrmHffuhbFvMojlFsACxQrnZJlOXcI0nsRT4dCTSBNAQiexURlN4/sQxHwP0WaQ9z4VSDah2tF4oVp+JpKvWYmadX7YYcq0Z74hiMkBDE5DE8JxQ1bjEvgR56cm6BBObMnbWmlYMIUhCIwxDBpRrIuf2QnH0CNYCDMeZYICP5AIyAMm/AFIWmP3+gBQUQy9UgwEKJVRXWQzBclWsB2oxVXeFFJeTvj4vqVkGFdRL0qeyhRFnrwpc9GsRDDtaoxZJSugRpJ2CieuRGKXTes3GkhijetW2mAWqaFeOTjFp2zaYrzwCoTVmr6tUe7ZCc/zMgKI45FRB7KnXvbNCaJntqwKIPdZyX/nP5qXk4d8uu+agWRC1BoIfkMXvyO2HgwkuPJcCczQYMGit5xmUZaVBBC2dUgoIXQt6ip/VQwh+PRrzB5yN1DvjwH6C3zgIf/2cXOdAwb7sk6z8iYnkeoaaU9WL3RdXE1y6Nf9fg3V2+uMRfb/taZeV23rz0Q+mylfY6mptXj39g34P/gAqxdvi5O+DhwAAAABJRU5ErkJggg==",
  test:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEV7W/sAAAD6+f6EZP53afx8W/t7W/v/AP+aWP6vnP0AAP9/P//Lvf5/P7+AYP+qqv+YLyrkAAAAEHRSTlP+AP/+DZhiARH/AQT/BFcD9NbB+gAAAvJJREFUeNqFlk1IFGEYx3/zvqbNquVSmZBhoViRi+OOWh0K+zz1CXaJQGkPHiIUhA7dggg8VEKHLkme7BASEWFQlmVQWNmYfUorHQq2D2EjM6yG6TAzuzO7M/Wcnn3///k/7zzP+39nlShOJPoietEV4OC5p+3NY+6ycJOOvg1NN6Y1kNO7W7vHjrvriqNQMts0rD11FnWzcXCkxUeQMzvuxAz3KWSs5naD/VOqAFwafmWmMjhWqnDr2G/PHiKJzSa+MF7U9mcJau2+JDkx/iPRmynRdmvWyCVYqV3jHx1C4Z+1d8kLq/RVm2GXOPMiSUCMb35r70Et3WIEEcwPE72gRJHKikACcm/aQKp0VgwF4liLkiZKVPKVsNiKIaBBC8PlEpBqJ0NhBKskaSrLG24SHqdmqFqmhePywDd5dP5ROMF6F5MF1c8CkE1L7eE3DgjZH4Crn+bt5JcmjFgAoYf5XgAmTVm8KJUv8BIepgFEvVgfILAum14X5A9KpoEue6KI6nyBeqDIJhAX6WCBDrcTIqA7QKQrQ5+ycgmrgXlXuFzJKjvOKCkHpskzr1rlbPc0kH0sS+jBrqX2AqWeLbvJW1icBs4+AuV1PkGWQfFnkG8Ab/fdEiYwN2I3SfE2V7gSZcARTaaBYx5cE/udbAIgbXm6DMCCzFuYZYBYBVzwtU2U4ZUAIi1eXBFJnwQw67e4QMuReO+bLOIlfgnFP7k9wjPMCfxdBkgLbdInofhPYEwKs90nkSNQaHDC+1byfM7hKbj8f/MujD/4h3kPDxE9mQgnNFdEpfo4EmA+p8LG4lQBPAu9xMwZkKrVGXhDADQnP/7/IhVQeLE6WCA+1g4Cfn6/H9gKWVnfZR/a7rpAifjoGudU/9KDJGSl3u8e+4E6PY8h9dFDGV/8nLqWVyRe3NeVNc5c36j041rdVLvXWYkv26SnitRqrtb6rGdWPtk+qbu4Hmscvmf4vTnb8XjnSqlrIHXteevg8Zacj3vo34O/tLPXLHpdJI4AAAAASUVORK5CYII=",
  info:
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABABAMAAABYR2ztAAAAMFBMVEVrcoAAAAD3+PhmbXtydntrc4FkZpJqcH61ucCeo6xqcH5tdIIAAP////9Vqqo/P39rWUIuAAAAEHRSTlP+AP/9CpIXpv//X2IBAQME2ePPcwAAAmdJREFUeNrVVktrU0EU/u6cpDE3lXawdVVKTVcq0Qmx4CLSBlMXohihIOgiKcVdlWz8BS7dBKSLuMpS8UHcdOXC0m5EpKMigqBEfCDS1vigEmWMi5uaOXncZOu3uffc883Mecw55zoSDaweo3MbtwBcSV3TybWdz84OwdCUW268B7N31+MthLpzfglQGgAZYPlCddhTCO9BK0eWCNAAYAB18viYYjtUDnwAx/3L36wdaHIKylYT5qLehwAAIJZdUNomGDr4yPVepZRybZSv9/Y4e0pKKSkMRL6ORtZbCfXE6ta9m56R5GwZtEPtq2qPoIbK6ITgkAEoDNrU9Y6EQ2fwCY5EZjqHznAHf8ORJD43XSQF0xTMfEULiDg1QxDLbj9vBkPtmQDk25LlvIhGJ6yQuONSRC7aFhSAsCVunyiLH0/BCTVb3j0jVvYTukJdHxP5nB3FPBCyRD3wE2mWp6PR6FWWsTRGeA6LRZ7XVMBhsrkBdi8wjBkfGwEVEDB+BA20ZDqR4HIEGWZUAmAMCiLPFrTkAgiJAltQ+FdKDdS4iGqbmQI98H8Q8v76kKgoPz39ETntRzADPNTtqAn4XxiIF/4X5rSo+x9RFQo+bhBImJKPG8bVolDyK71fYTH90rAy4DZeei8GD6N7beL7Q95AoIpF+0R3XDoyGH/QPIT1KKj0ZhlyZG83RwnzKdlHGwTRRudwq5TWvVtxz2YeALBr9su7J236xLOPtzN9DBRvqKnsQoznjGKvXNOceoRkmQ0tMsGk1628ujCvH/PmZXDnjbYLZ3J51r6cCnOL0T5Hc9/DvevvwV/BZrVMlO/WMgAAAABJRU5ErkJggg==",
};

/** @type {Map<string, any>} */
const iconCache = new Map();

/** @param {string} pathname @returns {Response|null} */
function serveIcon(pathname) {
  const match = /^\/icon\/([a-z]+)\.png$/.exec(pathname);
  if (!match) return null;
  const name = match[1];
  if (!ICONS_B64[name]) return new Response("not found", { status: 404 });
  let bytes = iconCache.get(name);
  if (!bytes) {
    bytes = b64ToBytes(ICONS_B64[name]);
    iconCache.set(name, bytes);
  }
  return new Response(bytes, {
    headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" },
  });
}

// --------------------------- 8. ACTION BUTTONS --------------------------------
// Which buttons a card offers depends on the machine state the event reports.

/** @param {string} type @param {any} d @returns {string[]} */
function actionNamesFor(type, d) {
  switch (type) {
    case "sandbox.created":   return ["note"];
    case "sandbox.started":   return ["stop", "pause", "ssh", "note"];
    case "sandbox.stopped":   return ["start", "note"];
    // paused by you -> must resume; paused by idle / max-run -> wake
    case "sandbox.suspended": return [d.reason === "user" ? "resume" : "wake", "note"];
    case "sandbox.error":     return ["start", "stop", "note"];
    case "sandbox.deleted":   return ["note"];
    default:                  return [];
  }
}

/**
 * Returns an `actions` block, or null when buttons must not be shown
 * (no key for this account, click handler not configured, missing ids).
 * @param {Env} env @param {AccountsData} accounts @param {unknown} orgId @param {unknown} sandboxId
 * @param {unknown} sandboxName @param {string} account @param {string[]} names
 */
function buildActionsBlock(env, accounts, orgId, sandboxId, sandboxName, account, names) {
  if (names.length === 0) return null;
  if (typeof orgId !== "string" || typeof sandboxId !== "string") return null;
  if (!ORG_ID.test(orgId) || !MACHINE_ID.test(sandboxId)) return null;
  if (!env.SLACK_SIGNING_SECRET) return null;
  if (!accounts.keys[orgId]) return null;

  const label = String(sandboxName ?? sandboxId);
  const elements = names.map((name) => {
    const action = CARD_ACTIONS[name];
    /** @type {any} */
    const button = {
      type: "button",
      action_id: `ib_${name}`,
      text: { type: "plain_text", text: action.label },
      value: JSON.stringify({ o: orgId, m: sandboxId, a: name, n: label }),
    };
    if (action.style) button.style = action.style;
    if (action.confirm) {
      button.confirm = {
        title: { type: "plain_text", text: cut(`${action.label} ${label}?`, 100) },
        text: { type: "mrkdwn", text: cut(`${action.label} sandbox *${esc(label)}* on *${esc(account)}*?\n${action.confirm}`, 300) },
        confirm: { type: "plain_text", text: action.label },
        deny: { type: "plain_text", text: "Cancel" },
      };
    }
    return button;
  });
  return { type: "actions", block_id: "ib_actions", elements };
}

// ------------------------ 9. SLACK INTERACTIONS ---------------------------------
// Alert cards are posted by the InstaBox webhook handler (section 10).
// Replies to clicks and /menu go through Slack's response_url as container cards:
//   * status / action results   -> visible in the channel (delete them by hand)
//   * SSH commands (secrets)    -> visible only to the person who asked

const SSH_ONE_HOUR = 3600;
const SSH_ONE_DAY = 86400;
const MAX_CARD_CHILDREN = 9;         // container allows 10 child blocks, one is the footer
const MAX_SNAPSHOT_LINES = 10;
const MENU_BLOCK_ID = "ib_menu";
const PICK_ACTION_ID = "ib_pick";

/** @param {number} seconds */
const ttlText = (seconds) => (seconds >= 86400 ? `${seconds / 86400} day` : seconds >= 3600 ? `${seconds / 3600} h` : `${Math.round(seconds / 60)} min`);

const TEXT_RULE = "─".repeat(24);

/**
 * Puts a divider between the items of a card. A container holds at most 10 child blocks,
 * so with many items the divider becomes a text line at the top of each item instead.
 * @param {any[]} items @returns {any[]}
 */
function separate(items) {
  if (items.length < 2) return items;
  if (items.length * 2 - 1 <= MAX_CARD_CHILDREN) return items.flatMap((b, i) => (i === 0 ? [b] : [{ type: "divider" }, b]));
  return items.map((b, i) => (i > 0 && b.type === "section" && b.text ? { ...b, text: { ...b.text, text: cut(`${TEXT_RULE}\n${b.text.text}`, MAX_TEXT) } } : b));
}

/** one machine's SSH command: name and command full width, details in two columns
 * @param {string} label @param {string} name @param {string} command @param {string|undefined} expiresAt @param {string|undefined} state */
function sshItem(label, name, command, expiresAt, state) {
  /** @type {any[]} */
  const fields = [
    field("Purpose", "Use this command to connect to the machine"),
  ];

  if (expiresAt) fields.push(field("Valid until", whenText(expiresAt)));
  if (state) {
    fields.push(field("Machine", state === "running" ? "running" : `${esc(state)}: start it first`));
  }

  return {
    type: "section",
    text: {
      type: "mrkdwn",
      text: cut(
        `*${esc(label)}*  ·  \`${safeCode(name)}\`\n\`\`\`${safeCode(command)}\`\`\``,
        MAX_TEXT,
      ),
    },
    fields: fields.slice(0, 10).map((f) => ({
      ...f,
      text: cut(f.text, 2000),
    })),
  };
}

/** a result card (same container look as the alert cards)
 * @param {string} title @param {string} subtitle @param {string} icon @param {any[]} body @param {string} footerText
 * @param {string} [fallback] notification text @returns {View} */
function resultView(title, subtitle, icon, body, footerText, fallback) {
  const items = separate(body);
  const shown = items.length > MAX_CARD_CHILDREN ? [...items.slice(0, MAX_CARD_CHILDREN - 1), noteBlock(`_…and ${items.length - MAX_CARD_CHILDREN + 1} more_`)] : items;
  return {
    title: cut(title, MAX_TITLE),
    subtitle: cut(subtitle, MAX_TITLE),
    icon,
    collapsed: true,
    body: shown,
    footer: { type: "context", elements: [{ type: "mrkdwn", text: footerText }] },
    fallback: fallback ?? `${title}: ${subtitle}`,
  };
}

/** Splits long block lists into multiple result Views (<= 10 child blocks each).
 * @param {string} title @param {string} subtitle @param {string} icon @param {any[]} body @param {string} footerText
 * @param {string} [fallback] @returns {View[]} */
function resultViews(title, subtitle, icon, body, footerText, fallback) {
  const items = Array.isArray(body) ? body : [];
  if (separate(items).length <= MAX_CARD_CHILDREN) {
    return [resultView(title, subtitle, icon, items, footerText, fallback)];
  }
  const chunkSize = 5; // with dividers (5*2-1 = 9 <= MAX_CARD_CHILDREN)
  /** @type {any[][]} */
  const chunks = [];
  for (let i = 0; i < items.length; i += chunkSize) {
    chunks.push(items.slice(i, i + chunkSize));
  }
  return chunks.map((chunk, idx) => {
    const pageSub = chunks.length > 1 ? `${subtitle} (${idx + 1}/${chunks.length})` : subtitle;
    return resultView(title, pageSub, icon, chunk, footerText, idx === 0 ? fallback : `${title} (${idx + 1}/${chunks.length})`);
  });
}

/** Builds an error container View.
 * @param {string} message @param {string} [title] @param {string} [subtitle] @returns {View} */
function errorView(message, title = "Error", subtitle = "InstaBox") {
  return resultView(title, subtitle, "error", [noteBlock(esc(message))], "only visible to you", message);
}

/** @param {string} text */
const noteBlock = (text) => ({ type: "section", text: { type: "mrkdwn", text: cut(text, MAX_TEXT) } });

/** Slack only accepts replies to response_url on its own host.
 * @param {unknown} url */
const isSlackResponseUrl = (url) => typeof url === "string" && url.startsWith("https://hooks.slack.com/");

/** @param {unknown} url @param {Record<string, unknown>} message */
async function postToResponseUrl(url, message) {
  if (!isSlackResponseUrl(url)) {
    safeLog("no usable response_url");
    return { ok: false, status: 0 };
  }
  try {
    const res = await fetch(String(url), { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(message) });
    return { ok: res.ok, status: res.status };
  } catch (err) {
    safeLog("response_url failed:", String(err));
    return { ok: false, status: 0 };
  }
}

/** a container card as a reply; classic blocks if Slack refuses the container
 * @param {unknown} url @param {"ephemeral"|"in_channel"} visibility @param {View} view @param {string} base */
async function replyCard(url, visibility, view, base) {
  const head = { response_type: visibility, replace_original: false };
  const sent = await postToResponseUrl(url, { ...head, ...renderContainer(view, `${base}/icon/${view.icon}.png`) });
  if (sent.ok || sent.status !== 400) return;
  safeLog("container rejected by response_url, using classic layout");
  await postToResponseUrl(url, { ...head, ...renderClassic(view) });
}

/** Sends one or more container cards via response_url (with classic fallback).
 * @param {unknown} url @param {"ephemeral"|"in_channel"} visibility @param {View | View[]} viewOrViews @param {string} base */
async function replyCards(url, visibility, viewOrViews, base) {
  const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
  for (const v of views) {
    await replyCard(url, visibility, v, base);
  }
}

/** @param {unknown} url @param {"ephemeral"|"in_channel"} visibility @param {string} text @param {string} [base] */
const replyToSlack = (url, visibility, text, base = "") =>
  replyCard(url, visibility, errorView(text), base);

/** Who may act, and where. Returns an error text, or null when allowed.
 * @param {Env} env @param {string} userId @param {string} channelId @returns {string|null} */
function authorize(env, userId, channelId) {
  const allowedUsers = parseList(env.SLACK_ALLOWED_USERS);
  const allowedChannel = String(env.SLACK_ALLOWED_CHANNEL ?? "").trim();
  const missing = [];
  if (allowedUsers.length === 0) missing.push("SLACK_ALLOWED_USERS");
  if (!allowedChannel) missing.push("SLACK_ALLOWED_CHANNEL");
  if (missing.length > 0) {
    return `Actions are not configured: missing ${missing.join(" and ")}.`;
  }
  if (!allowedUsers.includes(userId)) {
    safeLog("denied: user not allowed", userId);
    return "You are not on the allowed list for machine actions.";
  }
  if (channelId !== allowedChannel) {
    safeLog("denied: channel not allowed", channelId);
    return "Machine actions only work in the monitoring channel.";
  }
  return null;
}

/**
 * One InstaBox API call.
 * @param {Env} env @param {string} key @param {string} method @param {string} path
 * @param {{ body?: unknown, idem?: string, confirmDelete?: string, timeoutMs?: number }} [opts]
 */
async function instabox(env, key, method, path, opts = {}) {
  const base = (env.INSTABOX_API_URL ?? DEFAULT_API_URL).replace(/\/$/, "");
  /** @type {Record<string, string>} */
  const headers = { "X-API-Key": key };
  if (opts.idem) headers["Idempotency-Key"] = opts.idem;
  if (opts.confirmDelete !== undefined) headers["X-Confirm-Delete"] = opts.confirmDelete;
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  const controller = opts.timeoutMs ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), opts.timeoutMs) : null;
  try {
    const res = await fetch(`${base}${path}`, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      signal: controller ? controller.signal : undefined,
    });
    /** @type {any} */
    let data = null;
    try {
      data = await res.json();
    } catch {
      // empty or non-JSON body
    }
    return { ok: res.status >= 200 && res.status < 300, status: res.status, data, retryAfter: res.headers.get("retry-after"), timedOut: false };
  } catch (err) {
    if (opts.timeoutMs && /** @type {any} */ (err)?.name === "AbortError") {
      return { ok: false, status: 0, data: null, retryAfter: null, timedOut: true };
    }
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** @param {Env} env @param {string} key @param {string} machineId @param {string} action @param {string} idempotencyKey */
const callInstabox = (env, key, machineId, action, idempotencyKey) =>
  instabox(env, key, "POST", `/v1/machines/${machineId}/${ACTIONS[action].path}`, { body: {}, idem: idempotencyKey });

/** @param {Env} env @param {string} key @param {string} machineId @param {string} userId @param {number} ttlSeconds */
const issueSshToken = (env, key, machineId, userId, ttlSeconds) =>
  instabox(env, key, "POST", `/v1/machines/${machineId}/ssh-tokens`, { body: { name: `slack-${userId}`.slice(0, 100), ttlSeconds } });

/** Plain-words explanation of an InstaBox error.
 * @param {string} verb @param {string} account @param {number} status @param {any} data @param {string|null} retryAfter @param {string|null} [neededScope] */
function explainFailure(verb, account, status, data, retryAfter, neededScope = null) {
  const code = String(data?.code ?? data?.error?.code ?? "");
  const wait = Number(data?.retryAfterSeconds ?? data?.error?.retryAfterSeconds ?? retryAfter ?? 0);
  const waitText = wait > 0 ? ` Try again in about ${wait}s.` : "";

  if (status === 401) return `${verb} on ${account} failed: the API key was rejected (${code || "invalid, expired or revoked"}). Create a new key for this account.`;
  if (status === 403) {
    return neededScope
      ? `${verb} on ${account} failed: the key lacks scope ${neededScope} (${code || "missing_scope"}).`
      : `${verb} on ${account} failed: the key lacks a needed scope (${code || "missing_scope"}).`;
  }
  if (status === 404) return `${verb} on ${account} failed: not found (deleted, or the key belongs to another account).`;
  if (code === "delete_confirmation_required") return `${verb} on ${account} refused: X-Confirm-Delete confirmation did not match.`;
  if (code === "spec_not_allowed") return `${verb} on ${account} refused: size or disk spec is not allowed on this plan.`;
  if (code === "machine_cooldown") return `${verb} on ${account} refused: the machine is cooling down after its max-run pause.${waitText}`;
  if (code === "operation_conflict") return `${verb} on ${account} refused: another action is already running on this machine.`;
  if (code === "machine_not_running") return `${verb} on ${account} refused: the machine is not running.`;
  if (code === "quota_exceeded") return `${verb} on ${account} refused: plan quota reached (snapshots or storage).`;
  if (status === 429) return `${verb} on ${account} was rate-limited by InstaBox.${waitText}`;
  const message = data?.message ?? data?.error?.message;
  return `${verb} on ${account} failed (HTTP ${status}${code ? `, ${code}` : ""}).${message ? ` ${String(message).slice(0, 200)}` : ""}`;
}

/** the SSH command (secret): ONE private card, shown only to the person who asked
 * @param {string} base @param {{ responseUrl: unknown, ttl: number, labels: string[], body: any[] }} p */
async function deliverSsh(base, p) {
  const when = ttlText(p.ttl);
  const text = `${p.labels.map(esc).join(", ")}: ${when} SSH token`;
  await replyCard(p.responseUrl, "ephemeral", resultView(`SSH token · ${when}`, p.labels.join(", "), "info", p.body, "only visible to you  ·  expires after " + when, text), base);
}

// ---- 9a. buttons on alert cards (one machine, action chosen by the event) ----

/**
 * @param {Env} env @param {any} payload verified Slack interaction payload @param {string} base
 */
async function runCardAction(env, payload, base) {
  const responseUrl = payload.response_url;
  const userId = String(payload.user?.id ?? "");
  const channelId = String(payload.channel?.id ?? payload.container?.channel_id ?? "");
  const click = payload.actions?.[0];

  const denied = authorize(env, userId, channelId);
  if (denied) return replyToSlack(responseUrl, "ephemeral", denied, base);

  /** @type {any} */
  let value;
  try {
    value = JSON.parse(String(click?.value ?? ""));
  } catch {
    return replyToSlack(responseUrl, "ephemeral", "This button is damaged. Wait for a fresh alert card.", base);
  }
  const action = String(value?.a ?? "");
  const orgId = String(value?.o ?? "");
  const machineId = String(value?.m ?? "");
  const machineName = String(value?.n ?? machineId);
  if (!CARD_ACTIONS[action] || !ORG_ID.test(orgId) || !MACHINE_ID.test(machineId)) {
    return replyToSlack(responseUrl, "ephemeral", "This button is damaged. Wait for a fresh alert card.", base);
  }

  const accounts = await loadAccounts(env);
  const account = accountLabel(accounts.orgNames, orgId);
  const verb = CARD_ACTIONS[action].label;
  const key = accounts.keys[orgId];
  if (!key) {
    return replyToSlack(responseUrl, "ephemeral", `${verb} on ${account} not possible: no API key is stored for this account.`, base);
  }

  try {
    if (action === "ssh") {
      const res = await issueSshToken(env, key, machineId, userId, SSH_ONE_HOUR);
      if (!res.ok) return replyToSlack(responseUrl, "ephemeral", explainFailure(verb, account, res.status, res.data, res.retryAfter), base);
      const command = String(res.data?.command ?? "");
      if (!command) return replyToSlack(responseUrl, "ephemeral", `${verb} on ${account} failed: no command in the reply.`, base);
      safeLog(`ssh token issued: ${machineId} by ${userId}`);
      return deliverSsh(base, {
        responseUrl, ttl: SSH_ONE_HOUR, labels: [account],
        body: [sshItem(account, machineName, command, res.data?.expiresAt, "running")],
      });
    }

    const idempotencyKey = `slack-${payload.trigger_id ?? crypto.randomUUID()}-${action}`;
    const result = await callInstabox(env, key, machineId, action, idempotencyKey);
    if (result.ok) {
      safeLog(`action ok: ${action} ${machineId} by ${userId}`);
      const card = resultView(`${verb} requested`, `${account}  ·  ${machineName}`, ICON_FOR_ACTION[action] ?? "info",
        [noteBlock(`<@${userId}> requested *${verb}* on *${esc(account)}* · \`${safeCode(machineName)}\`. The result will appear as a new card.`)],
        `requested by <@${userId}>`, `<@${userId}> requested ${verb} on ${account}`);
      return replyCard(responseUrl, "in_channel", card, base);
    }
    safeLog(`action failed: ${action} ${machineId} status=${result.status} code=${result.data?.code ?? result.data?.error?.code ?? "-"}`);
    return replyToSlack(responseUrl, "ephemeral", explainFailure(verb, account, result.status, result.data, result.retryAfter), base);
  } catch (err) {
    safeLog("action error:", String(err));
    return replyToSlack(responseUrl, "ephemeral", `${verb} on ${account} failed: could not reach InstaBox.`, base);
  }
}

// ---- 9b. the /menu control panel (pick accounts, then act) ----

/** accounts that have an API key, sorted by sort_order (then ACCOUNT_ORDER / label)
 * @param {AccountsData} accountsData @returns {{ orgId: string, label: string }[]} */
function menuAccounts(accountsData) {
  const accounts = Object.entries(accountsData.keys)
    .filter(([orgId, key]) => key && ORG_ID.test(orgId))
    .map(([orgId]) => ({ orgId, label: accountLabel(accountsData.orgNames, orgId) }));
  const sortOrders = accountsData.sortOrders ?? {};
  /** @param {string} orgId @param {string} label */
  const rank = (orgId, label) => {
    if (orgId in sortOrders) return sortOrders[orgId];
    const i = ACCOUNT_ORDER.indexOf(label);
    return i < 0 ? 100 : i;
  };
  return accounts
    .map((a, i) => ({ a, i }))
    .sort((x, y) => rank(x.a.orgId, x.a.label) - rank(y.a.orgId, y.a.label) || x.a.label.localeCompare(y.a.label) || x.i - y.i)
    .map(({ a }) => a);
}

/** @param {string} id @param {string} label @param {Record<string, any>} [extra] */
const panelButton = (id, label, extra = {}) => ({
  type: "button",
  action_id: `ib_m_${id}`,
  text: { type: "plain_text", text: label },
  ...extra,
});

const STOP_CONFIRM = {
  title: { type: "plain_text", text: "Stop the selected machines?" },
  text: { type: "mrkdwn", text: "Each machine shuts down. Memory and running processes are lost; files stay." },
  confirm: { type: "plain_text", text: "Stop" },
  deny: { type: "plain_text", text: "Cancel" },
};

/** multi-select picker with up to 100 accounts (keeps block_id/action_id for pickedOrgs)
 * @param {AccountsData} accountsData */
const accountPicker = (accountsData) => ({
  type: "actions",
  block_id: MENU_BLOCK_ID,
  elements: [
    {
      type: "multi_static_select",
      action_id: PICK_ACTION_ID,
      placeholder: { type: "plain_text", text: "Select accounts" },
      options: menuAccounts(accountsData)
        .slice(0, MAX_MODAL_OPTIONS)
        .map((a) => ({ text: { type: "plain_text", text: cut(a.label, MAX_OPTION_TEXT) }, value: a.orgId })),
    },
  ],
});

const TTL_BLOCK_ID = "ib_ttl";
const TTL_ACTION_ID = "ib_ttl_pick";

/** small panels, one per slash command: tick machines, press the button
 * @type {Record<string, { title: string, hint: string, buttons: { id: string, label: string, style?: string, confirm?: object }[], ttl?: boolean }>} */
const COMMAND_PANELS = {
  "/ssh":     { title: "SSH token", hint: "Pick how long the token lasts and the machines.", ttl: true, buttons: [{ id: "sshgo", label: "Get SSH command", style: "primary" }] },
  "/mstatus": { title: "Machine status", hint: "Pick the machines, or check all of them.", buttons: [{ id: "status", label: "Check" }, { id: "all", label: "Check all" }] },
  "/start":   { title: "Start machines", hint: "Pick the machines to start.", buttons: [{ id: "start", label: "Start", style: "primary" }] },
  "/stop":    { title: "Stop machines", hint: "Pick the machines to stop.", buttons: [{ id: "stop", label: "Stop", style: "danger", confirm: STOP_CONFIRM }] },
  "/resume":  { title: "Resume machines", hint: "Pick the paused machines to resume.", buttons: [{ id: "resume", label: "Resume", style: "primary" }] },
  "/wake":    { title: "Wake machines", hint: "Pick the machines to wake.", buttons: [{ id: "wake", label: "Wake", style: "primary" }] },
};

/** @param {AccountsData} accountsData @param {string} command @returns {any[]|null} */
function buildCommandPanel(accountsData, command) {
  if (command === "/menu") return buildMenuBlocks(accountsData);
  const panel = COMMAND_PANELS[command];
  if (!panel) return null;
  /** @type {any[]} */
  const blocks = [
    { type: "header", text: { type: "plain_text", text: panel.title } },
    { type: "section", text: { type: "mrkdwn", text: panel.hint } },
  ];
  if (panel.ttl) {
    blocks.push({
      type: "actions",
      block_id: TTL_BLOCK_ID,
      elements: [
        {
          type: "radio_buttons",
          action_id: TTL_ACTION_ID,
          initial_option: { text: { type: "plain_text", text: "1 hour" }, value: "1h" },
          options: [
            { text: { type: "plain_text", text: "1 hour" }, value: "1h" },
            { text: { type: "plain_text", text: "24 hours" }, value: "24h" },
          ],
        },
      ],
    });
  }
  blocks.push(accountPicker(accountsData));
  blocks.push({
    type: "actions",
    block_id: "ib_panel_go",
    elements: panel.buttons.map((b) => panelButton(b.id, b.label, { ...(b.style ? { style: b.style } : {}), ...(b.confirm ? { confirm: b.confirm } : {}) })),
  });
  return blocks;
}

/** Builds a container View for a slash command panel (stays open by default).
 * @param {AccountsData} accountsData @param {string} command @returns {View|null} */
function buildCommandPanelView(accountsData, command) {
  const blocks = buildCommandPanel(accountsData, command);
  if (!blocks) return null;
  const header = blocks[0]?.type === "header" ? String(blocks[0]?.text?.text ?? "InstaBox control") : "InstaBox control";
  const body = blocks[0]?.type === "header" ? blocks.slice(1) : blocks;
  return {
    title: cut(header, MAX_TITLE),
    subtitle: command === "/menu" ? "Control panel" : command,
    icon: "info",
    collapsed: false,
    isPanel: true,
    body: body.slice(0, MAX_CARD_CHILDREN),
    footer: { type: "context", elements: [{ type: "mrkdwn", text: "only visible to you" }] },
    fallback: header,
  };
}
/** Builds the /menu control panel blocks.
 * @param {AccountsData} accountsData */
function buildMenuBlocks(accountsData) {
  return [
    { type: "header", text: { type: "plain_text", text: "InstaBox control" } },
    { type: "section", text: { type: "mrkdwn", text: "Tick one or more accounts, then press an action." } },
    accountPicker(accountsData),
    {
      type: "actions",
      block_id: "ib_menu_power",
      elements: [
        panelButton("status", "Status"),
        panelButton("start", "Start", { style: "primary" }),
        panelButton("stop", "Stop", { style: "danger", confirm: STOP_CONFIRM }),
        panelButton("pause", "Pause"),
        panelButton("resume", "Resume"),
        panelButton("wake", "Wake"),
      ],
    },
    {
      type: "actions",
      block_id: "ib_menu_more",
      elements: [
        panelButton("ssh1", "SSH 1h"),
        panelButton("ssh24", "SSH 24h"),
        panelButton("snaps", "Snapshots"),
        panelButton("snap", "Save snapshot"),
        panelButton("all", "Status of all"),
      ],
    },
  ];
}

/** ids ticked in the menu @param {any} payload @returns {string[]} */
function pickedOrgs(payload) {
  const options = payload?.state?.values?.[MENU_BLOCK_ID]?.[PICK_ACTION_ID]?.selected_options;
  return Array.isArray(options) ? options.map((o) => String(o?.value ?? "")) : [];
}

/** @param {number} minutes */
function durationText(minutes) {
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return h > 0 ? `${h}h ${m}m` : `${m}m`;
}

/** One account's machine as ONE Slack section.
 * @param {string} account @param {any} m  machine object from the API */
function statusBlocks(account, m) {
  const state = String(m.state ?? "unknown");
  const desired = m.desiredState && m.desiredState !== m.state
    ? ` → ${esc(m.desiredState)}`
    : "";

  const startedMs = m.runStartedAt ? Date.parse(m.runStartedAt) : NaN;
  const running = state === "running" && !Number.isNaN(startedMs)
    ? Math.max(0, Math.floor((Date.now() - startedMs) / 6e4))
    : null;

  let maxRunLeft = "-";
  if (typeof m.maxRunMinutes === "number" && m.maxRunMinutes > 0) {
    maxRunLeft = running === null
      ? `limit ${durationText(m.maxRunMinutes)}`
      : durationText(Math.max(0, m.maxRunMinutes - running));
  } else if (m.maxRunMinutes === -1) {
    maxRunLeft = "unlimited";
  }

  const autoPause = typeof m.autoSuspendAfterSeconds === "number"
    ? `${Math.round(m.autoSuspendAfterSeconds / 60)} min idle`
    : "off";

  const purpose = String(m.purpose ?? "").trim();
  const project = String(m.project ?? "").trim();

  /** @type {any[]} */
  const fields = [
    field("Project", project ? cut(esc(project), 1900) : "-"),
    field("Purpose", purpose ? cut(esc(purpose), 1900) : "_No purpose set - use /note_"),
    field("State", `*${esc(state)}*${desired}`),
    field("Running for", running === null ? "-" : durationText(running)),
    field("Max-run left", maxRunLeft),
    field("Auto-pause", autoPause),
  ];

  const cooldownMs = m.cooldownUntil ? Date.parse(m.cooldownUntil) : NaN;
  if (!Number.isNaN(cooldownMs) && cooldownMs > Date.now()) {
    fields.push(field("Cooldown until", whenText(m.cooldownUntil)));
  }

  if (m.lastError) {
    fields.push(field("Last error", `\`${cut(safeCode(asText(m.lastError)), 150)}\``));
  }

  return [{
    type: "section",
    text: {
      type: "mrkdwn",
      text: cut(`*${esc(account)}*  ·  \`${safeCode(m.name ?? m.id)}\``, MAX_TEXT),
    },
    fields: fields.slice(0, 10).map((f) => ({
      ...f,
      text: cut(f.text, 2000),
    })),
  }];
}

/** @param {string} label @returns {string} */
function snapshotSlug(label) {
  const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return (slug || "box").slice(0, 30);
}

const MENU_VERBS = /** @type {Record<string, string>} */ ({
  status: "Status",
  all: "Status",
  snaps: "Snapshots",
  snap: "Save snapshot",
  ssh1: "SSH 1h",
  ssh24: "SSH 24h",
});

/** @type {Record<string, number>} */
const SSH_OPS = { ssh1: SSH_ONE_HOUR, ssh24: SSH_ONE_DAY };

/** icon (status icons already served by this Worker) per action
 * @type {Record<string, string>} */
const ICON_FOR_ACTION = { start: "started", resume: "started", wake: "started", stop: "stopped", pause: "suspended", snap: "snapshot", status: "info", all: "info", snaps: "snapshot", ssh: "info" };

/**
 * Runs one menu action for one account. Never throws.
 * @param {Env} env @param {{ orgId: string, label: string }} account @param {string} key
 * @param {string} op @param {string} userId @param {string} triggerId
 * @returns {Promise<{ blocks: any[], ok: boolean }>}
 */
async function menuJob(env, account, key, op, userId, triggerId) {
  const label = account.label;
  const verb = MENU_VERBS[op] ?? ACTIONS[op]?.label ?? op;
  /** @param {string} text */
  const fail = (text) => ({ blocks: [noteBlock(text)], ok: false });
  try {
    if (op === "snaps") {
      const res = await instabox(env, key, "GET", "/v1/snapshots");
      if (!res.ok) return fail(explainFailure(verb, label, res.status, res.data, res.retryAfter));
      /** @type {any[]} */
      const list = Array.isArray(res.data?.snapshots) ? res.data.snapshots : [];
      const lines = list.slice(-MAX_SNAPSHOT_LINES).map((s) => `\`${safeCode(s.name)}\` · ${esc(s.status)} · ${whenText(s.createdAt)}`);
      const head = `*${esc(label)}* · ${list.length} snapshot${list.length === 1 ? "" : "s"}`;
      return { blocks: [noteBlock(lines.length ? `${head}\n${lines.join("\n")}` : `${head}\nnone yet`)], ok: true };
    }

    const listed = await instabox(env, key, "GET", "/v1/machines?limit=20");
    if (!listed.ok) return fail(explainFailure(verb, label, listed.status, listed.data, listed.retryAfter));
    /** @type {any[]} */
    const machines = Array.isArray(listed.data?.machines) ? listed.data.machines : [];
    if (machines.length === 0) return fail(`${verb} on ${label}: this account has no machine.`);

    if (op === "status" || op === "all") {
      return { blocks: machines.flatMap((m) => statusBlocks(label, m)), ok: true };
    }
    if (machines.length > 1) return fail(`${verb} on ${label} skipped: ${machines.length} machines found, expected one.`);
    const machine = machines[0];
    if (!MACHINE_ID.test(String(machine.id))) return fail(`${verb} on ${label} skipped: unexpected machine id.`);
    const name = `\`${safeCode(machine.name ?? machine.id)}\``;

    if (SSH_OPS[op]) {
      const res = await issueSshToken(env, key, machine.id, userId, SSH_OPS[op]);
      if (!res.ok) return fail(explainFailure(verb, label, res.status, res.data, res.retryAfter));
      const command = String(res.data?.command ?? "");
      if (!command) return fail(`${verb} on ${label} failed: no command in the reply.`);
      return { blocks: [sshItem(label, String(machine.name ?? machine.id), command, res.data?.expiresAt, String(machine.state))], ok: true };
    }

    if (op === "snap") {
      const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, "").replace(/^(\d{8})(\d{4})$/, "$1-$2");
      const snapName = `slack-${snapshotSlug(label)}-${stamp}`;
      const res = await instabox(env, key, "POST", `/v1/machines/${machine.id}/snapshots`, {
        body: { name: snapName, description: `Saved from Slack by ${userId}` },
        idem: `slack-${triggerId}-snap-${account.orgId}`,
      });
      if (!res.ok) return fail(explainFailure(verb, label, res.status, res.data, res.retryAfter));
      const note = res.status === 202 ? "saving in the background, status pending" : "saved";
      return { blocks: [noteBlock(`*${esc(label)}* · snapshot \`${safeCode(snapName)}\` ${note}.`)], ok: true };
    }

    if (ACTIONS[op]) {
      const res = await callInstabox(env, key, machine.id, op, `slack-${triggerId}-${op}-${account.orgId}`);
      if (!res.ok) return fail(explainFailure(verb, label, res.status, res.data, res.retryAfter));
      return { blocks: [noteBlock(`*${esc(label)}* · ${name} · *${verb}* requested.`)], ok: true };
    }
    return fail(`Unknown action ${op}.`);
  } catch (err) {
    safeLog("menu job error:", op, String(err));
    return fail(`${verb} on ${label} failed: could not reach InstaBox.`);
  }
}

/**
 * A button on the /menu panel was pressed.
 * @param {Env} env @param {any} payload @param {string} requestedOp @param {string} base
 */
async function runMenuAction(env, payload, requestedOp, base) {
  const ttlChoice = payload?.state?.values?.[TTL_BLOCK_ID]?.[TTL_ACTION_ID]?.selected_option?.value;
  const op = requestedOp === "sshgo" ? (ttlChoice === "24h" ? "ssh24" : "ssh1") : requestedOp;
  const responseUrl = payload.response_url;
  const userId = String(payload.user?.id ?? "");
  const channelId = String(payload.channel?.id ?? payload.container?.channel_id ?? "");

  const denied = authorize(env, userId, channelId);
  if (denied) return replyToSlack(responseUrl, "ephemeral", denied, base);
  if (!(op in MENU_VERBS) && !ACTIONS[op]) return replyToSlack(responseUrl, "ephemeral", "Unknown button.", base);

  const accountsData = await loadAccounts(env);
  const keys = accountsData.keys;
  const accounts = menuAccounts(accountsData);
  const picked = op === "all" ? accounts.map((a) => a.orgId) : pickedOrgs(payload);
  const chosen = accounts.filter((a) => picked.includes(a.orgId));
  if (chosen.length === 0) return replyToSlack(responseUrl, "ephemeral", "Tick at least one account first.", base);

  const triggerId = String(payload.trigger_id ?? crypto.randomUUID());
  const results = await Promise.all(chosen.map((a) => menuJob(env, a, keys[a.orgId], op, userId, triggerId)));

  const blocks = results.flatMap((r) => r.blocks);
  const labels = chosen.map((a) => a.label);
  const succeeded = chosen.filter((_, i) => results[i].ok).map((a) => a.label);
  safeLog(`menu ${op} by ${userId}: ${succeeded.length}/${chosen.length} ok`);

  // SSH commands are secrets: shown only to the person who asked
  if (SSH_OPS[op]) {
    const failedBlocks = results.filter((r) => !r.ok).flatMap((r) => r.blocks);
    if (failedBlocks.length) {
      await replyCards(responseUrl, "ephemeral", resultViews("SSH token problems", labels.join(", "), "error", failedBlocks, `requested by <@${userId}>`, "SSH token problems"), base);
    }
    if (succeeded.length === 0) return;
    const secretBlocks = results.filter((r) => r.ok).flatMap((r) => r.blocks);
    return deliverSsh(base, { responseUrl, ttl: SSH_OPS[op], labels: succeeded, body: secretBlocks });
  }

  const verb = MENU_VERBS[op] ?? ACTIONS[op].label;
  const isReadOnly = op === "status" || op === "all" || op === "snaps";
  const title = isReadOnly || op === "snap" ? verb : `${verb} requested`;
  if (succeeded.length === 0) {
    // everything failed: tell only the person who asked
    return replyCards(responseUrl, "ephemeral", resultViews(title, labels.join(", "), "error", blocks, `requested by <@${userId}>`, `${verb}: ${labels.join(", ")}`), base);
  }
  const cards = resultViews(title, labels.join(", "), ICON_FOR_ACTION[op] ?? "info", blocks, `requested by <@${userId}>`, `<@${userId}> ${verb}: ${labels.join(", ")}`);
  return replyCards(responseUrl, "in_channel", cards, base);
}

const NOTE_MODAL_CALLBACK_ID = "ib_note_modal";
const NOTE_BLOCK_MACHINE = "ib_note_machine";
const NOTE_BLOCK_PROJECT = "ib_note_project";
const NOTE_BLOCK_PURPOSE = "ib_note_purpose";
const NOTE_BLOCK_NOTES = "ib_note_notes";
const MAX_MODAL_OPTIONS = 100;
const MAX_OPTION_TEXT = 75;
const MAX_PROJECT_LEN = 60;
const MAX_PURPOSE_LEN = 300;
const MAX_NOTES_LEN = 1000;
const MAX_PRIVATE_METADATA = 3000;

/** @param {unknown} v */
const stripControlSingle = (v) => String(v ?? "").replace(/[\x00-\x1F\x7F]/g, "").trim();

/** @param {unknown} v */
const stripControlMulti = (v) => String(v ?? "").replace(/[\x00-\x09\x0B-\x1F\x7F]/g, "").trim();

/**
 * Builds the Slack modal view for editing a machine note.
 * Pure function for easy testing.
 * @param {{ channelId: string, machineId?: string | null, machines: any[], orgNames: Record<string, string>, deletedPurposes?: Record<string, string> }} opts
 */
function buildNoteModal({ channelId, machineId = null, machines, orgNames, deletedPurposes = {} }) {
  const metaObj = { channel_id: String(channelId ?? "") };
  if (machineId) metaObj.machine_id = String(machineId);
  const private_metadata = cut(JSON.stringify(metaObj), MAX_PRIVATE_METADATA);

  if (!Array.isArray(machines) || machines.length === 0) {
    return {
      type: "modal",
      callback_id: NOTE_MODAL_CALLBACK_ID,
      title: { type: "plain_text", text: "Machine note" },
      close: { type: "plain_text", text: "Cancel" },
      private_metadata,
      blocks: [
        {
          type: "section",
          text: { type: "mrkdwn", text: "No machines recorded yet. Run `/machines refresh` first." },
        },
      ],
    };
  }

  /** @type {Map<string, any[]>} */
  const byLabel = new Map();
  for (const row of machines) {
    if (!row?.machine_id) continue;
    const label = accountLabel(orgNames, row.org_id);
    if (!byLabel.has(label)) byLabel.set(label, []);
    byLabel.get(label).push(row);
  }

  const orderIdx = (/** @type {string} */ l) => {
    const idx = ACCOUNT_ORDER.indexOf(l.toUpperCase());
    return idx >= 0 ? idx : ACCOUNT_ORDER.length;
  };
  const sortedLabels = [...byLabel.keys()].sort((a, b) => {
    const diff = orderIdx(a) - orderIdx(b);
    return diff !== 0 ? diff : a.localeCompare(b);
  });

  /** @type {any[]} */
  const option_groups = [];
  /** @type {any} */
  let initialOption = null;
  /** @type {any} */
  let selectedRow = null;
  let totalOptions = 0;

  for (const label of sortedLabels) {
    if (totalOptions >= MAX_MODAL_OPTIONS) break;
    const groupRows = byLabel.get(label) ?? [];
    /** @type {any[]} */
    const options = [];
    for (const row of groupRows) {
      if (totalOptions >= MAX_MODAL_OPTIONS) break;
      const mId = String(row.machine_id);
      const mName = String(row.name ?? mId);
      const opt = {
        text: { type: "plain_text", text: cut(`${label} · ${mName}`, MAX_OPTION_TEXT) },
        value: mId,
      };
      options.push(opt);
      totalOptions += 1;
      if (machineId && mId === machineId) {
        initialOption = opt;
        selectedRow = row;
      }
    }
    if (options.length > 0) {
      option_groups.push({ label: { type: "plain_text", text: cut(label, MAX_OPTION_TEXT) }, options });
    }
  }

  /** @type {any} */
  const selectEl = {
    type: "static_select",
    action_id: "machine_id",
    placeholder: { type: "plain_text", text: "Select a machine" },
    option_groups,
  };
  if (initialOption) selectEl.initial_option = initialOption;

  /** @type {any} */
  const projectEl = { type: "plain_text_input", action_id: "project", max_length: MAX_PROJECT_LEN };
  if (selectedRow?.project) projectEl.initial_value = cut(String(selectedRow.project), MAX_PROJECT_LEN);

  /** @type {any} */
  const purposeEl = { type: "plain_text_input", action_id: "purpose", max_length: MAX_PURPOSE_LEN };
  const existingPurpose = String(selectedRow?.purpose ?? "").trim();
  const fallbackPurpose = selectedRow && !existingPurpose && selectedRow.org_id
    ? String(deletedPurposes?.[selectedRow.org_id] ?? "").trim()
    : "";
  const prefillPurpose = existingPurpose || fallbackPurpose;
  if (prefillPurpose) purposeEl.initial_value = cut(prefillPurpose, MAX_PURPOSE_LEN);

  /** @type {any} */
  const notesEl = { type: "plain_text_input", action_id: "notes", multiline: true, max_length: MAX_NOTES_LEN };
  if (selectedRow?.notes) notesEl.initial_value = cut(String(selectedRow.notes), MAX_NOTES_LEN);

  return {
    type: "modal",
    callback_id: NOTE_MODAL_CALLBACK_ID,
    title: { type: "plain_text", text: "Machine note" },
    submit: { type: "plain_text", text: "Save" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      { type: "input", block_id: NOTE_BLOCK_MACHINE, dispatch_action: true, label: { type: "plain_text", text: "Machine" }, element: selectEl },
      { type: "input", block_id: NOTE_BLOCK_PROJECT, optional: true, label: { type: "plain_text", text: "Project" }, element: projectEl },
      { type: "input", block_id: NOTE_BLOCK_PURPOSE, optional: false, label: { type: "plain_text", text: "Purpose" }, element: purposeEl },
      { type: "input", block_id: NOTE_BLOCK_NOTES, optional: true, label: { type: "plain_text", text: "Notes" }, element: notesEl },
    ],
  };
}

/**
 * Builds the Slack modal confirmation view after saving a machine note.
 * @param {{ account: string, machineName: string, project: string | null, purpose: string }} info
 */
function buildNoteSavedView({ account, machineName, project, purpose }) {
  const projText = project ? esc(project) : "-";
  return {
    type: "modal",
    callback_id: "ib_note_saved",
    title: { type: "plain_text", text: "Machine note" },
    close: { type: "plain_text", text: "Close" },
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(
            `Saved note for *${esc(account)}* · \`${safeCode(machineName)}\`\n*Project:* ${projText}\n*Purpose:* ${esc(purpose)}`,
            MAX_TEXT
          ),
        },
      },
    ],
  };
}

/**
 * Fetches live tracked machines from D1 for the note modal.
 * @param {Env} env @returns {Promise<any[]>}
 */
async function listMachinesForModal(env) {
  if (!env.DB) return [];
  try {
    const { results } = await env.DB.prepare(
      "SELECT machine_id, org_id, name, purpose, project, notes, state, last_seen FROM machines WHERE deleted_at IS NULL ORDER BY last_seen DESC LIMIT 200"
    ).all();
    return Array.isArray(results) ? results : [];
  } catch (err) {
    safeError("listMachinesForModal failed:", String(err));
    return [];
  }
}

/**
 * Fetches the latest non-empty purpose from previously deleted machines per org_id.
 * @param {Env} env @returns {Promise<Record<string, string>>}
 */
async function listDeletedOrgPurposes(env) {
  if (!env.DB) return {};
  try {
    const { results } = await env.DB.prepare(
      `SELECT org_id, purpose
       FROM machines
       WHERE deleted_at IS NOT NULL
         AND purpose IS NOT NULL
         AND TRIM(purpose) != ''
       ORDER BY COALESCE(deleted_at, updated_at, last_seen) DESC`
    ).all();
    /** @type {Record<string, string>} */
    const map = {};
    for (const row of results ?? []) {
      const orgId = String(row?.org_id ?? "").trim();
      const purpose = String(row?.purpose ?? "").trim();
      if (orgId && purpose && !(orgId in map)) {
        map[orgId] = purpose;
      }
    }
    return map;
  } catch (err) {
    safeError("listDeletedOrgPurposes failed:", String(err));
    return {};
  }
}

/**
 * Calls a Slack Web API JSON endpoint with SLACK_BOT_TOKEN.
 * @param {Env} env @param {string} method @param {Record<string, unknown>} body
 * @returns {Promise<{ ok: boolean, error?: string }>}
 */
async function callSlackApi(env, method, body) {
  const token = String(env.SLACK_BOT_TOKEN ?? "").trim();
  if (!token) return { ok: false, error: "missing_slack_bot_token" };
  try {
    const res = await fetch(`https://slack.com/api/${method}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(body),
    });
    /** @type {any} */
    let data = null;
    try {
      data = await res.json();
    } catch {
      // non-JSON
    }
    if (!res.ok || !data?.ok) {
      return { ok: false, error: String(data?.error ?? `http_${res.status}`) };
    }
    return { ok: true };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

/**
 * Calls Slack views.open with SLACK_BOT_TOKEN.
 * @param {Env} env @param {unknown} triggerId @param {any} view
 * @returns {Promise<{ ok: boolean, error?: string }>}
 */
async function openSlackModal(env, triggerId, view) {
  const tid = String(triggerId ?? "").trim();
  if (!tid) return { ok: false, error: "missing_trigger_id" };
  return callSlackApi(env, "views.open", { trigger_id: tid, view });
}

/**
 * Calls Slack views.update with SLACK_BOT_TOKEN.
 * @param {Env} env @param {unknown} viewId @param {any} view
 * @returns {Promise<{ ok: boolean, error?: string }>}
 */
async function updateSlackModal(env, viewId, view) {
  const vid = String(viewId ?? "").trim();
  if (!vid) return { ok: false, error: "missing_view_id" };
  return callSlackApi(env, "views.update", { view_id: vid, view });
}

/**
 * Handles `view_submission` for `ib_note_modal`.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
async function handleNoteModalSubmission(env, payload) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });

  /** @type {any} */
  let meta = {};
  try {
    meta = JSON.parse(String(payload?.view?.private_metadata ?? "{}"));
  } catch {
    meta = {};
  }

  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) {
    return json({ response_action: "errors", errors: { [NOTE_BLOCK_PURPOSE]: denied } });
  }

  const values = payload?.view?.state?.values ?? {};
  const machineId = String(values?.[NOTE_BLOCK_MACHINE]?.machine_id?.selected_option?.value ?? meta?.machine_id ?? "").trim();
  const project = stripControlSingle(values?.[NOTE_BLOCK_PROJECT]?.project?.value ?? "");
  const purpose = stripControlSingle(values?.[NOTE_BLOCK_PURPOSE]?.purpose?.value ?? "");
  const notes = stripControlMulti(values?.[NOTE_BLOCK_NOTES]?.notes?.value ?? "");

  /** @type {Record<string, string>} */
  const errors = {};
  if (!purpose) errors[NOTE_BLOCK_PURPOSE] = "Purpose is required.";
  else if (purpose.length > MAX_PURPOSE_LEN) errors[NOTE_BLOCK_PURPOSE] = `Purpose must be ${MAX_PURPOSE_LEN} characters or fewer.`;
  if (project.length > MAX_PROJECT_LEN) errors[NOTE_BLOCK_PROJECT] = `Project must be ${MAX_PROJECT_LEN} characters or fewer.`;
  if (notes.length > MAX_NOTES_LEN) errors[NOTE_BLOCK_NOTES] = `Notes must be ${MAX_NOTES_LEN} characters or fewer.`;

  if (!env.DB) {
    errors[NOTE_BLOCK_MACHINE] = "Database (DB) is not configured.";
    return json({ response_action: "errors", errors });
  }

  const accounts = await loadAccounts(env);
  /** @type {any} */
  let row = null;
  if (machineId) {
    try {
      const { results } = await env.DB.prepare(
        "SELECT machine_id, org_id, name FROM machines WHERE machine_id = ? AND deleted_at IS NULL LIMIT 1"
      ).bind(machineId).all();
      row = results?.[0] ?? null;
    } catch (err) {
      safeError("machine lookup in modal submit failed:", String(err));
    }
  }

  const orgId = String(row?.org_id ?? "");
  const knownOrg = Boolean(orgId && (accounts.orgNames[orgId] || accounts.keys[orgId]));
  if (!row || !knownOrg) {
    errors[NOTE_BLOCK_MACHINE] = "Unknown machine or account.";
  }

  if (Object.keys(errors).length > 0) {
    return json({ response_action: "errors", errors });
  }

  const now = new Date().toISOString();
  try {
    await env.DB.prepare(
      `UPDATE machines
       SET project = ?, purpose = ?, notes = ?, updated_by = ?, updated_at = ?
       WHERE machine_id = ?`
    ).bind(project || null, purpose, notes || null, userId, now, machineId).run();
  } catch (err) {
    safeError("save modal note failed:", String(err));
    return json({ response_action: "errors", errors: { [NOTE_BLOCK_PURPOSE]: "Failed to save note to D1." } });
  }

  const account = accountLabel(accounts.orgNames, orgId);
  const machineName = String(row.name ?? machineId);
  return json({
    response_action: "update",
    view: buildNoteSavedView({ account, machineName, project: project || null, purpose }),
  });
}

/**
 * Opens the note modal from a card's "Note" button click.
 * @param {Env} env @param {any} payload @param {string} [base]
 */
async function openNoteModalFromButton(env, payload, base = "") {
  const responseUrl = payload?.response_url;
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(payload?.channel?.id ?? payload?.container?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) {
    await replyToSlack(responseUrl, "ephemeral", denied, base);
    return;
  }

  /** @type {any} */
  let val = {};
  try {
    val = JSON.parse(String(payload?.actions?.[0]?.value ?? "{}"));
  } catch {
    await replyToSlack(responseUrl, "ephemeral", "This button is damaged. Wait for a fresh alert card.", base);
    return;
  }

  const machineId = String(val?.m ?? "");
  const [accountsData, machines, deletedPurposes] = await Promise.all([
    loadAccounts(env),
    listMachinesForModal(env),
    listDeletedOrgPurposes(env),
  ]);
  const view = buildNoteModal({
    channelId,
    machineId: machineId || null,
    machines,
    orgNames: accountsData.orgNames,
    deletedPurposes,
  });
  const opened = await openSlackModal(env, payload?.trigger_id, view);
  if (!opened.ok) {
    await replyToSlack(responseUrl, "ephemeral", `Could not open note modal (${opened.error}).`, base);
  }
}

/**
 * Updates the /note modal when a user chooses a machine from the dropdown,
 * prefilling fields and falling back to a previously deleted org purpose if empty.
 * @param {Env} env @param {any} payload
 */
async function handleNoteModalMachineSelect(env, payload) {
  /** @type {any} */
  let meta = {};
  try {
    meta = JSON.parse(String(payload?.view?.private_metadata ?? "{}"));
  } catch {
    meta = {};
  }
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  if (authorize(env, userId, channelId)) return;

  const machineId = String(payload?.actions?.[0]?.selected_option?.value ?? "").trim();
  const viewId = String(payload?.view?.id ?? "").trim();
  if (!machineId || !viewId) return;

  const [accountsData, machines, deletedPurposes] = await Promise.all([
    loadAccounts(env),
    listMachinesForModal(env),
    listDeletedOrgPurposes(env),
  ]);
  const view = buildNoteModal({
    channelId,
    machineId,
    machines,
    orgNames: accountsData.orgNames,
    deletedPurposes,
  });
  await updateSlackModal(env, viewId, view);
}

/**
 * Reconciles tracked machines from InstaBox API for all configured accounts (max 5 in parallel)
 * and posts per-account status (machine, "no machine", or error).
 * @param {Env} env @param {AccountsData} accountsData @param {unknown} responseUrl @param {string} [base]
 */
async function refreshMachines(env, accountsData, responseUrl, base = "") {
  if (!env.DB) {
    await replyToSlack(responseUrl, "ephemeral", "Database (DB) is not configured.", base);
    return;
  }

  const accounts = menuAccounts(accountsData);
  const settled = await mapWithConcurrency(accounts, 5, (a) => reconcileOrg(env, a.orgId, accountsData));

  let liveCount = 0;
  let removedCount = 0;
  /** @type {string[]} */
  const lines = [];
  for (let i = 0; i < accounts.length; i++) {
    const a = accounts[i];
    const item = settled[i];
    if (!item?.ok) {
      lines.push(`*${esc(a.label)}*: error (${esc(item?.reason || "failed")})`);
      continue;
    }
    liveCount += item.live;
    removedCount += item.removed;
    if (item.machines.length === 0) {
      lines.push(`*${esc(a.label)}*: no machine`);
    } else {
      const desc = item.machines.map((m) => `\`${safeCode(m.name)}\` (${esc(m.state)})`).join(", ");
      lines.push(`*${esc(a.label)}*: ${desc}`);
    }
  }

  const summary = `${liveCount} live machines, ${removedCount} removed`;
  /** @type {any[]} */
  const body = [];
  for (let i = 0; i < lines.length; i += 5) {
    body.push(noteBlock(lines.slice(i, i + 5).join("\n")));
  }
  if (body.length === 0) body.push(noteBlock("_No accounts configured._"));

  await replyCards(
    responseUrl,
    "ephemeral",
    resultViews("Machines refreshed", summary, "info", body, "only visible to you", summary),
    base
  );
}

const SNAP_STEP1_CALLBACK_ID = "ib_snap_step1";
const SNAP_SAVE_CALLBACK_ID = "ib_snap_save";
const SNAP_DELETE_CALLBACK_ID = "ib_snap_delete";
const SNAP_BLOCK_ACCOUNT = "ib_snap_account";
const SNAP_BLOCK_ACTION = "ib_snap_action";
const SNAP_BLOCK_NAME = "ib_snap_name";
const SNAP_BLOCK_DESC = "ib_snap_desc";
const SNAP_BLOCK_PICK = "ib_snap_pick";
const SNAP_BLOCK_CONFIRM = "ib_snap_confirm";
const SNAPSHOT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_SNAP_NAME_LEN = 128;
const MAX_SNAP_DESC_LEN = 300;
const API_MODAL_TIMEOUT_MS = 2500;

/**
 * Writes an audit row to D1 actions_log. Never throws or logs secrets.
 * @param {Env} env
 * @param {{ userId: string, action: string, orgId?: string | null, machineId?: string | null, target?: string | null, ok: boolean, detail?: string | null }} entry
 */
async function logAction(env, { userId, action, orgId = null, machineId = null, target = null, ok, detail = null }) {
  if (!env.DB) return;
  try {
    await env.DB.prepare(
      `INSERT INTO actions_log (ts, user_id, action, org_id, machine_id, target, ok, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(
      new Date().toISOString(),
      String(userId ?? ""),
      String(action ?? ""),
      orgId ?? null,
      machineId ?? null,
      target ?? null,
      ok ? 1 : 0,
      detail ? String(detail).slice(0, 500) : null
    ).run();
  } catch (err) {
    safeError("logAction failed:", String(err));
  }
}

/**
 * Parses `private_metadata` JSON safely.
 * @param {any} payload @returns {Record<string, any>}
 */
function parseViewMeta(payload) {
  try {
    const parsed = JSON.parse(String(payload?.view?.private_metadata ?? "{}"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Generates default snapshot name `<label>-YYYYMMDD-HHMM` valid against InstaBox rules.
 * @param {string} label @param {Date} [date] @returns {string}
 */
function defaultSnapshotName(label, date = new Date()) {
  const clean = String(label ?? "").trim().replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[^A-Za-z0-9]+/, "").replace(/-+$/, "");
  const safeBase = !clean || clean.startsWith("sn_") || clean.startsWith("im_") ? `box-${clean || "snap"}` : clean;
  const stamp = date.toISOString().slice(0, 16).replace(/[-:T]/g, "").replace(/^(\d{8})(\d{4})$/, "$1-$2");
  return `${safeBase.slice(0, 80)}-${stamp}`;
}

/**
 * Validates a snapshot name against InstaBox API rules:
 * 1-128 chars [A-Za-z0-9._-], starts with letter or digit, must not start with sn_ or im_.
 * @param {unknown} raw @returns {string | null}
 */
function validateSnapshotName(raw) {
  const name = String(raw ?? "").trim();
  if (!name) return "Snapshot name is required.";
  if (name.length > MAX_SNAP_NAME_LEN) return `Snapshot name must be ${MAX_SNAP_NAME_LEN} characters or fewer.`;
  if (!SNAPSHOT_NAME_RE.test(name)) return "Use 1-128 chars [A-Za-z0-9._-], starting with a letter or digit.";
  if (name.startsWith("sn_") || name.startsWith("im_")) return "Snapshot name must not start with sn_ or im_.";
  return null;
}

/**
 * Formats snapshot quota usage from GET /v1/usage.
 * @param {any} usage
 * @returns {{ used: number | null, max: number, unlimited: boolean, atLimit: boolean, text: string }}
 */
function formatSnapUsage(usage) {
  if (!usage || typeof usage !== "object" || typeof usage.snapshots !== "number") {
    return { used: null, max: 5, unlimited: false, atLimit: false, text: "usage unavailable" };
  }
  const used = Number(usage.snapshots);
  const unlimitedList = Array.isArray(usage.limits?.unlimited) ? usage.limits.unlimited : [];
  const unlimited = unlimitedList.includes("maxSnapshots");
  const rawMax = usage.limits?.maxSnapshots;
  const max = typeof rawMax === "number" ? rawMax : 5;
  if (unlimited) {
    return { used, max: 0, unlimited: true, atLimit: false, text: `${used} used (unlimited)` };
  }
  return { used, max, unlimited: false, atLimit: used >= max, text: `${used}/${max} used` };
}

/**
 * Pure builder for /snap Modal 1 (account dropdown + Save/Delete radio).
 * @param {{ channelId: string, accounts: { orgId: string, label: string }[] }} opts
 */
function buildSnapStep1Modal({ channelId, accounts }) {
  const private_metadata = cut(JSON.stringify({ channel_id: String(channelId ?? "") }), MAX_PRIVATE_METADATA);
  const options = (accounts ?? []).slice(0, MAX_MODAL_OPTIONS).map((a) => ({
    text: { type: "plain_text", text: cut(a.label, MAX_OPTION_TEXT) },
    value: a.orgId,
  }));

  if (options.length === 0) {
    return {
      type: "modal",
      callback_id: SNAP_STEP1_CALLBACK_ID,
      title: { type: "plain_text", text: "Snapshots" },
      close: { type: "plain_text", text: "Cancel" },
      private_metadata,
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: "No accounts with API keys are configured." } },
      ],
    };
  }

  const saveOpt = { text: { type: "plain_text", text: "Save snapshot" }, value: "save" };
  const deleteOpt = { text: { type: "plain_text", text: "Delete snapshot" }, value: "delete" };

  return {
    type: "modal",
    callback_id: SNAP_STEP1_CALLBACK_ID,
    title: { type: "plain_text", text: "Snapshots" },
    submit: { type: "plain_text", text: "Next" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      {
        type: "input",
        block_id: SNAP_BLOCK_ACCOUNT,
        label: { type: "plain_text", text: "Account" },
        element: {
          type: "static_select",
          action_id: "org_id",
          placeholder: { type: "plain_text", text: "Select an account" },
          options,
        },
      },
      {
        type: "input",
        block_id: SNAP_BLOCK_ACTION,
        label: { type: "plain_text", text: "Action" },
        element: {
          type: "radio_buttons",
          action_id: "action",
          initial_option: saveOpt,
          options: [saveOpt, deleteOpt],
        },
      },
    ],
  };
}

/**
 * Pure builder for /snap Step 2 (Save snapshot).
 * @param {{ channelId: string, orgId: string, account: string, machineId: string, machineName: string, machineState?: string, usage?: any, defaultName?: string }} opts
 */
function buildSnapSaveModal({ channelId, orgId, account, machineId, machineName, machineState = "", usage = null, defaultName }) {
  const usageInfo = formatSnapUsage(usage);
  const private_metadata = cut(
    JSON.stringify({ channel_id: String(channelId ?? ""), org_id: orgId, machine_id: machineId, machine_name: machineName }),
    MAX_PRIVATE_METADATA
  );
  const stateTag = machineState ? ` (${esc(machineState)})` : "";
  const headerText = cut(
    `*Account:* ${esc(account)} · \`${safeCode(machineName)}\`${stateTag}\n*Snapshots:* ${esc(usageInfo.text)}`,
    MAX_TEXT
  );

  if (usageInfo.atLimit) {
    return {
      type: "modal",
      callback_id: SNAP_SAVE_CALLBACK_ID,
      title: { type: "plain_text", text: "Save snapshot" },
      close: { type: "plain_text", text: "Close" },
      private_metadata,
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: headerText } },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `:warning: Snapshot limit reached (${esc(usageInfo.text)}). Run \`/snap\` and choose *Delete snapshot* to free a slot first.`,
          },
        },
      ],
    };
  }

  const initialName = cut(defaultName || defaultSnapshotName(account), MAX_SNAP_NAME_LEN);
  return {
    type: "modal",
    callback_id: SNAP_SAVE_CALLBACK_ID,
    title: { type: "plain_text", text: "Save snapshot" },
    submit: { type: "plain_text", text: "Save" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      { type: "section", text: { type: "mrkdwn", text: headerText } },
      {
        type: "input",
        block_id: SNAP_BLOCK_NAME,
        label: { type: "plain_text", text: "Snapshot name" },
        hint: { type: "plain_text", text: "1-128 chars [A-Za-z0-9._-], start with letter/digit, not sn_ or im_." },
        element: {
          type: "plain_text_input",
          action_id: "name",
          initial_value: initialName,
          max_length: MAX_SNAP_NAME_LEN,
        },
      },
      {
        type: "input",
        block_id: SNAP_BLOCK_DESC,
        optional: true,
        label: { type: "plain_text", text: "Description" },
        element: {
          type: "plain_text_input",
          action_id: "description",
          max_length: MAX_SNAP_DESC_LEN,
        },
      },
    ],
  };
}

/**
 * Pure builder for /snap Step 2 (Delete snapshot).
 * @param {{ channelId: string, orgId: string, account: string, snapshots: any[], usage?: any }} opts
 */
function buildSnapDeleteModal({ channelId, orgId, account, snapshots, usage = null }) {
  const usageInfo = formatSnapUsage(usage);
  const private_metadata = cut(
    JSON.stringify({ channel_id: String(channelId ?? ""), org_id: orgId }),
    MAX_PRIVATE_METADATA
  );
  const headerText = cut(
    `*Account:* ${esc(account)}\n*Snapshots:* ${esc(usageInfo.text)}`,
    MAX_TEXT
  );

  const options = (snapshots ?? [])
    .filter((s) => s?.id)
    .slice(0, MAX_MODAL_OPTIONS)
    .map((s) => {
      const sName = String(s.name ?? s.id);
      const sStatus = String(s.status ?? "unknown");
      return {
        text: { type: "plain_text", text: cut(`${sName} (${sStatus})`, MAX_OPTION_TEXT) },
        value: String(s.id),
      };
    });

  if (options.length === 0) {
    return {
      type: "modal",
      callback_id: SNAP_DELETE_CALLBACK_ID,
      title: { type: "plain_text", text: "Delete snapshot" },
      close: { type: "plain_text", text: "Close" },
      private_metadata,
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: headerText } },
        { type: "section", text: { type: "mrkdwn", text: "No snapshots found in this account." } },
      ],
    };
  }

  return {
    type: "modal",
    callback_id: SNAP_DELETE_CALLBACK_ID,
    title: { type: "plain_text", text: "Delete snapshot" },
    submit: { type: "plain_text", text: "Delete" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      { type: "section", text: { type: "mrkdwn", text: headerText } },
      {
        type: "input",
        block_id: SNAP_BLOCK_PICK,
        label: { type: "plain_text", text: "Snapshot" },
        element: {
          type: "static_select",
          action_id: "snapshot_id",
          placeholder: { type: "plain_text", text: "Select a snapshot" },
          options,
        },
      },
      {
        type: "input",
        block_id: SNAP_BLOCK_CONFIRM,
        label: { type: "plain_text", text: "Type name to confirm" },
        hint: { type: "plain_text", text: "Enter the exact snapshot name shown above." },
        element: {
          type: "plain_text_input",
          action_id: "confirm_name",
          max_length: MAX_SNAP_NAME_LEN,
        },
      },
    ],
  };
}

/**
 * Pure builder for /snap final confirmation view.
 * @param {{ title: string, account: string, targetName: string, message: string }} opts
 */
function buildSnapResultView({ title, account, targetName, message }) {
  return {
    type: "modal",
    callback_id: "ib_snap_done",
    title: { type: "plain_text", text: cut(title, 24) },
    close: { type: "plain_text", text: "Close" },
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(`*${esc(account)}* · \`${safeCode(targetName)}\`\n${esc(message)}`, MAX_TEXT),
        },
      },
    ],
  };
}

/**
 * Handles /snap Step 1 submission -> updates modal to Save or Delete Step 2 within 3s.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
async function handleSnapStep1Submission(env, payload) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: denied } });

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[SNAP_BLOCK_ACCOUNT]?.org_id?.selected_option?.value ?? "").trim();
  const action = String(values?.[SNAP_BLOCK_ACTION]?.action?.selected_option?.value ?? "").trim();

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "Unknown account or missing API key." } });
  }
  if (action !== "save" && action !== "delete") {
    return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACTION]: "Choose Save or Delete." } });
  }

  try {
    if (action === "save") {
      const [machinesRes, usageRes] = await Promise.all([
        instabox(env, key, "GET", "/v1/machines?limit=20", { timeoutMs: API_MODAL_TIMEOUT_MS }),
        instabox(env, key, "GET", "/v1/usage", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      ]);

      if (machinesRes.timedOut) {
        return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "InstaBox timed out checking machines. Try again." } });
      }
      if (!machinesRes.ok) {
        const scope = machinesRes.status === 403 ? "machines:read" : null;
        return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: explainFailure("List machines", account, machinesRes.status, machinesRes.data, machinesRes.retryAfter, scope) } });
      }
      if (usageRes.status === 401 || usageRes.status === 403) {
        const scope = usageRes.status === 403 ? "images:read" : null;
        return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: explainFailure("Read usage", account, usageRes.status, usageRes.data, usageRes.retryAfter, scope) } });
      }

      const usage = usageRes.ok ? usageRes.data : null;
      const usageInfo = formatSnapUsage(usage);
      if (usageInfo.atLimit) {
        return json({
          response_action: "errors",
          errors: {
            [SNAP_BLOCK_ACTION]: `Snapshot limit reached (${usageInfo.text}). Choose Delete snapshot to free a slot first.`,
          },
        });
      }

      const machines = Array.isArray(machinesRes.data?.machines) ? machinesRes.data.machines : [];
      if (machines.length === 0) {
        return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: `No live machine in ${account}. Create one first.` } });
      }
      if (machines.length > 1) {
        return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: `Multiple machines in ${account} (${machines.length}); expected one.` } });
      }
      const machine = machines[0];
      if (!MACHINE_ID.test(String(machine?.id ?? ""))) {
        return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: `Unexpected machine id on ${account}.` } });
      }

      return json({
        response_action: "update",
        view: buildSnapSaveModal({
          channelId,
          orgId,
          account,
          machineId: String(machine.id),
          machineName: String(machine.name ?? machine.id),
          machineState: String(machine.state ?? ""),
          usage,
        }),
      });
    }

    // action === "delete"
    const [snapsRes, usageRes] = await Promise.all([
      instabox(env, key, "GET", "/v1/snapshots", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      instabox(env, key, "GET", "/v1/usage", { timeoutMs: API_MODAL_TIMEOUT_MS }),
    ]);

    if (snapsRes.timedOut) {
      return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "InstaBox timed out listing snapshots. Try again." } });
    }
    if (!snapsRes.ok) {
      const scope = snapsRes.status === 403 ? "images:read" : null;
      return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: explainFailure("List snapshots", account, snapsRes.status, snapsRes.data, snapsRes.retryAfter, scope) } });
    }

    const allSnaps = Array.isArray(snapsRes.data?.snapshots) ? snapsRes.data.snapshots : [];
    const snapshots = allSnaps.filter((s) => !s?.orgId || s.orgId === orgId);
    if (snapshots.length === 0) {
      return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACTION]: `No snapshots found on ${account}.` } });
    }

    return json({
      response_action: "update",
      view: buildSnapDeleteModal({
        channelId,
        orgId,
        account,
        snapshots,
        usage: usageRes.ok ? usageRes.data : null,
      }),
    });
  } catch (err) {
    safeError("snap step 1 error:", String(err));
    return json({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "Could not reach InstaBox." } });
  }
}

/**
 * Handles /snap Step 2 Save submission -> POST /v1/machines/{id}/snapshots.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
async function handleSnapSaveSubmission(env, payload) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: denied } });

  const orgId = String(meta?.org_id ?? "");
  const machineId = String(meta?.machine_id ?? "");
  const values = payload?.view?.state?.values ?? {};
  const name = stripControlSingle(values?.[SNAP_BLOCK_NAME]?.name?.value ?? "");
  const description = stripControlSingle(values?.[SNAP_BLOCK_DESC]?.description?.value ?? "");

  const nameErr = validateSnapshotName(name);
  if (nameErr) return json({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: nameErr } });

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !MACHINE_ID.test(machineId) || !key) {
    return json({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: "Invalid account or machine context." } });
  }

  const viewId = String(payload?.view?.id || crypto.randomUUID());
  const idem = `slack-snap-save-${viewId}`;
  /** @type {Record<string, unknown>} */
  const body = { name };
  if (description) body.description = description;

  try {
    const res = await instabox(env, key, "POST", `/v1/machines/${machineId}/snapshots`, {
      body,
      idem,
      timeoutMs: API_MODAL_TIMEOUT_MS,
    });

    if (res.timedOut) {
      await logAction(env, { userId, action: "snapshot.save", orgId, machineId, target: name, ok: true, detail: "requested_timeout" });
      return json({
        response_action: "update",
        view: buildSnapResultView({
          title: "Save snapshot",
          account,
          targetName: name,
          message: "Snapshot requested (timed out waiting for API reply). Watch the channel for the snapshot card.",
        }),
      });
    }

    if (!res.ok) {
      const code = String(res.data?.code ?? res.data?.error?.code ?? "");
      await logAction(env, { userId, action: "snapshot.save", orgId, machineId, target: name, ok: false, detail: `${res.status} ${code}`.trim() });
      let errMsg;
      if (res.status === 403) {
        errMsg = explainFailure("Save snapshot", account, 403, res.data, res.retryAfter, "images:write");
      } else if (code === "quota_exceeded") {
        errMsg = `Snapshot limit reached on ${account} (quota_exceeded). Run /snap and choose Delete snapshot to remove one first.`;
      } else {
        errMsg = explainFailure("Save snapshot", account, res.status, res.data, res.retryAfter);
      }
      return json({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: errMsg } });
    }

    const snapStatus = String(res.data?.status ?? (res.status === 201 ? "ready" : "pending"));
    const isSyncDone = res.status === 201 || snapStatus === "ready";
    const msg = isSyncDone
      ? "Snapshot saved (201 done — status: ready). Watch the channel for the snapshot.created card."
      : "Snapshot saving in background (202 pending). Watch the channel for the snapshot.created card.";

    await logAction(env, { userId, action: "snapshot.save", orgId, machineId, target: name, ok: true, detail: `${res.status} ${snapStatus}` });
    return json({
      response_action: "update",
      view: buildSnapResultView({ title: "Save snapshot", account, targetName: name, message: msg }),
    });
  } catch (err) {
    safeError("snap save error:", String(err));
    await logAction(env, { userId, action: "snapshot.save", orgId, machineId, target: name, ok: false, detail: "network_error" });
    return json({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: `Save snapshot on ${account} failed: could not reach InstaBox.` } });
  }
}

/**
 * Handles /snap Step 2 Delete submission -> verifies name via GET, sends DELETE with X-Confirm-Delete.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
async function handleSnapDeleteSubmission(env, payload) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: denied } });

  const orgId = String(meta?.org_id ?? "");
  const values = payload?.view?.state?.values ?? {};
  const snapshotId = String(values?.[SNAP_BLOCK_PICK]?.snapshot_id?.selected_option?.value ?? "").trim();
  const typedName = stripControlSingle(values?.[SNAP_BLOCK_CONFIRM]?.confirm_name?.value ?? "");

  if (!snapshotId) return json({ response_action: "errors", errors: { [SNAP_BLOCK_PICK]: "Select a snapshot." } });
  if (!typedName) return json({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: "Type the exact snapshot name to confirm." } });

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return json({ response_action: "errors", errors: { [SNAP_BLOCK_PICK]: "Invalid account context." } });
  }

  const deadline = Date.now() + API_MODAL_TIMEOUT_MS;
  const remaining = () => Math.max(400, deadline - Date.now());

  try {
    const getRes = await instabox(env, key, "GET", `/v1/snapshots/${encodeURIComponent(snapshotId)}`, { timeoutMs: remaining() });
    if (getRes.timedOut) {
      return json({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: "InstaBox timed out verifying snapshot. Try again." } });
    }
    if (!getRes.ok) {
      const code = String(getRes.data?.code ?? getRes.data?.error?.code ?? "");
      await logAction(env, { userId, action: "snapshot.delete", orgId, target: typedName, ok: false, detail: `verify ${getRes.status} ${code}`.trim() });
      const scope = getRes.status === 403 ? "images:read" : null;
      return json({ response_action: "errors", errors: { [SNAP_BLOCK_PICK]: explainFailure("Verify snapshot", account, getRes.status, getRes.data, getRes.retryAfter, scope) } });
    }

    const exactName = String(getRes.data?.name ?? "");
    if (!exactName || typedName !== exactName) {
      return json({
        response_action: "errors",
        errors: { [SNAP_BLOCK_CONFIRM]: `Name mismatch. Type the exact name: ${exactName || "(unknown)"}` },
      });
    }

    const viewId = String(payload?.view?.id || crypto.randomUUID());
    const delRes = await instabox(env, key, "DELETE", `/v1/snapshots/${encodeURIComponent(snapshotId)}`, {
      confirmDelete: exactName,
      idem: `slack-snap-del-${viewId}`,
      timeoutMs: remaining(),
    });

    if (delRes.timedOut) {
      await logAction(env, { userId, action: "snapshot.delete", orgId, target: exactName, ok: true, detail: "requested_timeout" });
      return json({
        response_action: "update",
        view: buildSnapResultView({
          title: "Delete snapshot",
          account,
          targetName: exactName,
          message: "Snapshot delete requested (timed out waiting for reply). Watch the channel for the snapshot.deleted card.",
        }),
      });
    }

    if (!delRes.ok) {
      const code = String(delRes.data?.code ?? delRes.data?.error?.code ?? "");
      await logAction(env, { userId, action: "snapshot.delete", orgId, target: exactName, ok: false, detail: `${delRes.status} ${code}`.trim() });
      const scope = delRes.status === 403 ? "images:delete" : null;
      return json({
        response_action: "errors",
        errors: { [SNAP_BLOCK_CONFIRM]: explainFailure("Delete snapshot", account, delRes.status, delRes.data, delRes.retryAfter, scope) },
      });
    }

    await logAction(env, { userId, action: "snapshot.delete", orgId, target: exactName, ok: true, detail: `${delRes.status}` });
    return json({
      response_action: "update",
      view: buildSnapResultView({
        title: "Delete snapshot",
        account,
        targetName: exactName,
        message: "Snapshot deleted. Watch the channel for the snapshot.deleted card.",
      }),
    });
  } catch (err) {
    safeError("snap delete error:", String(err));
    await logAction(env, { userId, action: "snapshot.delete", orgId, target: typedName, ok: false, detail: "network_error" });
    return json({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: `Delete snapshot on ${account} failed: could not reach InstaBox.` } });
  }
}

const CREATE_STEP1_CALLBACK_ID = "ib_create_step1";
const CREATE_SNAP_CALLBACK_ID = "ib_create_snap";
const CREATE_BLOCK_ACCOUNT = "ib_create_account";
const CREATE_BLOCK_NAME = "ib_create_name";
const CREATE_BLOCK_SOURCE = "ib_create_source";
const CREATE_BLOCK_SNAPSHOT = "ib_create_snapshot";
const MACHINE_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const MAX_MACHINE_NAME_LEN = 63;

/**
 * Validates a machine name against ^[a-z0-9][a-z0-9-]{0,62}$.
 * @param {unknown} raw @returns {string | null}
 */
function validateMachineName(raw) {
  const name = String(raw ?? "").trim();
  if (!name) return "Machine name is required.";
  if (!MACHINE_NAME_RE.test(name)) {
    return "Use 1-63 lowercase letters, digits, or '-', starting with a letter or digit.";
  }
  return null;
}

/**
 * Formats machine quota usage from GET /v1/usage.
 * @param {any} usage
 * @returns {{ used: number | null, max: number, unlimited: boolean, atLimit: boolean, text: string }}
 */
function formatMachineUsage(usage) {
  if (!usage || typeof usage !== "object" || typeof usage.machines !== "number") {
    return { used: null, max: 1, unlimited: false, atLimit: false, text: "0/1 used" };
  }
  const used = Number(usage.machines);
  const unlimitedList = Array.isArray(usage.limits?.unlimited) ? usage.limits.unlimited : [];
  const unlimited = unlimitedList.includes("maxMachines");
  const rawMax = usage.limits?.maxMachines;
  const max = typeof rawMax === "number" ? rawMax : 1;
  if (unlimited) {
    return { used, max: 0, unlimited: true, atLimit: false, text: `${used} used (unlimited)` };
  }
  return { used, max, unlimited: false, atLimit: used >= max, text: `${used}/${max} used` };
}

/**
 * Evaluates authoritative API machine list and usage quota for create.
 * @param {any} machinesRes @param {any} usageRes @param {string} account
 */
function checkMachineCreateQuota(machinesRes, usageRes, account) {
  if (machinesRes.timedOut || usageRes.timedOut) {
    return { ok: false, timedOut: true, error: "InstaBox timed out checking machine quota. Try again." };
  }
  if (!machinesRes.ok) {
    const scope = machinesRes.status === 403 ? "machines:read" : null;
    return {
      ok: false,
      timedOut: false,
      error: explainFailure("Check machines", account, machinesRes.status, machinesRes.data, machinesRes.retryAfter, scope),
    };
  }
  if (usageRes.status === 401 || usageRes.status === 403) {
    const scope = usageRes.status === 403 ? "machines:read" : null;
    return {
      ok: false,
      timedOut: false,
      error: explainFailure("Read usage", account, usageRes.status, usageRes.data, usageRes.retryAfter, scope),
    };
  }
  const machines = Array.isArray(machinesRes.data?.machines) ? machinesRes.data.machines : [];
  const usage = usageRes.ok ? usageRes.data : null;
  const usageInfo = formatMachineUsage(usage);
  if (machines.length > 0 || usageInfo.atLimit) {
    const countText = usage ? usageInfo.text : `${machines.length}/1 used`;
    return {
      ok: false,
      timedOut: false,
      alreadyHasMachine: true,
      usageText: countText,
      error: `${account} already has a machine (${countText}). Delete it first with /delete.`,
    };
  }
  return { ok: true, timedOut: false, usage, usageInfo };
}

/**
 * Returns live (non-deleted) machine counts per org_id from D1.
 * @param {Env} env @returns {Promise<Record<string, number>>}
 */
async function listLiveOrgCounts(env) {
  if (!env.DB) return {};
  try {
    const { results } = await env.DB.prepare(
      "SELECT org_id, COUNT(*) AS cnt FROM machines WHERE deleted_at IS NULL GROUP BY org_id"
    ).all();
    /** @type {Record<string, number>} */
    const counts = {};
    for (const row of results ?? []) {
      const orgId = String(row?.org_id ?? "").trim();
      if (orgId) counts[orgId] = Number(row?.cnt ?? 0);
    }
    return counts;
  } catch (err) {
    safeError("listLiveOrgCounts failed:", String(err));
    return {};
  }
}

/**
 * Pure builder for /create Modal 1. Lists all accounts with a key, tagging busy ones "has machine".
 * @param {{ channelId: string, accounts?: { orgId: string, label: string }[], freeAccounts?: { orgId: string, label: string }[], liveCounts?: Record<string, number> }} opts
 */
function buildCreateStep1Modal({ channelId, accounts, freeAccounts, liveCounts = {} }) {
  const list = accounts ?? freeAccounts ?? [];
  const private_metadata = cut(JSON.stringify({ channel_id: String(channelId ?? "") }), MAX_PRIVATE_METADATA);
  const options = list.slice(0, MAX_MODAL_OPTIONS).map((a) => {
    const busy = (liveCounts[a.orgId] ?? 0) > 0;
    const text = busy ? `${a.label} (has machine)` : a.label;
    return {
      text: { type: "plain_text", text: cut(text, MAX_OPTION_TEXT) },
      value: a.orgId,
    };
  });

  if (options.length === 0) {
    return {
      type: "modal",
      callback_id: CREATE_STEP1_CALLBACK_ID,
      title: { type: "plain_text", text: "Create machine" },
      close: { type: "plain_text", text: "Close" },
      private_metadata,
      blocks: [
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: "No accounts with an API key are configured. Run `/add` first.",
          },
        },
      ],
    };
  }

  const tplOpt = { text: { type: "plain_text", text: "Template default" }, value: "template" };
  const snapOpt = { text: { type: "plain_text", text: "From snapshot" }, value: "snapshot" };

  return {
    type: "modal",
    callback_id: CREATE_STEP1_CALLBACK_ID,
    title: { type: "plain_text", text: "Create machine" },
    submit: { type: "plain_text", text: "Create" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: "*Quota:* Free plan allows 1 machine per account (checked via API on submit).",
        },
      },
      {
        type: "input",
        block_id: CREATE_BLOCK_ACCOUNT,
        label: { type: "plain_text", text: "Account" },
        element: {
          type: "static_select",
          action_id: "org_id",
          placeholder: { type: "plain_text", text: "Select an account" },
          options,
        },
      },
      {
        type: "input",
        block_id: CREATE_BLOCK_NAME,
        label: { type: "plain_text", text: "Machine name" },
        hint: { type: "plain_text", text: "1-63 lowercase letters, digits, or '-', start with letter/digit." },
        element: {
          type: "plain_text_input",
          action_id: "name",
          placeholder: { type: "plain_text", text: "e.g. dev-box" },
          max_length: MAX_MACHINE_NAME_LEN,
        },
      },
      {
        type: "input",
        block_id: CREATE_BLOCK_SOURCE,
        label: { type: "plain_text", text: "Source" },
        element: {
          type: "radio_buttons",
          action_id: "source",
          initial_option: tplOpt,
          options: [tplOpt, snapOpt],
        },
      },
    ],
  };
}

/**
 * Pure builder for /create Step 2 (select snapshot).
 * @param {{ channelId: string, orgId: string, account: string, name: string, snapshots: any[], usage?: any }} opts
 */
function buildCreateSnapshotModal({ channelId, orgId, account, name, snapshots, usage = null }) {
  const usageInfo = formatMachineUsage(usage);
  const private_metadata = cut(
    JSON.stringify({ channel_id: String(channelId ?? ""), org_id: orgId, name }),
    MAX_PRIVATE_METADATA
  );
  const options = (snapshots ?? [])
    .filter((s) => s?.id)
    .slice(0, MAX_MODAL_OPTIONS)
    .map((s) => ({
      text: { type: "plain_text", text: cut(`${String(s.name ?? s.id)} (${String(s.status ?? "unknown")})`, MAX_OPTION_TEXT) },
      value: String(s.id),
    }));

  const headerText = cut(
    `*Account:* ${esc(account)} · \`${safeCode(name)}\`\n*Machines:* ${esc(usageInfo.text)}`,
    MAX_TEXT
  );

  if (options.length === 0) {
    return {
      type: "modal",
      callback_id: CREATE_SNAP_CALLBACK_ID,
      title: { type: "plain_text", text: "Create from snapshot" },
      close: { type: "plain_text", text: "Close" },
      private_metadata,
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: headerText } },
        { type: "section", text: { type: "mrkdwn", text: "No snapshots found for this account." } },
      ],
    };
  }

  return {
    type: "modal",
    callback_id: CREATE_SNAP_CALLBACK_ID,
    title: { type: "plain_text", text: "Create from snapshot" },
    submit: { type: "plain_text", text: "Create" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      { type: "section", text: { type: "mrkdwn", text: headerText } },
      {
        type: "input",
        block_id: CREATE_BLOCK_SNAPSHOT,
        label: { type: "plain_text", text: "Snapshot" },
        element: {
          type: "static_select",
          action_id: "snapshot_id",
          placeholder: { type: "plain_text", text: "Select a snapshot" },
          options,
        },
      },
    ],
  };
}

/**
 * Pure builder for /create confirmation view.
 * @param {{ account: string, machineName: string, machineId?: string, message: string }} opts
 */
function buildCreateResultView({ account, machineName, machineId = "", message }) {
  const idPart = machineId ? ` (\`${safeCode(machineId)}\`)` : "";
  return {
    type: "modal",
    callback_id: "ib_create_done",
    title: { type: "plain_text", text: "Create machine" },
    close: { type: "plain_text", text: "Close" },
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(`*${esc(account)}* · \`${safeCode(machineName)}\`${idPart}\n${esc(message)}`, MAX_TEXT),
        },
      },
    ],
  };
}

/**
 * Upserts a newly created machine row in D1 when an id is returned.
 * @param {Env} env
 * @param {{ machineId: string, orgId: string, name: string, userId: string }} info
 */
async function upsertCreatedMachine(env, { machineId, orgId, name, userId }) {
  if (!env.DB || !machineId) return;
  const now = new Date().toISOString();
  try {
    await env.DB.prepare(
      `INSERT INTO machines (machine_id, org_id, name, first_seen, last_seen, updated_by, updated_at, state, deleted_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
       ON CONFLICT(machine_id) DO UPDATE SET
         org_id = excluded.org_id,
         name = COALESCE(excluded.name, machines.name),
         state = CASE WHEN machines.state = 'deleted' THEN 'deleted' ELSE COALESCE(excluded.state, machines.state) END,
         deleted_at = CASE WHEN machines.state = 'deleted' THEN machines.deleted_at ELSE excluded.deleted_at END,
         last_seen = excluded.last_seen,
         updated_by = excluded.updated_by,
         updated_at = excluded.updated_at`
    ).bind(machineId, orgId, name, now, now, userId, now, "creating").run();
  } catch (err) {
    safeError("upsertCreatedMachine failed:", String(err));
  }
}

/**
 * Shared create execution: re-checks API machine list & usage quota in parallel,
 * calls POST /v1/machines without size/disk, upserts returned machine_id, and logs.
 * @param {Env} env
 * @param {{ userId: string, viewId: string, orgId: string, account: string, key: string, name: string, snapshotId?: string | null, errorBlockId: string }} opts
 * @returns {Promise<Response>}
 */
async function executeCreateMachine(env, { userId, viewId, orgId, account, key, name, snapshotId = null, errorBlockId }) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const deadline = Date.now() + API_MODAL_TIMEOUT_MS;
  const remaining = () => Math.max(400, deadline - Date.now());
  const target = snapshotId ? `${name} (${snapshotId})` : name;

  try {
    const [machinesRes, usageRes] = await Promise.all([
      instabox(env, key, "GET", "/v1/machines?limit=20", { timeoutMs: remaining() }),
      instabox(env, key, "GET", "/v1/usage", { timeoutMs: remaining() }),
    ]);

    const quota = checkMachineCreateQuota(machinesRes, usageRes, account);
    if (!quota.ok) {
      await logAction(env, {
        userId,
        action: "machine.create",
        orgId,
        target,
        ok: false,
        detail: quota.alreadyHasMachine ? `limit_reached ${quota.usageText}` : (quota.timedOut ? "quota_timeout" : "quota_check_failed"),
      });
      return json({ response_action: "errors", errors: { [errorBlockId]: quota.error } });
    }

    /** @type {Record<string, unknown>} */
    const body = { name };
    if (snapshotId) body.snapshotId = snapshotId;

    const createRes = await instabox(env, key, "POST", "/v1/machines", {
      body,
      idem: `slack-create-${viewId}`,
      timeoutMs: remaining(),
    });

    if (createRes.timedOut) {
      await logAction(env, { userId, action: "machine.create", orgId, target, ok: true, detail: "requested_timeout" });
      return json({
        response_action: "update",
        view: buildCreateResultView({
          account,
          machineName: name,
          message: "Create requested (API timed out), watch the channel for the card.",
        }),
      });
    }

    if (!createRes.ok) {
      const code = String(createRes.data?.code ?? createRes.data?.error?.code ?? "");
      await logAction(env, { userId, action: "machine.create", orgId, target, ok: false, detail: `${createRes.status} ${code}`.trim() });
      const scope = createRes.status === 403 ? "machines:write" : null;
      return json({
        response_action: "errors",
        errors: { [errorBlockId]: explainFailure("Create machine", account, createRes.status, createRes.data, createRes.retryAfter, scope) },
      });
    }

    const machineId = String(createRes.data?.machineId ?? createRes.data?.machine?.id ?? "");
    if (MACHINE_ID.test(machineId)) {
      await upsertCreatedMachine(env, { machineId, orgId, name, userId });
    }
    await logAction(env, {
      userId,
      action: "machine.create",
      orgId,
      machineId: MACHINE_ID.test(machineId) ? machineId : null,
      target,
      ok: true,
      detail: `${createRes.status} ${String(createRes.data?.state ?? "accepted")}`,
    });

    return json({
      response_action: "update",
      view: buildCreateResultView({
        account,
        machineName: name,
        machineId: MACHINE_ID.test(machineId) ? machineId : "",
        message: "Machine create requested. Watch the channel for the sandbox.created / sandbox.started card.",
      }),
    });
  } catch (err) {
    safeError("create machine error:", String(err));
    await logAction(env, { userId, action: "machine.create", orgId, target, ok: false, detail: "network_error" });
    return json({ response_action: "errors", errors: { [errorBlockId]: `Create machine on ${account} failed: could not reach InstaBox.` } });
  }
}

/**
 * Handles /create Modal 1 submission.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
async function handleCreateStep1Submission(env, payload) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [CREATE_BLOCK_ACCOUNT]: denied } });

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[CREATE_BLOCK_ACCOUNT]?.org_id?.selected_option?.value ?? "").trim();
  const name = stripControlSingle(values?.[CREATE_BLOCK_NAME]?.name?.value ?? "");
  const source = String(values?.[CREATE_BLOCK_SOURCE]?.source?.selected_option?.value ?? "").trim();

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return json({ response_action: "errors", errors: { [CREATE_BLOCK_ACCOUNT]: "Unknown account or missing API key." } });
  }

  const nameErr = validateMachineName(name);
  if (nameErr) return json({ response_action: "errors", errors: { [CREATE_BLOCK_NAME]: nameErr } });

  if (source !== "template" && source !== "snapshot") {
    return json({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: "Choose Template default or From snapshot." } });
  }

  const viewId = String(payload?.view?.id || crypto.randomUUID());

  if (source === "template") {
    return executeCreateMachine(env, {
      userId,
      viewId,
      orgId,
      account,
      key,
      name,
      snapshotId: null,
      errorBlockId: CREATE_BLOCK_ACCOUNT,
    });
  }

  // source === "snapshot" -> parallel check machines, usage, and snapshots within 3s
  try {
    const [machinesRes, usageRes, snapsRes] = await Promise.all([
      instabox(env, key, "GET", "/v1/machines?limit=20", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      instabox(env, key, "GET", "/v1/usage", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      instabox(env, key, "GET", "/v1/snapshots", { timeoutMs: API_MODAL_TIMEOUT_MS }),
    ]);

    const quota = checkMachineCreateQuota(machinesRes, usageRes, account);
    if (!quota.ok) {
      return json({ response_action: "errors", errors: { [CREATE_BLOCK_ACCOUNT]: quota.error } });
    }
    if (snapsRes.timedOut) {
      return json({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: "InstaBox timed out listing snapshots. Try again." } });
    }
    if (!snapsRes.ok) {
      const scope = snapsRes.status === 403 ? "images:read" : null;
      return json({
        response_action: "errors",
        errors: { [CREATE_BLOCK_SOURCE]: explainFailure("List snapshots", account, snapsRes.status, snapsRes.data, snapsRes.retryAfter, scope) },
      });
    }

    const allSnaps = Array.isArray(snapsRes.data?.snapshots) ? snapsRes.data.snapshots : [];
    const snapshots = allSnaps.filter((s) => !s?.orgId || s.orgId === orgId);
    if (snapshots.length === 0) {
      return json({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: `No snapshots found on ${account}. Choose Template default or create one with /snap.` } });
    }

    return json({
      response_action: "update",
      view: buildCreateSnapshotModal({
        channelId,
        orgId,
        account,
        name,
        snapshots,
        usage: quota.usage,
      }),
    });
  } catch (err) {
    safeError("create step 1 snapshot lookup error:", String(err));
    return json({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: "Could not reach InstaBox." } });
  }
}

/**
 * Handles /create Step 2 (From snapshot) submission.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
async function handleCreateSnapSubmission(env, payload) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [CREATE_BLOCK_SNAPSHOT]: denied } });

  const orgId = String(meta?.org_id ?? "");
  const name = String(meta?.name ?? "");
  const values = payload?.view?.state?.values ?? {};
  const snapshotId = String(values?.[CREATE_BLOCK_SNAPSHOT]?.snapshot_id?.selected_option?.value ?? "").trim();

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key || validateMachineName(name)) {
    return json({ response_action: "errors", errors: { [CREATE_BLOCK_SNAPSHOT]: "Invalid account or machine name context." } });
  }
  if (!snapshotId) {
    return json({ response_action: "errors", errors: { [CREATE_BLOCK_SNAPSHOT]: "Select a snapshot." } });
  }

  const viewId = String(payload?.view?.id || crypto.randomUUID());
  return executeCreateMachine(env, {
    userId,
    viewId,
    orgId,
    account,
    key,
    name,
    snapshotId,
    errorBlockId: CREATE_BLOCK_SNAPSHOT,
  });
}

const ADD_MODAL_CALLBACK_ID = "ib_add_modal";
const ADD_PICK_ORG_CALLBACK_ID = "ib_add_pick_org";
const ADD_CONFIRM_CALLBACK_ID = "ib_add_confirm";
const ADD_BLOCK_LABEL = "ib_add_label";
const ADD_BLOCK_KEY = "ib_add_key";
const ADD_BLOCK_WHSEC = "ib_add_whsec";
const ADD_BLOCK_CREATE_WH = "ib_add_create_wh";
const ADD_BLOCK_ORG = "ib_add_org";
const ACCOUNT_LABEL_RE = /^[A-Za-z0-9 _-]{1,30}$/;
const API_KEY_RE = /^ibk_[A-Za-z0-9_-]+$/;
const WHSEC_RE = /^whsec_[A-Za-z0-9+/=_-]+$/;
const MAX_ACCOUNT_LABEL_LEN = 30;
const MAX_SECRET_INPUT_LEN = 200;
const WEBHOOK_EVENTS = [
  "sandbox.created",
  "sandbox.started",
  "sandbox.stopped",
  "sandbox.suspended",
  "sandbox.error",
  "sandbox.deleted",
  "snapshot.created",
  "snapshot.failed",
  "snapshot.deleted",
];

/**
 * Validates account label syntax (1-30 chars [A-Za-z0-9 _-]).
 * @param {unknown} raw @returns {string | null}
 */
function validateAccountLabelSyntax(raw) {
  const label = stripControlSingle(raw);
  if (!label) return "Account label is required.";
  if (!ACCOUNT_LABEL_RE.test(label)) {
    return "Label must be 1-30 chars [A-Za-z0-9 _-].";
  }
  return null;
}

/**
 * Validates submitted InstaBox API key format (never echoes the key).
 * @param {unknown} raw @returns {string | null}
 */
function validateApiKeyInput(raw) {
  const key = stripControlSingle(raw);
  if (!key) return "API key is required.";
  if (key.length > MAX_SECRET_INPUT_LEN) return `API key must be ${MAX_SECRET_INPUT_LEN} characters or fewer.`;
  if (!API_KEY_RE.test(key)) return "API key must start with ibk_ and contain no spaces.";
  return null;
}

/**
 * Validates optional submitted webhook secret format (never echoes the secret).
 * @param {unknown} raw @returns {string | null}
 */
function validateWhsecInput(raw) {
  const whsec = stripControlSingle(raw);
  if (!whsec) return null;
  if (whsec.length > MAX_SECRET_INPUT_LEN) return `Webhook secret must be ${MAX_SECRET_INPUT_LEN} characters or fewer.`;
  if (!WHSEC_RE.test(whsec)) return "Webhook secret must start with whsec_ and contain no spaces.";
  return null;
}

/**
 * Resolves candidate organizations from GET /v1/me, GET /v1/orgs, and GET /v1/usage.
 * @param {any} meData @param {any} orgsData @param {any} usageData
 * @returns {{ id: string, name: string, tier: string, kind: string }[]}
 */
function resolveOrgCandidates(meData, orgsData, usageData) {
  const orgsList = Array.isArray(orgsData?.orgs)
    ? orgsData.orgs.filter((o) => ORG_ID.test(String(o?.id ?? "")))
    : [];
  if (typeof meData?.orgId === "string" && ORG_ID.test(meData.orgId)) {
    const matched = orgsList.find((o) => o.id === meData.orgId);
    return [{
      id: meData.orgId,
      name: String(matched?.name ?? meData.org?.name ?? meData.orgId),
      tier: String(matched?.tier ?? meData.org?.tier ?? "free"),
      kind: String(matched?.kind ?? meData.org?.kind ?? "workspace"),
    }];
  }
  if (orgsList.length > 0) {
    return orgsList.map((o) => ({
      id: String(o.id),
      name: String(o.name ?? o.id),
      tier: String(o.tier ?? "free"),
      kind: String(o.kind ?? "personal"),
    }));
  }
  if (typeof meData?.org?.id === "string" && ORG_ID.test(meData.org.id)) {
    return [{
      id: String(meData.org.id),
      name: String(meData.org.name ?? meData.org.id),
      tier: String(meData.org.tier ?? "free"),
      kind: String(meData.org.kind ?? "personal"),
    }];
  }
  if (typeof usageData?.org?.id === "string" && ORG_ID.test(usageData.org.id)) {
    return [{
      id: String(usageData.org.id),
      name: String(usageData.org.name ?? usageData.org.id),
      tier: String(usageData.org.tier ?? "free"),
      kind: String(usageData.org.kind ?? "personal"),
    }];
  }
  return [];
}

/**
 * Formats combined machine + snapshot usage string for /add result views.
 * @param {any} usage @returns {string}
 */
function formatAddUsageSummary(usage) {
  if (!usage || typeof usage !== "object") return "machines ?/1, snapshots ?/5";
  const m = formatMachineUsage(usage);
  const s = formatSnapUsage(usage);
  const mPart = m.unlimited ? `${m.used} (unlimited)` : (m.used === null ? "?/1" : `${m.used}/${m.max}`);
  const sPart = s.unlimited ? `${s.used} (unlimited)` : (s.used === null ? "?/5" : `${s.used}/${s.max}`);
  return `machines ${mPart}, snapshots ${sPart}`;
}

/**
 * Pure builder for /add Modal 1. private_metadata carries channel_id only.
 * @param {{ channelId: string }} opts
 */
function buildAddModal({ channelId }) {
  const createOpt = { text: { type: "plain_text", text: "Create the webhook for me" }, value: "create" };
  return {
    type: "modal",
    callback_id: ADD_MODAL_CALLBACK_ID,
    title: { type: "plain_text", text: "Add InstaBox account" },
    submit: { type: "plain_text", text: "Verify & Add" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata: cut(JSON.stringify({ channel_id: String(channelId ?? "") }), MAX_PRIVATE_METADATA),
    blocks: [
      {
        type: "context",
        elements: [
          {
            type: "mrkdwn",
            text: "The key is sent through Slack. Use a scoped key. It is not posted in the channel.",
          },
        ],
      },
      {
        type: "input",
        block_id: ADD_BLOCK_LABEL,
        label: { type: "plain_text", text: "Account label" },
        hint: { type: "plain_text", text: "1-30 chars [A-Za-z0-9 _-], unique across accounts." },
        element: {
          type: "plain_text_input",
          action_id: "label",
          placeholder: { type: "plain_text", text: "e.g. E27" },
          max_length: MAX_ACCOUNT_LABEL_LEN,
        },
      },
      {
        type: "input",
        block_id: ADD_BLOCK_KEY,
        label: { type: "plain_text", text: "InstaBox API key" },
        element: {
          type: "plain_text_input",
          action_id: "api_key",
          placeholder: { type: "plain_text", text: "ibk_..." },
          max_length: MAX_SECRET_INPUT_LEN,
        },
      },
      {
        type: "input",
        block_id: ADD_BLOCK_WHSEC,
        optional: true,
        label: { type: "plain_text", text: "Webhook secret" },
        hint: { type: "plain_text", text: "Optional (whsec_...). Leave blank to auto-create." },
        element: {
          type: "plain_text_input",
          action_id: "whsec",
          placeholder: { type: "plain_text", text: "whsec_... (optional)" },
          max_length: MAX_SECRET_INPUT_LEN,
        },
      },
      {
        type: "input",
        block_id: ADD_BLOCK_CREATE_WH,
        optional: true,
        label: { type: "plain_text", text: "Webhook setup" },
        element: {
          type: "checkboxes",
          action_id: "create_webhook",
          initial_options: [createOpt],
          options: [createOpt],
        },
      },
    ],
  };
}

/**
 * Pure builder for /add ambiguous-org picker modal. Carries encrypted secrets only.
 * @param {{ channelId: string, label: string, candidates: { id: string, name: string, tier: string, kind: string }[], keyEnc: string, whsecEnc: string | null, createWebhook: boolean, usageSummary: string, webhooksEnabled?: boolean }} opts
 */
function buildAddPickOrgModal({ channelId, label, candidates, keyEnc, whsecEnc, createWebhook, usageSummary, webhooksEnabled = true }) {
  const private_metadata = cut(
    JSON.stringify({
      channel_id: String(channelId ?? ""),
      label,
      create_webhook: Boolean(createWebhook),
      key_enc: keyEnc,
      whsec_enc: whsecEnc,
      usage_summary: usageSummary,
      webhooks_enabled: webhooksEnabled,
    }),
    MAX_PRIVATE_METADATA
  );
  const options = (candidates ?? []).slice(0, MAX_MODAL_OPTIONS).map((o) => ({
    text: { type: "plain_text", text: cut(`${o.name || o.id} (${o.id}) · ${o.tier || "free"}`, MAX_OPTION_TEXT) },
    value: o.id,
  }));
  return {
    type: "modal",
    callback_id: ADD_PICK_ORG_CALLBACK_ID,
    title: { type: "plain_text", text: "Choose organization" },
    submit: { type: "plain_text", text: "Continue" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(`Multiple organizations found for *${esc(label)}*. Pick which organization to connect:`, MAX_TEXT),
        },
      },
      {
        type: "input",
        block_id: ADD_BLOCK_ORG,
        label: { type: "plain_text", text: "Organization" },
        element: {
          type: "static_select",
          action_id: "org_id",
          placeholder: { type: "plain_text", text: "Select an organization" },
          options,
        },
      },
    ],
  };
}

/**
 * Pure builder for /add key-rotation confirmation modal when org_id already exists.
 * Carries encrypted secrets only.
 * @param {{ channelId: string, orgId: string, existingLabel: string, nextLabel: string, keyEnc: string, whsecEnc: string | null, createWebhook: boolean, usageSummary: string, webhooksEnabled?: boolean }} opts
 */
function buildAddConfirmReplaceModal({ channelId, orgId, existingLabel, nextLabel, keyEnc, whsecEnc, createWebhook, usageSummary, webhooksEnabled = true }) {
  const private_metadata = cut(
    JSON.stringify({
      channel_id: String(channelId ?? ""),
      org_id: orgId,
      existing_label: existingLabel,
      create_webhook: Boolean(createWebhook),
      key_enc: keyEnc,
      whsec_enc: whsecEnc,
      usage_summary: usageSummary,
      webhooks_enabled: webhooksEnabled,
    }),
    MAX_PRIVATE_METADATA
  );
  const whNote = whsecEnc
    ? "The new webhook secret you pasted will replace the stored one."
    : (createWebhook
      ? "A new webhook will be created and its secret stored."
      : "The existing stored webhook secret will be kept.");
  return {
    type: "modal",
    callback_id: ADD_CONFIRM_CALLBACK_ID,
    title: { type: "plain_text", text: "Replace API key?" },
    submit: { type: "plain_text", text: "Replace key" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(`Org \`${safeCode(orgId)}\` is already added as *${esc(existingLabel)}*. Replace its API key?`, MAX_TEXT),
        },
      },
      {
        type: "input",
        block_id: ADD_BLOCK_LABEL,
        label: { type: "plain_text", text: "Account label" },
        hint: { type: "plain_text", text: "Keep the existing label or edit it to rename." },
        element: {
          type: "plain_text_input",
          action_id: "label",
          initial_value: cut(nextLabel || existingLabel, MAX_ACCOUNT_LABEL_LEN),
          max_length: MAX_ACCOUNT_LABEL_LEN,
        },
      },
      {
        type: "context",
        elements: [{ type: "mrkdwn", text: whNote }],
      },
    ],
  };
}

/**
 * Pure builder for /add immediate "Working..." view returned within 3s.
 * @param {{ label: string, orgId: string, isRotation: boolean }} opts
 */
function buildAddWorkingView({ label, orgId, isRotation }) {
  return {
    type: "modal",
    callback_id: "ib_add_working",
    title: { type: "plain_text", text: "Add InstaBox account" },
    close: { type: "plain_text", text: "Close" },
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(
            `Working on *${esc(label)}* (\`${safeCode(orgId)}\`)...\nSaving ${isRotation ? "rotated key" : "account"}, configuring webhook, and syncing machines.\n_Live in this isolate now; all edge isolates within 60s._`,
            MAX_TEXT
          ),
        },
      },
    ],
  };
}

/**
 * Pure builder for /add final result view posted via views.update.
 * @param {{ label: string, orgId: string, isRotation: boolean, usageSummary: string, webhookStatus: string, testResult: string, liveMachines: number, manualSteps?: string }} opts
 */
function buildAddResultView({ label, orgId, isRotation, usageSummary, webhookStatus, testResult, liveMachines, manualSteps = "" }) {
  const lines = [
    `*Account:* ${esc(label)} (\`${safeCode(orgId)}\`)`,
    `*Plan usage:* ${esc(usageSummary)}`,
    `*Webhook:* ${esc(webhookStatus)}`,
    `*Webhook test:* ${esc(testResult)}`,
    `*Machines:* ${liveMachines} live`,
    "*Status:* Live in this isolate now; live in under a minute across all edge isolates (60s cache).",
  ];
  if (manualSteps) lines.push(`*Manual setup:* ${esc(manualSteps)}`);
  return {
    type: "modal",
    callback_id: "ib_add_done",
    title: { type: "plain_text", text: isRotation ? "Account key rotated" : "Account added" },
    close: { type: "plain_text", text: "Close" },
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(lines.join("\n"), MAX_TEXT),
        },
      },
    ],
  };
}

/**
 * Loads existing org_id -> label and lower(label) -> org_id across merged env + D1 accounts.
 * @param {Env} env
 * @returns {Promise<{ orgLabels: Record<string, string>, labelToOrg: Record<string, string> }>}
 */
async function loadAccountRegistry(env) {
  const accountsData = await loadAccounts(env);
  /** @type {Record<string, string>} */
  const orgLabels = { ...accountsData.orgNames };
  if (env.DB) {
    try {
      const { results } = await env.DB.prepare("SELECT org_id, label, enabled FROM accounts").all();
      for (const row of results ?? []) {
        const orgId = String(row?.org_id ?? "").trim();
        const label = String(row?.label ?? "").trim();
        if (orgId && label && Number(row?.enabled ?? 1) !== 0) {
          orgLabels[orgId] = label;
        }
      }
    } catch (err) {
      safeError("loadAccountRegistry failed:", String(err));
    }
  }
  /** @type {Record<string, string>} */
  const labelToOrg = {};
  for (const [orgId, label] of Object.entries(orgLabels)) {
    const lower = String(label ?? "").trim().toLowerCase();
    if (lower) labelToOrg[lower] = orgId;
  }
  return { orgLabels, labelToOrg };
}

/**
 * Encrypts and upserts an account row into D1 (sort_order = max + 10, COALESCE whsec_enc),
 * and invalidates accountsCache immediately.
 * @param {Env} env
 * @param {{ orgId: string, label: string, apiKeyEnc: string, whsecEnc: string | null }} info
 */
async function upsertAccount(env, { orgId, label, apiKeyEnc, whsecEnc }) {
  const now = new Date().toISOString();
  let nextSortOrder = 10;
  try {
    const { results } = await env.DB.prepare("SELECT COALESCE(MAX(sort_order), 0) AS max_order FROM accounts").all();
    nextSortOrder = Number(results?.[0]?.max_order ?? 0) + 10;
  } catch (err) {
    safeError("max sort_order query failed:", String(err));
  }
  await env.DB.prepare(
    `INSERT INTO accounts (org_id, label, sort_order, enabled, api_key_enc, whsec_enc, created_at, updated_at)
     VALUES (?, ?, ?, 1, ?, ?, ?, ?)
     ON CONFLICT(org_id) DO UPDATE SET
       label = excluded.label,
       enabled = 1,
       api_key_enc = excluded.api_key_enc,
       whsec_enc = COALESCE(excluded.whsec_enc, accounts.whsec_enc),
       updated_at = excluded.updated_at`
  ).bind(orgId, label, nextSortOrder, apiKeyEnc, whsecEnc, now, now).run();
  accountsCache = null;
}

/**
 * Background /add setup: creates & tests webhook if requested, reconciles machines,
 * logs to actions_log (no secrets), and updates the Slack modal by view_id.
 * @param {Env} env
 * @param {{ userId: string, viewId: string, orgId: string, label: string, apiKey: string, hasManualWhsec: boolean, createWebhook: boolean, webhooksEnabled: boolean, isRotation: boolean, initialUsageSummary: string, webhookBase: string }} opts
 */
async function completeAddAccountBackground(env, {
  userId,
  viewId,
  orgId,
  label,
  apiKey,
  hasManualWhsec,
  createWebhook,
  webhooksEnabled,
  isRotation,
  initialUsageSummary,
  webhookBase,
}) {
  let webhookStatus = hasManualWhsec
    ? "pasted"
    : (isRotation ? "kept existing secret" : "manual needed");
  let testResult = "skipped";
  let manualSteps = "";
  let webhookShort = hasManualWhsec ? "pasted" : (isRotation ? "kept" : "skipped");
  let usageSummary = initialUsageSummary;

  try {
    if (!hasManualWhsec && createWebhook) {
      if (webhooksEnabled === false) {
        webhookStatus = "manual needed (webhooks disabled on server)";
        webhookShort = "disabled";
        manualSteps = `Enable webhooks on the server or register ${webhookBase}/ manually and update with /add.`;
      } else {
        let webhookId = "";
        try {
          const whRes = await instabox(env, apiKey, "POST", `/v1/orgs/${encodeURIComponent(orgId)}/webhooks`, {
            body: {
              url: `${webhookBase}/`,
              description: `InstaBox Slack Relay (${label})`.slice(0, 200),
              events: WEBHOOK_EVENTS,
            },
          });
          if (whRes.ok && whRes.data?.secret && String(whRes.data.secret).startsWith("whsec_")) {
            const newWhsecEnc = await encryptSecret(String(whRes.data.secret), String(env.ENCRYPTION_KEY));
            const now = new Date().toISOString();
            await env.DB.prepare(
              "UPDATE accounts SET whsec_enc = ?, updated_at = ? WHERE org_id = ?"
            ).bind(newWhsecEnc, now, orgId).run();
            accountsCache = null;
            webhookId = String(whRes.data?.id ?? "");
            webhookStatus = "created";
            webhookShort = "created";
          } else if (whRes.ok) {
            webhookStatus = "created (no secret returned; manual needed)";
            webhookShort = "no_secret";
            manualSteps = `Paste the whsec_ secret via /add (replace key) or scripts/add-account.mjs.`;
          } else {
            const code = String(whRes.data?.code ?? whRes.data?.error?.code ?? "");
            const scopeNote = whRes.status === 403 ? " (key needs machines:write and org owner/admin role)" : "";
            webhookStatus = `manual needed (HTTP ${whRes.status || "err"}${code ? ` ${code}` : ""})${scopeNote}`;
            webhookShort = `err_${whRes.status || 0}`;
            manualSteps = `Run \`instabox webhooks create ${webhookBase}/\` (or create in dashboard), then run /add again and paste the whsec_ secret.`;
          }
        } catch (err) {
          safeError("webhook create failed:", String(err));
          webhookStatus = "manual needed (network error)";
          webhookShort = "net_err";
          manualSteps = `Create a webhook pointing to ${webhookBase}/ in InstaBox, then run /add again and paste the whsec_ secret.`;
        }

        if (webhookId) {
          try {
            const testRes = await instabox(
              env,
              apiKey,
              "POST",
              `/v1/orgs/${encodeURIComponent(orgId)}/webhooks/${encodeURIComponent(webhookId)}/test`,
              { body: {} }
            );
            testResult = testRes.ok ? "queued (202)" : `failed (HTTP ${testRes.status || "err"})`;
          } catch {
            testResult = "failed (network error)";
          }
        }
      }
    }

    const [rec, usageRes] = await Promise.all([
      reconcileOrg(env, orgId),
      instabox(env, apiKey, "GET", `/v1/usage?org=${encodeURIComponent(orgId)}`).catch(() => ({ ok: false, data: null })),
    ]);
    if (usageRes?.ok && usageRes.data) {
      usageSummary = formatAddUsageSummary(usageRes.data);
    }

    await logAction(env, {
      userId,
      action: isRotation ? "account.rotate" : "account.add",
      orgId,
      target: label,
      ok: true,
      detail: `webhook=${webhookShort} test=${testResult} live=${rec.live}`,
    });

    const finalView = buildAddResultView({
      label,
      orgId,
      isRotation,
      usageSummary,
      webhookStatus,
      testResult,
      liveMachines: rec.live,
      manualSteps,
    });
    if (viewId) {
      await updateSlackModal(env, viewId, finalView).catch(() => {});
    }
  } catch (err) {
    safeError("completeAddAccountBackground failed:", String(err));
  }
}

/**
 * Persists the account immediately, clears cache, returns Working view, and schedules background setup.
 * @param {Env} env
 * @param {{ userId: string, viewId: string, orgId: string, label: string, apiKey: string, apiKeyEnc: string, whsec: string, whsecEnc: string | null, createWebhook: boolean, webhooksEnabled: boolean, isRotation: boolean, usageSummary: string, webhookBase: string, ctx?: Ctx }} opts
 * @returns {Promise<Response>}
 */
async function saveAddAccountAndStartBg(env, {
  userId,
  viewId,
  orgId,
  label,
  apiKey,
  apiKeyEnc,
  whsec,
  whsecEnc,
  createWebhook,
  webhooksEnabled,
  isRotation,
  usageSummary,
  webhookBase,
  ctx,
}) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  await upsertAccount(env, { orgId, label, apiKeyEnc, whsecEnc });
  const bg = completeAddAccountBackground(env, {
    userId,
    viewId,
    orgId,
    label,
    apiKey,
    hasManualWhsec: Boolean(whsec),
    createWebhook,
    webhooksEnabled,
    isRotation,
    initialUsageSummary: usageSummary,
    webhookBase,
  });
  if (ctx?.waitUntil) ctx.waitUntil(bg);
  else await bg;

  return json({
    response_action: "update",
    view: buildAddWorkingView({ label, orgId, isRotation }),
  });
}

/**
 * Handles /add Modal 1 submission (ib_add_modal).
 * @param {Env} env @param {any} payload @param {string} webhookBase @param {Ctx} [ctx]
 * @returns {Promise<Response>}
 */
async function handleAddModalSubmission(env, payload, webhookBase = "https://worker.example", ctx) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: denied } });

  if (!String(env.ENCRYPTION_KEY ?? "").trim()) {
    return json({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "ENCRYPTION_KEY is not configured." } });
  }
  if (!env.DB) {
    return json({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "Database (DB) is not configured." } });
  }

  const values = payload?.view?.state?.values ?? {};
  const label = stripControlSingle(values?.[ADD_BLOCK_LABEL]?.label?.value ?? "");
  const apiKey = stripControlSingle(values?.[ADD_BLOCK_KEY]?.api_key?.value ?? "");
  const whsec = stripControlSingle(values?.[ADD_BLOCK_WHSEC]?.whsec?.value ?? "");
  const selectedCreate = Array.isArray(values?.[ADD_BLOCK_CREATE_WH]?.create_webhook?.selected_options)
    && values[ADD_BLOCK_CREATE_WH].create_webhook.selected_options.some((o) => o?.value === "create");
  const createWebhook = whsec ? false : selectedCreate;

  /** @type {Record<string, string>} */
  const errors = {};
  const labelErr = validateAccountLabelSyntax(label);
  if (labelErr) errors[ADD_BLOCK_LABEL] = labelErr;
  const keyErr = validateApiKeyInput(apiKey);
  if (keyErr) errors[ADD_BLOCK_KEY] = keyErr;
  const whsecErr = validateWhsecInput(whsec);
  if (whsecErr) errors[ADD_BLOCK_WHSEC] = whsecErr;
  if (Object.keys(errors).length > 0) return json({ response_action: "errors", errors });

  try {
    const [meRes, orgsRes, usageRes] = await Promise.all([
      instabox(env, apiKey, "GET", "/v1/me", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      instabox(env, apiKey, "GET", "/v1/orgs", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      instabox(env, apiKey, "GET", "/v1/usage", { timeoutMs: API_MODAL_TIMEOUT_MS }),
    ]);

    if (meRes.timedOut || orgsRes.timedOut || usageRes.timedOut) {
      return json({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "InstaBox timed out verifying this API key. Try again." } });
    }
    if (!meRes.ok) {
      return json({
        response_action: "errors",
        errors: { [ADD_BLOCK_KEY]: explainFailure("Verify key (/v1/me)", label, meRes.status, meRes.data, meRes.retryAfter) },
      });
    }
    if (!orgsRes.ok) {
      return json({
        response_action: "errors",
        errors: { [ADD_BLOCK_KEY]: explainFailure("List orgs (/v1/orgs)", label, orgsRes.status, orgsRes.data, orgsRes.retryAfter) },
      });
    }
    if (!usageRes.ok) {
      const scope = usageRes.status === 403 ? "machines:read or images:read" : null;
      return json({
        response_action: "errors",
        errors: { [ADD_BLOCK_KEY]: explainFailure("Read usage (/v1/usage)", label, usageRes.status, usageRes.data, usageRes.retryAfter, scope) },
      });
    }

    const candidates = resolveOrgCandidates(meRes.data, orgsRes.data, usageRes.data);
    if (candidates.length === 0) {
      return json({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "Could not determine an organization ID for this API key." } });
    }

    const usageSummary = formatAddUsageSummary(usageRes.data);
    const webhooksEnabled = meRes.data?.webhooksEnabled !== false;
    const keyEnc = await encryptSecret(apiKey, String(env.ENCRYPTION_KEY));
    const whsecEnc = whsec ? await encryptSecret(whsec, String(env.ENCRYPTION_KEY)) : null;

    if (candidates.length > 1) {
      return json({
        response_action: "update",
        view: buildAddPickOrgModal({
          channelId,
          label,
          candidates,
          keyEnc,
          whsecEnc,
          createWebhook,
          usageSummary,
          webhooksEnabled,
        }),
      });
    }

    const orgId = candidates[0].id;
    const registry = await loadAccountRegistry(env);
    const clashOrg = registry.labelToOrg[label.toLowerCase()];
    if (clashOrg && clashOrg !== orgId) {
      return json({
        response_action: "errors",
        errors: { [ADD_BLOCK_LABEL]: `Label "${label}" is already used by ${clashOrg}. Choose a unique label.` },
      });
    }

    const existingLabel = registry.orgLabels[orgId];
    if (existingLabel) {
      const nextLabel = label.toLowerCase() === existingLabel.toLowerCase() ? existingLabel : label;
      return json({
        response_action: "update",
        view: buildAddConfirmReplaceModal({
          channelId,
          orgId,
          existingLabel,
          nextLabel,
          keyEnc,
          whsecEnc,
          createWebhook,
          usageSummary,
          webhooksEnabled,
        }),
      });
    }

    const viewId = String(payload?.view?.id ?? "");
    return saveAddAccountAndStartBg(env, {
      userId,
      viewId,
      orgId,
      label,
      apiKey,
      apiKeyEnc: keyEnc,
      whsec,
      whsecEnc,
      createWebhook,
      webhooksEnabled,
      isRotation: false,
      usageSummary,
      webhookBase,
      ctx,
    });
  } catch (err) {
    safeError("add modal verify error:", String(err));
    return json({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "Could not verify API key with InstaBox." } });
  }
}

/**
 * Handles /add ambiguous-org picker submission (ib_add_pick_org).
 * @param {Env} env @param {any} payload @param {string} webhookBase @param {Ctx} [ctx]
 * @returns {Promise<Response>}
 */
async function handleAddPickOrgSubmission(env, payload, webhookBase = "https://worker.example", ctx) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: denied } });

  if (!String(env.ENCRYPTION_KEY ?? "").trim() || !env.DB) {
    return json({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: "ENCRYPTION_KEY or DB is not configured." } });
  }

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[ADD_BLOCK_ORG]?.org_id?.selected_option?.value ?? "").trim();
  if (!ORG_ID.test(orgId)) {
    return json({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: "Select an organization." } });
  }

  const label = String(meta?.label ?? "");
  const keyEnc = String(meta?.key_enc ?? "");
  const whsecEnc = meta?.whsec_enc ? String(meta.whsec_enc) : null;
  const createWebhook = Boolean(meta?.create_webhook);
  const webhooksEnabled = meta?.webhooks_enabled !== false;
  const usageSummary = String(meta?.usage_summary ?? "machines ?/1, snapshots ?/5");

  const registry = await loadAccountRegistry(env);
  const clashOrg = registry.labelToOrg[label.toLowerCase()];
  if (clashOrg && clashOrg !== orgId) {
    return json({
      response_action: "errors",
      errors: { [ADD_BLOCK_ORG]: `Label "${label}" is already used by ${clashOrg}. Re-run /add with a unique label.` },
    });
  }

  const existingLabel = registry.orgLabels[orgId];
  if (existingLabel) {
    const nextLabel = label.toLowerCase() === existingLabel.toLowerCase() ? existingLabel : label;
    return json({
      response_action: "update",
      view: buildAddConfirmReplaceModal({
        channelId,
        orgId,
        existingLabel,
        nextLabel,
        keyEnc,
        whsecEnc,
        createWebhook,
        usageSummary,
        webhooksEnabled,
      }),
    });
  }

  let apiKey = "";
  let whsec = "";
  try {
    apiKey = await decryptSecret(keyEnc, String(env.ENCRYPTION_KEY));
    if (whsecEnc) whsec = await decryptSecret(whsecEnc, String(env.ENCRYPTION_KEY));
  } catch {
    return json({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: "Could not decrypt submitted credentials; re-run /add." } });
  }

  const viewId = String(payload?.view?.id ?? "");
  return saveAddAccountAndStartBg(env, {
    userId,
    viewId,
    orgId,
    label,
    apiKey,
    apiKeyEnc: keyEnc,
    whsec,
    whsecEnc,
    createWebhook,
    webhooksEnabled,
    isRotation: false,
    usageSummary,
    webhookBase,
    ctx,
  });
}

/**
 * Handles /add key-rotation confirmation submission (ib_add_confirm).
 * @param {Env} env @param {any} payload @param {string} webhookBase @param {Ctx} [ctx]
 * @returns {Promise<Response>}
 */
async function handleAddConfirmReplaceSubmission(env, payload, webhookBase = "https://worker.example", ctx) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: denied } });

  if (!String(env.ENCRYPTION_KEY ?? "").trim() || !env.DB) {
    return json({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "ENCRYPTION_KEY or DB is not configured." } });
  }

  const orgId = String(meta?.org_id ?? "");
  const existingLabel = String(meta?.existing_label ?? "");
  const values = payload?.view?.state?.values ?? {};
  const rawLabel = stripControlSingle(values?.[ADD_BLOCK_LABEL]?.label?.value ?? "");
  const label = rawLabel || existingLabel;
  const labelErr = validateAccountLabelSyntax(label);
  if (labelErr) return json({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: labelErr } });
  if (!ORG_ID.test(orgId)) return json({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "Invalid organization context." } });

  const registry = await loadAccountRegistry(env);
  const clashOrg = registry.labelToOrg[label.toLowerCase()];
  if (clashOrg && clashOrg !== orgId) {
    return json({
      response_action: "errors",
      errors: { [ADD_BLOCK_LABEL]: `Label "${label}" is already used by ${clashOrg}. Choose a unique label.` },
    });
  }

  const keyEnc = String(meta?.key_enc ?? "");
  const whsecEnc = meta?.whsec_enc ? String(meta.whsec_enc) : null;
  const createWebhook = Boolean(meta?.create_webhook);
  const webhooksEnabled = meta?.webhooks_enabled !== false;
  const usageSummary = String(meta?.usage_summary ?? "machines ?/1, snapshots ?/5");

  let apiKey = "";
  let whsec = "";
  try {
    apiKey = await decryptSecret(keyEnc, String(env.ENCRYPTION_KEY));
    if (whsecEnc) whsec = await decryptSecret(whsecEnc, String(env.ENCRYPTION_KEY));
  } catch {
    return json({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "Could not decrypt submitted credentials; re-run /add." } });
  }

  const viewId = String(payload?.view?.id ?? "");
  return saveAddAccountAndStartBg(env, {
    userId,
    viewId,
    orgId,
    label,
    apiKey,
    apiKeyEnc: keyEnc,
    whsec,
    whsecEnc,
    createWebhook,
    webhooksEnabled,
    isRotation: true,
    usageSummary,
    webhookBase,
    ctx,
  });
}

/**
 * Parses `/note <account label> <text>` (with optional `project=... | purpose` split at first ` | `).
 * Strips control chars and limits purpose to 300 chars.
 * @param {unknown} rawText
 * @returns {{ labelInput: string, project: string | null, purpose: string } | { error: string }}
 */
function parseNoteCommand(rawText) {
  const cleaned = String(rawText ?? "").replace(/[\x00-\x1F\x7F]/g, "").trim();
  const spaceIdx = cleaned.search(/\s/);
  if (!cleaned || spaceIdx < 0) {
    return { error: "Usage: `/note <account> <purpose>` or `/note <account> project=<name> | <purpose>`" };
  }
  const labelInput = cleaned.slice(0, spaceIdx).trim();
  const rest = cleaned.slice(spaceIdx + 1).trim();
  if (!rest) return { error: "Note text cannot be empty." };

  let project = null;
  let purpose = rest;
  const sepIdx = rest.indexOf(" | ");
  if (sepIdx >= 0) {
    const rawProj = rest.slice(0, sepIdx).trim().replace(/^project\s*=\s*/i, "").trim();
    project = rawProj ? rawProj.slice(0, 100) : null;
    purpose = rest.slice(sepIdx + 3).trim();
  }
  if (!purpose) return { error: "Purpose text cannot be empty." };
  if (purpose.length > 300) purpose = purpose.slice(0, 300);
  return { labelInput, project, purpose };
}

/**
 * Resolves an account label (case-insensitive) or orgId from AccountsData.
 * @param {AccountsData} accountsData @param {string} input
 * @returns {{ orgId: string | null, label: string | null, validLabels: string[] }}
 */
function resolveAccountByLabel(accountsData, input) {
  const needle = input.trim().toLowerCase();
  const entries = Object.entries(accountsData.orgNames);
  const validLabels = entries.map(([, l]) => String(l).trim()).filter(Boolean);

  for (const [orgId, label] of entries) {
    if (String(label).trim().toLowerCase() === needle || orgId.toLowerCase() === needle) {
      return { orgId, label: String(label).trim(), validLabels };
    }
  }
  for (const orgId of Object.keys(accountsData.keys)) {
    if (orgId.toLowerCase() === needle) {
      return { orgId, label: accountLabel(accountsData.orgNames, orgId), validLabels };
    }
  }
  return { orgId: null, label: null, validLabels };
}

/**
 * Handles `/note <account> <text>` slash command.
 * @param {URLSearchParams} form @param {Env} env @param {AccountsData} accountsData @param {string} [base]
 * @returns {Promise<{ response_type: string, text: string, blocks?: any[], views: View[] }>}
 */
async function handleNoteCommand(form, env, accountsData, base = "") {
  /** @param {View} view */
  const card = (view) => ({
    response_type: "ephemeral",
    ...renderContainer(view, `${base}/icon/${view.icon}.png`),
    views: [view],
  });

  if (!env.DB) {
    return card(errorView("Database (DB) is not configured."));
  }

  const parsed = parseNoteCommand(form.get("text"));
  if ("error" in parsed) return card(errorView(parsed.error));

  const resolved = resolveAccountByLabel(accountsData, parsed.labelInput);
  if (!resolved.orgId || !resolved.label) {
    const list = resolved.validLabels.length ? resolved.validLabels.join(", ") : "none";
    return card(errorView(`Unknown account "${parsed.labelInput}". Valid labels: ${list}.`));
  }

  let machineId = "";
  let machineName = "";
  /** @type {string | null} */
  let machineState = null;

  try {
    const { results } = await env.DB.prepare(
      "SELECT machine_id, name FROM machines WHERE org_id = ? AND deleted_at IS NULL ORDER BY last_seen DESC LIMIT 1"
    ).bind(resolved.orgId).all();

    if (results?.[0]?.machine_id) {
      machineId = String(results[0].machine_id);
      machineName = String(results[0].name ?? machineId);
    }
  } catch (err) {
    safeError("machine lookup failed:", String(err));
  }

  if (!machineId && accountsData.keys[resolved.orgId]) {
    try {
      const listed = await instabox(
        env,
        accountsData.keys[resolved.orgId],
        "GET",
        "/v1/machines?limit=20"
      );

      const first = Array.isArray(listed.data?.machines) ? listed.data.machines[0] : null;

      if (first?.id) {
        machineId = String(first.id);
        machineName = String(first.name ?? machineId);
        machineState = typeof first.state === "string" && first.state.trim() ? first.state.trim() : null;
      }
    } catch (err) {
      safeError("InstaBox API machine lookup failed:", String(err));
    }
  }

  if (!machineId) {
    return card(errorView(`No machine found for *${esc(resolved.label)}* yet.`));
  }

  const now = new Date().toISOString();
  const userId = String(form.get("user_id") ?? "slack");

  try {
    await env.DB.prepare(
      `INSERT INTO machines (machine_id, org_id, name, purpose, project, first_seen, last_seen, updated_by, updated_at, state, deleted_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
       ON CONFLICT(machine_id) DO UPDATE SET
         org_id = excluded.org_id,
         name = COALESCE(excluded.name, machines.name),
         purpose = excluded.purpose,
         project = COALESCE(excluded.project, machines.project),
         state = CASE WHEN machines.state = 'deleted' THEN 'deleted' ELSE COALESCE(excluded.state, machines.state) END,
         deleted_at = CASE WHEN machines.state = 'deleted' THEN machines.deleted_at ELSE excluded.deleted_at END,
         updated_by = excluded.updated_by,
         updated_at = excluded.updated_at`
    ).bind(
      machineId,
      resolved.orgId,
      machineName || null,
      parsed.purpose,
      parsed.project,
      now,
      now,
      userId,
      now,
      machineState
    ).run();
  } catch (err) {
    safeError("save note failed:", String(err));
    return card(errorView("Failed to save note to D1."));
  }

  const projectText = parsed.project ? cut(esc(parsed.project), 1900) : "-";
  const purposeText = parsed.purpose
    ? cut(esc(parsed.purpose), 1900)
    : "_No purpose set - use /note_";

  const view = resultView(
    "Machine note saved",
    `${resolved.label} · ${machineName}`,
    "info",
    [
      {
        type: "section",
        fields: [
          field("Account", cut(esc(resolved.label), 1900)),
          field("Machine", `\`${safeCode(machineName)}\``),
          field("Project", projectText),
          field("Purpose", purposeText),
        ].map((f) => ({
          ...f,
          text: cut(f.text, 2000),
        })),
      },
    ],
    "only visible to you",
    "Machine note saved"
  );
  return card(view);
}

/**
 * Handles `/machines` slash command: lists one entry per account (machine + state, or "no machine"),
 * with no 20-row cap and staying within Slack's 50 blocks.
 * @param {Env} env @param {AccountsData} accountsData @param {string} [base]
 * @returns {Promise<{ response_type: string, text: string, blocks?: any[], views: View[] }>}
 */
async function handleMachinesCommand(env, accountsData, base = "") {
  /** @param {View | View[]} viewOrViews */
  const cards = (viewOrViews) => {
    const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
    const first = renderContainer(views[0], `${base}/icon/${views[0].icon}.png`);
    return {
      response_type: "ephemeral",
      text: first.text,
      blocks: views.flatMap((v) => renderContainer(v, `${base}/icon/${v.icon}.png`).blocks).slice(0, 50),
      views,
    };
  };

  if (!env.DB) {
    return cards(errorView("Database (DB) is not configured."));
  }

  /** @type {any[]} */
  let rows = [];

  try {
    const { results } = await env.DB.prepare(
      "SELECT machine_id, org_id, name, purpose, project, state, last_started, last_seen FROM machines WHERE deleted_at IS NULL ORDER BY last_seen DESC"
    ).all();

    rows = Array.isArray(results) ? results : [];
  } catch (err) {
    safeError("machines list failed:", String(err));
    return cards(errorView("Failed to read machines from D1."));
  }

  const accounts = menuAccounts(accountsData);
  /** @type {Map<string, any[]>} */
  const byOrg = new Map();
  for (const row of rows) {
    const orgId = String(row?.org_id ?? "").trim();
    if (!orgId) continue;
    if (!byOrg.has(orgId)) byOrg.set(orgId, []);
    byOrg.get(orgId).push(row);
  }

  /** @type {{ orgId: string, label: string, machines: any[] }[]} */
  const entries = accounts.map((a) => ({
    orgId: a.orgId,
    label: a.label,
    machines: byOrg.get(a.orgId) ?? [],
  }));
  const seenOrgIds = new Set(accounts.map((a) => a.orgId));
  for (const [orgId, orgRows] of byOrg.entries()) {
    if (!seenOrgIds.has(orgId)) {
      entries.push({ orgId, label: accountLabel(accountsData.orgNames, orgId), machines: orgRows });
    }
  }

  if (entries.length === 0) {
    return cards(errorView("No accounts or machines recorded yet."));
  }

  const STALE_AFTER_MS = 30 * 24 * 60 * 60 * 1000;
  const now = Date.now();

  const itemTexts = entries.map((entry) => {
    if (entry.machines.length === 0) {
      return `*${esc(entry.label)}* · _no machine_`;
    }
    return entry.machines.map((row) => {
      const mName = String(row.name ?? row.machine_id ?? "unknown");
      const mState = String(row.state ?? "unknown");
      const project = String(row.project ?? "").trim();
      const purpose = String(row.purpose ?? "").trim();
      const startedAt = row.last_started ? Date.parse(row.last_started) : NaN;
      const projectText = project ? cut(esc(project), 400) : "-";
      const purposeText = purpose ? cut(esc(purpose), 400) : "_No purpose set - use /note_";
      const startedText = row.last_started ? whenText(row.last_started) : "never";
      /** @type {string[]} */
      const flags = [];
      if (!purpose) flags.push(":warning: *No purpose*");
      if (Number.isNaN(startedAt) || now - startedAt > STALE_AFTER_MS) {
        flags.push(":clock3: *Not started in 30 days*");
      }
      return [
        `*${esc(entry.label)}* · \`${safeCode(mName)}\` (${esc(mState)})`,
        `*Project:* ${projectText} · *Last started:* ${startedText}`,
        `*Purpose:* ${purposeText}`,
        ...(flags.length ? [flags.join("  ")] : []),
      ].join("\n");
    }).join("\n");
  });

  /** @type {any[]} */
  const sectionBlocks = itemTexts.map((t) => noteBlock(t));
  return cards(
    resultViews(
      "Tracked machines",
      `${entries.length} accounts · ${rows.length} live`,
      "info",
      sectionBlocks,
      `Showing ${entries.length} accounts · ${rows.length} live machines`,
      "Tracked machines"
    )
  );
}

const DELETE_MODAL_CALLBACK_ID = "ib_delete_modal";
const DELETE_BLOCK_ACCOUNT = "ib_del_account";
const DELETE_BLOCK_CONFIRM = "ib_del_confirm";

/**
 * Pure builder for /delete modal: pick account + type exact machine name to confirm.
 * @param {{ channelId: string, accounts: { orgId: string, label: string }[], liveByOrg?: Record<string, any> }} opts
 */
function buildDeleteModal({ channelId, accounts, liveByOrg = {} }) {
  const private_metadata = cut(JSON.stringify({ channel_id: String(channelId ?? "") }), MAX_PRIVATE_METADATA);
  const options = (accounts ?? []).slice(0, MAX_MODAL_OPTIONS).map((a) => {
    const m = liveByOrg[a.orgId];
    const desc = m
      ? `${a.label} · ${String(m.name ?? m.machine_id)} (${String(m.state ?? "live")})`
      : a.label;
    return {
      text: { type: "plain_text", text: cut(desc, MAX_OPTION_TEXT) },
      value: a.orgId,
    };
  });

  if (options.length === 0) {
    return {
      type: "modal",
      callback_id: DELETE_MODAL_CALLBACK_ID,
      title: { type: "plain_text", text: "Delete machine" },
      close: { type: "plain_text", text: "Close" },
      private_metadata,
      blocks: [
        { type: "section", text: { type: "mrkdwn", text: "No accounts with an API key are configured." } },
      ],
    };
  }

  return {
    type: "modal",
    callback_id: DELETE_MODAL_CALLBACK_ID,
    title: { type: "plain_text", text: "Delete machine" },
    submit: { type: "plain_text", text: "Delete" },
    close: { type: "plain_text", text: "Cancel" },
    private_metadata,
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: ":warning: *Permanent delete:* Disk data on the machine is deleted (snapshots are kept; consider `/snap` first).",
        },
      },
      {
        type: "input",
        block_id: DELETE_BLOCK_ACCOUNT,
        label: { type: "plain_text", text: "Account" },
        element: {
          type: "static_select",
          action_id: "org_id",
          placeholder: { type: "plain_text", text: "Select an account" },
          options,
        },
      },
      {
        type: "input",
        block_id: DELETE_BLOCK_CONFIRM,
        label: { type: "plain_text", text: "Type machine name" },
        hint: { type: "plain_text", text: "Enter the exact machine name to confirm deletion." },
        element: {
          type: "plain_text_input",
          action_id: "confirm_name",
          max_length: MAX_MACHINE_NAME_LEN,
        },
      },
    ],
  };
}

/**
 * Pure builder for /delete confirmation view.
 * @param {{ account: string, machineName: string, message: string }} opts
 */
function buildDeleteResultView({ account, machineName, message }) {
  return {
    type: "modal",
    callback_id: "ib_delete_done",
    title: { type: "plain_text", text: "Delete machine" },
    close: { type: "plain_text", text: "Close" },
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: cut(`*${esc(account)}* · \`${safeCode(machineName)}\`\n${esc(message)}`, MAX_TEXT),
        },
      },
    ],
  };
}

/**
 * Marks a machine (or all live machines of an org) deleted in D1. Never throws.
 * @param {Env} env @param {{ machineId?: string | null, orgId?: string | null }} target
 */
async function markMachineDeletedInDb(env, { machineId = null, orgId = null }) {
  if (!env.DB) return;
  const now = new Date().toISOString();
  try {
    if (machineId) {
      await env.DB.prepare(
        "UPDATE machines SET state = 'deleted', deleted_at = ?, updated_at = ? WHERE machine_id = ?"
      ).bind(now, now, machineId).run();
    } else if (orgId) {
      await env.DB.prepare(
        "UPDATE machines SET state = 'deleted', deleted_at = ?, updated_at = ? WHERE org_id = ? AND deleted_at IS NULL"
      ).bind(now, now, orgId).run();
    }
  } catch (err) {
    safeError("markMachineDeletedInDb failed:", String(err));
  }
}

/**
 * Handles /delete modal submission within Slack's 3s limit.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
async function handleDeleteModalSubmission(env, payload) {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return json({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: denied } });

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[DELETE_BLOCK_ACCOUNT]?.org_id?.selected_option?.value ?? "").trim();
  const typedName = stripControlSingle(values?.[DELETE_BLOCK_CONFIRM]?.confirm_name?.value ?? "");

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return json({ response_action: "errors", errors: { [DELETE_BLOCK_ACCOUNT]: "Unknown account or missing API key." } });
  }
  if (!typedName) {
    return json({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: "Type the exact machine name to confirm." } });
  }

  const deadline = Date.now() + API_MODAL_TIMEOUT_MS;
  const remaining = () => Math.max(400, deadline - Date.now());

  try {
    const listRes = await instabox(env, key, "GET", "/v1/machines?limit=20", { timeoutMs: remaining() });
    if (listRes.timedOut) {
      return json({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: "InstaBox timed out checking machines. Try again." } });
    }
    if (!listRes.ok) {
      const scope = listRes.status === 403 ? "machines:read" : null;
      return json({
        response_action: "errors",
        errors: { [DELETE_BLOCK_ACCOUNT]: explainFailure("List machines", account, listRes.status, listRes.data, listRes.retryAfter, scope) },
      });
    }

    const machines = Array.isArray(listRes.data?.machines) ? listRes.data.machines : [];
    if (machines.length === 0) {
      await markMachineDeletedInDb(env, { orgId });
      await logAction(env, { userId, action: "machine.delete", orgId, target: typedName, ok: false, detail: "no_machine" });
      return json({ response_action: "errors", errors: { [DELETE_BLOCK_ACCOUNT]: `No live machine found in ${account}.` } });
    }

    const matched = machines.find((m) => String(m?.name ?? "") === typedName);
    if (!matched) {
      const hintName = machines.length === 1 && machines[0]?.name ? ` Expected: ${String(machines[0].name)}` : "";
      return json({
        response_action: "errors",
        errors: { [DELETE_BLOCK_CONFIRM]: `No machine named "${typedName}" in ${account}.${hintName}` },
      });
    }

    const machineId = String(matched.id ?? "");
    const exactName = String(matched.name ?? machineId);
    const viewId = String(payload?.view?.id || crypto.randomUUID());

    const delRes = await instabox(env, key, "DELETE", `/v1/machines/${encodeURIComponent(machineId)}`, {
      confirmDelete: exactName,
      idem: `slack-delete-${viewId}`,
      timeoutMs: remaining(),
    });

    if (delRes.timedOut) {
      await logAction(env, { userId, action: "machine.delete", orgId, machineId, target: exactName, ok: true, detail: "requested_timeout" });
      return json({
        response_action: "update",
        view: buildDeleteResultView({
          account,
          machineName: exactName,
          message: "Delete requested (API timed out). Watch the channel for the sandbox.deleted card.",
        }),
      });
    }

    if (delRes.status === 404) {
      await markMachineDeletedInDb(env, { machineId });
      await logAction(env, { userId, action: "machine.delete", orgId, machineId, target: exactName, ok: true, detail: "404 already_deleted" });
      return json({
        response_action: "update",
        view: buildDeleteResultView({
          account,
          machineName: exactName,
          message: "Machine was already gone (404); marked deleted in D1.",
        }),
      });
    }

    if (!delRes.ok) {
      const code = String(delRes.data?.code ?? delRes.data?.error?.code ?? "");
      await logAction(env, { userId, action: "machine.delete", orgId, machineId, target: exactName, ok: false, detail: `${delRes.status} ${code}`.trim() });
      const scope = delRes.status === 403 ? "machines:delete" : null;
      return json({
        response_action: "errors",
        errors: { [DELETE_BLOCK_CONFIRM]: explainFailure("Delete machine", account, delRes.status, delRes.data, delRes.retryAfter, scope) },
      });
    }

    await markMachineDeletedInDb(env, { machineId });
    await logAction(env, { userId, action: "machine.delete", orgId, machineId, target: exactName, ok: true, detail: `${delRes.status}` });
    return json({
      response_action: "update",
      view: buildDeleteResultView({
        account,
        machineName: exactName,
        message: "Delete accepted. Watch the channel for the sandbox.deleted card.",
      }),
    });
  } catch (err) {
    safeError("delete machine error:", String(err));
    await logAction(env, { userId, action: "machine.delete", orgId, target: typedName, ok: false, detail: "network_error" });
    return json({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: `Delete machine on ${account} failed: could not reach InstaBox.` } });
  }
}

/** /menu slash command: reply (within 3 s) with the panel, visible only to the caller.
 * 
 * @param {URLSearchParams} form @param {Env} env @param {Ctx} [ctx] @param {string} [base] @returns {Promise<Response>} */
async function handleSlashCommand(form, env, ctx, base = "") {
  /** @param {any} body */
  const json = (body) => new Response(JSON.stringify(body), { headers: { "content-type": "application/json" } });
  /** @param {"ephemeral"|"in_channel"} visibility @param {View | View[]} viewOrViews */
  const sendSlashCard = async (visibility, viewOrViews) => {
    const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
    const responseUrl = form.get("response_url");
    if (isSlackResponseUrl(responseUrl)) {
      const work = replyCards(responseUrl, visibility, views, base);
      if (ctx?.waitUntil) ctx.waitUntil(work);
      else await work;
      return new Response("");
    }
    const first = renderContainer(views[0], `${base}/icon/${views[0].icon}.png`);
    return json({
      response_type: visibility,
      text: first.text,
      blocks: views.flatMap((v) => renderContainer(v, `${base}/icon/${v.icon}.png`).blocks).slice(0, 50),
    });
  };
  const userId = form.get("user_id") ?? "";
  const channelId = form.get("channel_id") ?? "";
  const denied = authorize(env, userId, channelId);
  if (denied) return await sendSlashCard("ephemeral", errorView(denied, "Access denied"));
  const accountsData = await loadAccounts(env);
  const command = String(form.get("command") ?? "");
  if (command === "/note") {
    const text = String(form.get("text") ?? "").trim();
    if (!text) {
      const [machines, deletedPurposes] = await Promise.all([
        listMachinesForModal(env),
        listDeletedOrgPurposes(env),
      ]);
      const view = buildNoteModal({ channelId, machines, orgNames: accountsData.orgNames, deletedPurposes });
      const opened = await openSlackModal(env, form.get("trigger_id"), view);
      if (!opened.ok) {
        return await sendSlashCard(
          "ephemeral",
          errorView(`Could not open note modal (${opened.error}). Use \`/note <account> <purpose>\` instead.`)
        );
      }
      return new Response("");
    }
    const res = await handleNoteCommand(form, env, accountsData, base);
    return await sendSlashCard("ephemeral", res.views);
  }
  if (command === "/add") {
    if (!String(env.ENCRYPTION_KEY ?? "").trim()) {
      return await sendSlashCard("ephemeral", errorView("Cannot add accounts: ENCRYPTION_KEY is not configured."));
    }
    if (!env.DB) {
      return await sendSlashCard("ephemeral", errorView("Cannot add accounts: database (DB) is not configured."));
    }
    if (!String(env.SLACK_BOT_TOKEN ?? "").trim()) {
      return await sendSlashCard("ephemeral", errorView("Cannot open /add modal: SLACK_BOT_TOKEN is not configured."));
    }
    const view = buildAddModal({ channelId });
    const opened = await openSlackModal(env, form.get("trigger_id"), view);
    if (!opened.ok) {
      return await sendSlashCard("ephemeral", errorView(`Could not open add account modal (${opened.error}).`));
    }
    return new Response("");
  }
  if (command === "/create") {
    const accounts = menuAccounts(accountsData);
    if (accounts.length === 0) {
      return await sendSlashCard("ephemeral", errorView("No account has an API key stored yet. Add one with /add or scripts/add-account.mjs."));
    }
    const liveCounts = await listLiveOrgCounts(env);
    const view = buildCreateStep1Modal({ channelId, accounts, liveCounts });
    const opened = await openSlackModal(env, form.get("trigger_id"), view);
    if (!opened.ok) {
      return await sendSlashCard("ephemeral", errorView(`Could not open create modal (${opened.error}).`));
    }
    return new Response("");
  }
  if (command === "/delete") {
    const accounts = menuAccounts(accountsData);
    if (accounts.length === 0) {
      return await sendSlashCard("ephemeral", errorView("No account has an API key stored yet. Add one with /add or scripts/add-account.mjs."));
    }
    const liveRows = await listMachinesForModal(env);
    /** @type {Record<string, any>} */
    const liveByOrg = {};
    for (const r of liveRows) {
      const o = String(r?.org_id ?? "");
      if (o && !(o in liveByOrg)) liveByOrg[o] = r;
    }
    const view = buildDeleteModal({ channelId, accounts, liveByOrg });
    const opened = await openSlackModal(env, form.get("trigger_id"), view);
    if (!opened.ok) {
      return await sendSlashCard("ephemeral", errorView(`Could not open delete modal (${opened.error}).`));
    }
    return new Response("");
  }
  if (command === "/snap") {
    const accounts = menuAccounts(accountsData);
    if (accounts.length === 0) {
      return await sendSlashCard("ephemeral", errorView("No account has an API key stored yet. Add one with scripts/add-account.mjs."));
    }
    const view = buildSnapStep1Modal({ channelId, accounts });
    const opened = await openSlackModal(env, form.get("trigger_id"), view);
    if (!opened.ok) {
      return await sendSlashCard("ephemeral", errorView(`Could not open snapshot modal (${opened.error}).`));
    }
    return new Response("");
  }
  if (command === "/machines") {
    const sub = String(form.get("text") ?? "").trim().toLowerCase();
    if (sub === "refresh") {
      const work = refreshMachines(env, accountsData, form.get("response_url"), base);
      if (ctx?.waitUntil) ctx.waitUntil(work);
      else await work;
      if (isSlackResponseUrl(form.get("response_url"))) return new Response("");
      return await sendSlashCard(
        "ephemeral",
        resultView("Refreshing machines", "Syncing all accounts…", "info", [noteBlock("Checking all configured accounts in the background.")], "only visible to you", "Refreshing machines...")
      );
    }
    const res = await handleMachinesCommand(env, accountsData, base);
    return await sendSlashCard("ephemeral", res.views);
  }
  if (menuAccounts(accountsData).length === 0) {
    return await sendSlashCard("ephemeral", errorView("No account has an API key stored yet. Add one with scripts/add-account.mjs."));
  }
  const panelView = buildCommandPanelView(accountsData, command);
  if (!panelView) return await sendSlashCard("ephemeral", errorView("Unknown command."));
  return await sendSlashCard("ephemeral", panelView);
}

/**
 * POST /slack  (Slack Request URL for interactivity and /menu).  Verify, acknowledge fast, work in the background.
 * @param {Request} req @param {Env} env @param {Ctx} ctx @returns {Promise<Response>}
 */
async function handleSlackInteraction(req, env, ctx) {
  if (!env.SLACK_SIGNING_SECRET) return new Response("slack actions not configured", { status: 500 });

  const raw = await req.text();
  if (!(await isValidSlackSignature(raw, req.headers, env.SLACK_SIGNING_SECRET))) {
    return new Response("bad signature", { status: 401 });
  }

  const base = (env.PUBLIC_URL ?? new URL(req.url).origin).replace(/\/$/, "");
  const form = new URLSearchParams(raw);
  if (form.has("command")) return await handleSlashCommand(form, env, ctx, base);

  /** @type {any} */
  let payload;
  try {
    payload = JSON.parse(form.get("payload") ?? "");
  } catch {
    return new Response("bad payload", { status: 400 });
  }

  if (payload?.type === "view_submission") {
    const cb = String(payload?.view?.callback_id ?? "");
    if (cb === NOTE_MODAL_CALLBACK_ID) return await handleNoteModalSubmission(env, payload);
    if (cb === SNAP_STEP1_CALLBACK_ID) return await handleSnapStep1Submission(env, payload);
    if (cb === SNAP_SAVE_CALLBACK_ID) return await handleSnapSaveSubmission(env, payload);
    if (cb === SNAP_DELETE_CALLBACK_ID) return await handleSnapDeleteSubmission(env, payload);
    if (cb === CREATE_STEP1_CALLBACK_ID) return await handleCreateStep1Submission(env, payload);
    if (cb === CREATE_SNAP_CALLBACK_ID) return await handleCreateSnapSubmission(env, payload);
    if (cb === DELETE_MODAL_CALLBACK_ID) return await handleDeleteModalSubmission(env, payload);
    if (cb === ADD_MODAL_CALLBACK_ID) return await handleAddModalSubmission(env, payload, base, ctx);
    if (cb === ADD_PICK_ORG_CALLBACK_ID) return await handleAddPickOrgSubmission(env, payload, base, ctx);
    if (cb === ADD_CONFIRM_CALLBACK_ID) return await handleAddConfirmReplaceSubmission(env, payload, base, ctx);
  }

  const actionId = String(payload?.actions?.[0]?.action_id ?? "");
  if (payload?.type === "block_actions") {
    if (payload?.view?.callback_id === NOTE_MODAL_CALLBACK_ID && actionId === "machine_id") {
      await handleNoteModalMachineSelect(env, payload);
    } else if (actionId === "ib_note") await openNoteModalFromButton(env, payload, base);
    else if (actionId.startsWith("ib_m_")) ctx.waitUntil(runMenuAction(env, payload, actionId.slice(5), base));
    else if (actionId.startsWith("ib_") && actionId !== PICK_ACTION_ID) ctx.waitUntil(runCardAction(env, payload, base));
  }
  return new Response(""); // Slack needs a 200 within 3 seconds
}

// --------------------------- 10. REQUEST HANDLER ------------------------------

/** @param {string} url @param {any} payload */
async function postToSlack(url, payload) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  return { ok: res.ok, status: res.status, text: res.ok ? "" : await res.text() };
}

/** InstaBox webhook -> Slack alert card
 * @param {Request} req @param {Env} env @param {URL} url @param {Ctx} ctx @returns {Promise<Response>} */
async function handleInstaboxWebhook(req, env, url, ctx) {
  if (!env.SLACK_URL) return new Response("worker not configured", { status: 500 });

  // 1) parse body first to read orgId, then verify signature
  const body = await req.text();
  /** @type {any} */
  let event = null;
  try {
    event = JSON.parse(body);
  } catch {
    // leave null; signature check below tries all secrets and rejects invalid requests
  }

  const accounts = await loadAccounts(env);
  const orgSecret = typeof event?.orgId === "string" ? accounts.whsecByOrg[event.orgId] : "";
  const secrets = orgSecret
    ? Array.from(new Set([orgSecret, ...accounts.whsecs]))
    : accounts.whsecs;
  if (secrets.length === 0) return new Response("worker not configured", { status: 500 });

  if (!(await isValidSignature(body, req.headers, secrets))) {
    return new Response("bad signature", { status: 401 });
  }
  if (!event || typeof event !== "object") {
    return new Response("bad json", { status: 400 });
  }

  // 2) verify & update machine row in D1 before posting card; never block or fail Slack post
  const evType = String(event.type ?? "");
  const sandbox = event.data?.sandbox;
  const orgId = typeof event.orgId === "string" ? event.orgId : "";
  const sandboxId = typeof sandbox?.id === "string" ? sandbox.id : "";
  let machineRow = null;
  /** @type {string | null} */
  let dbStatus = null;
  if (evType.startsWith("sandbox.") && ORG_ID.test(orgId) && MACHINE_ID.test(sandboxId)) {
    const now = typeof event.createdAt === "string" && event.createdAt.trim()
      ? event.createdAt.trim()
      : new Date().toISOString();
    const isDeleted = evType === "sandbox.deleted";
    const evState = isDeleted
      ? "deleted"
      : (typeof event.data?.state === "string" && event.data.state.trim() ? event.data.state.trim() : null);

    const syncRes = await syncMachineOnWebhook(env, {
      machineId: sandboxId,
      orgId,
      name: typeof sandbox?.name === "string" ? sandbox.name : null,
      state: evState,
      isStarted: evType === "sandbox.started",
      isDeleted,
      now,
    });
    machineRow = syncRes.machineRow;
    dbStatus = syncRes.dbStatus;

    if (evType === "sandbox.created" || evType === "sandbox.deleted") {
      ctx.waitUntil(
        reconcileOrg(env, orgId, accounts).catch((err) => {
          safeError("webhook background reconcile failed:", String(err));
        })
      );
    }
  }

  // 3) build + send (container card first, classic blocks if Slack refuses it)
  const view = buildView(event, env, accounts, machineRow, dbStatus);
  const iconBase = (env.PUBLIC_URL ?? url.origin).replace(/\/$/, "");

  // incoming webhook: container card first, classic blocks if Slack refuses it
  let result = await postToSlack(env.SLACK_URL, renderContainer(view, `${iconBase}/icon/${view.icon}.png`));
  if (!result.ok && result.status === 400) {
    safeLog("slack rejected container block, using classic layout:", result.text);
    result = await postToSlack(env.SLACK_URL, renderClassic(view));
  }

  if (!result.ok) {
    safeLog("slack error:", result.status, result.text);
    return new Response("slack error", { status: 502 }); // InstaBox will retry
  }
  return new Response("ok");
}

/** GET /health: reports missing required settings (names only) and loaded account count.
 * @param {Env} env @returns {Promise<Response>} */
async function handleHealth(env) {
  /** @type {string[]} */
  const missing = [];
  if (!String(env.SLACK_URL ?? "").trim()) missing.push("SLACK_URL");
  if (!String(env.SLACK_SIGNING_SECRET ?? "").trim()) missing.push("SLACK_SIGNING_SECRET");
  if (parseList(env.SLACK_ALLOWED_USERS).length === 0) missing.push("SLACK_ALLOWED_USERS");
  if (!String(env.SLACK_ALLOWED_CHANNEL ?? "").trim()) missing.push("SLACK_ALLOWED_CHANNEL");
  if (!String(env.ENCRYPTION_KEY ?? "").trim()) missing.push("ENCRYPTION_KEY");
  if (!env.DB) missing.push("DB");

  /** @type {string[]} */
  const optionalMissing = [];
  if (!String(env.SLACK_BOT_TOKEN ?? "").trim()) optionalMissing.push("SLACK_BOT_TOKEN");

  const accounts = await loadAccounts(env);
  const count = new Set([...Object.keys(accounts.orgNames), ...Object.keys(accounts.keys)]).size;
  return new Response(JSON.stringify({ ok: missing.length === 0, missing, optionalMissing, accounts: count }), {
    headers: { "content-type": "application/json" },
  });
}

export default {
  /** @param {Request} req @param {Env} env @param {Ctx} ctx @returns {Promise<Response>} */
  async fetch(req, env, ctx) {
    const url = new URL(req.url);

    if (req.method === "GET") {
      if (url.pathname === "/health") return handleHealth(env);
      return serveIcon(url.pathname) ?? new Response("ok");
    }
    if (req.method !== "POST") return new Response("method not allowed", { status: 405 });

    if (url.pathname === "/slack") return handleSlackInteraction(req, env, ctx);
    return handleInstaboxWebhook(req, env, url, ctx);
  },

  /** Hourly cron: reconciles all configured accounts (max 5 in parallel).
   * @param {any} _event @param {Env} env @param {Ctx} ctx */
  async scheduled(_event, env, ctx) {
    const work = (async () => {
      if (!env.DB) return;
      const accountsData = await loadAccounts(env);
      const orgIds = Object.entries(accountsData.keys)
        .filter(([, key]) => Boolean(key))
        .map(([orgId]) => orgId);
      await mapWithConcurrency(orgIds, 5, (orgId) => reconcileOrg(env, orgId, accountsData));
    })();
    if (ctx?.waitUntil) ctx.waitUntil(work);
    else await work;
  },
};

export const __test = {
  encryptSecret,
  decryptSecret,
  isValidSignature,
  isValidSlackSignature,
  parseMap,
  parseList,
  loadAccounts,
  resetAccountsCache: () => { accountsCache = null; },
  authorize,
  buildView,
  statusBlocks,
  sshItem,
  renderContainer,
  renderClassic,
  resultView,
  resultViews,
  errorView,
  replyCards,
  separate,
  EVENT_CATALOG,
  accountLabel,
  menuAccounts,
  upsertMachineOnWebhook,
  syncMachineOnWebhook,
  liveMachineCount,
  reconcileOrg,
  mapWithConcurrency,
  getNotes,
  parseNoteCommand,
  resolveAccountByLabel,
  handleNoteCommand,
  handleMachinesCommand,
  buildNoteModal,
  buildNoteSavedView,
  listMachinesForModal,
  listDeletedOrgPurposes,
  openSlackModal,
  updateSlackModal,
  handleNoteModalSubmission,
  handleNoteModalMachineSelect,
  openNoteModalFromButton,
  refreshMachines,
  logAction,
  defaultSnapshotName,
  validateSnapshotName,
  formatSnapUsage,
  buildSnapStep1Modal,
  buildSnapSaveModal,
  buildSnapDeleteModal,
  buildSnapResultView,
  handleSnapStep1Submission,
  handleSnapSaveSubmission,
  handleSnapDeleteSubmission,
  validateMachineName,
  formatMachineUsage,
  listLiveOrgCounts,
  buildCreateStep1Modal,
  buildCreateSnapshotModal,
  buildCreateResultView,
  handleCreateStep1Submission,
  handleCreateSnapSubmission,
  redactSecrets,
  safeLog,
  safeError,
  accountPicker,
  pickedOrgs,
  buildCommandPanel,
  buildCommandPanelView,
  buildMenuBlocks,
  validateAccountLabelSyntax,
  validateApiKeyInput,
  validateWhsecInput,
  resolveOrgCandidates,
  buildAddModal,
  buildAddPickOrgModal,
  buildAddConfirmReplaceModal,
  buildAddWorkingView,
  buildAddResultView,
  handleAddModalSubmission,
  handleAddPickOrgSubmission,
  handleAddConfirmReplaceSubmission,
  buildDeleteModal,
  buildDeleteResultView,
  handleDeleteModalSubmission,
};


