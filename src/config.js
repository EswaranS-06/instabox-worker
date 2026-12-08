// Shared types, constants, and pure text/config helpers.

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
 * @property {boolean} [isError]    error/failure card that opens expanded
 * @property {boolean} [defaultCollapsed] override default_collapsed state
 * @property {any[]} body         child blocks shown when expanded (incl. buttons)
 * @property {any[]} [classicBody] fallback body for classic blocks (e.g. /machines table)
 * @property {any} footer         context block with the ids
 * @property {string} fallback    plain text for notifications
 */

export const MAX_TITLE = 150;      // Slack limit: container title / subtitle
export const MAX_TEXT = 3000;      // Slack limit: section text
export const MAX_CARD_CHILDREN = 9; // container allows 10 child blocks, one is the footer
export const FOOTER_LABEL_WIDTH = 8;
export const DEFAULT_API_URL = "https://api.instabox.sh";

export const MENU_BLOCK_ID = "ib_menu";
export const PICK_ACTION_ID = "ib_pick";

/** @type {Record<string, EventMeta>} */
export const EVENT_CATALOG = {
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
export const FAILURE_EVENTS = new Set(["sandbox.error", "snapshot.failed"]);

/** @type {Record<string, string>} */
export const REASONS = {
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
export const ACTIONS = {
  start:  { path: "start",   label: "Start",  style: "primary" },
  stop:   { path: "stop",    label: "Stop",   style: "danger", confirm: "The machine shuts down. Memory and running processes are lost; files stay." },
  pause:  { path: "suspend", label: "Pause" },
  resume: { path: "resume",  label: "Resume", style: "primary" },
  wake:   { path: "wake",    label: "Wake",   style: "primary" },
};

/** card buttons: the machine actions plus the SSH and Note shortcuts (not machine endpoints)
 * @type {Record<string, { path?: string, label: string, style?: string, confirm?: string }>} */
export const CARD_ACTIONS = { ...ACTIONS, ssh: { label: "SSH 1h" }, note: { label: "Note" } };

/** order of the machine names in the pickers (others follow in INSTABOX_KEYS order) */
export const ACCOUNT_ORDER = ["E02", "E06", "E20", "E27", "E38", "FIN", "VPN", "S555"];

export const MACHINE_ID = /^m_[a-z0-9]+$/;
export const ORG_ID = /^org_[a-z0-9]+$/;
export const SSH_ONE_HOUR = 3600;
export const SSH_ONE_DAY = 86400;
export const MAX_SNAP_NAME_LEN = 128;
export const SNAPSHOT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const MACHINE_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const ACCOUNT_LABEL_RE = /^[A-Za-z0-9 _-]{1,30}$/;
export const API_KEY_RE = /^ibk_[A-Za-z0-9_-]+$/;
export const WHSEC_RE = /^whsec_[A-Za-z0-9+/=_-]+$/;
export const MAX_SECRET_INPUT_LEN = 200;
export const MAX_SNAPSHOT_LINES = 10;
export const API_MODAL_TIMEOUT_MS = 2500;
export const MAX_MACHINE_NAME_LEN = 63;
export const MAX_ACCOUNT_LABEL_LEN = 30;
export const WEBHOOK_EVENTS = [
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

/** @param {unknown} v */
export const stripControlSingle = (v) => String(v ?? "").replace(/[\x00-\x1F\x7F]/g, "").trim();

/** @param {unknown} value */
export const asText = (value) => (typeof value === "string" ? value : JSON.stringify(value));

export const STOP_CONFIRM = {
  title: { type: "plain_text", text: "Stop the selected machines?" },
  text: { type: "mrkdwn", text: "Each machine shuts down. Memory and running processes are lost; files stay." },
  confirm: { type: "plain_text", text: "Stop" },
  deny: { type: "plain_text", text: "Cancel" },
};

/**
 * Redacts InstaBox API keys and webhook secrets from log strings.
 * @param {unknown} value @returns {string}
 */
export function redactSecrets(value) {
  return String(value ?? "")
    .replace(/ibk_[A-Za-z0-9_-]+/g, "ibk_[REDACTED]")
    .replace(/whsec_[A-Za-z0-9+/=_-]+/g, "whsec_[REDACTED]");
}

/** @param {...unknown} args */
export const safeLog = (...args) => console.log(...args.map(redactSecrets));

/** @param {...unknown} args */
export const safeError = (...args) => console.error(...args.map(redactSecrets));

/** escape Slack mrkdwn control characters @param {unknown} s */
export const esc = (s) => String(s ?? "-").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/**
 * safe to put inside inline code or code blocks (no stray backticks)
 * @param {unknown} s
 */
export const safeCode = (s) => esc(s).replace(/`/g, "'");

/** @param {string} s @param {number} n */
export const cut = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

/** @param {string} label @param {string} value */
export const field = (label, value) => ({ type: "mrkdwn", text: `*${label}*\n${value}` });

/** Slack renders this in the reader's own timezone @param {string|undefined} iso */
export function whenText(iso) {
  const ms = iso ? new Date(iso).getTime() : Date.now();
  const unix = Math.floor((Number.isNaN(ms) ? Date.now() : ms) / 1000);
  return `<!date^${unix}^{date_short_pretty} at {time_secs}|${esc(iso ?? "now")}>`;
}

/**
 * Reads a "map" setting. Accepts a JSON object (already parsed or as text)
 * or the comma form "key=value,key2=value2".
 * @param {unknown} value @returns {Record<string, string>}
 */
export function parseMap(value) {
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
export function parseList(value) {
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

/**
 * Runs `fn` over `items` with at most `limit` concurrent invocations, preserving input order.
 * @template T, R
 * @param {T[]} items @param {number} limit @param {(item: T, index: number) => Promise<R>} fn
 * @returns {Promise<R[]>}
 */
export async function mapWithConcurrency(items, limit, fn) {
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
 * Returns a JSON Response.
 * @param {any} body @param {number} [status] @returns {Response}
 */
export const jsonResponse = (body, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
