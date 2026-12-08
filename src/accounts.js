// Account loading (D1 + env var fallback), sorting, label resolution, and authorization.

import { ACCOUNT_ORDER, ORG_ID, parseList, parseMap, safeError, safeLog } from "./config.js";
import { decryptSecret, importAesKey } from "./crypto.js";

/** @typedef {import("./config.js").Env} Env */
/** @typedef {import("./config.js").AccountsData} AccountsData */

const ACCOUNTS_CACHE_TTL_MS = 60_000;
/** @type {{ expiresAt: number, data: AccountsData } | null} */
let accountsCache = null;

/** Clears the in-memory accounts cache (used in tests and after /add). */
export function resetAccountsCache() {
  accountsCache = null;
}

/**
 * Fallback to legacy env vars (INSTABOX_KEYS, ORG_NAMES, WHSEC_LIST).
 * @param {Env} env @returns {AccountsData}
 */
export function fallbackAccounts(env) {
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
export async function loadAccounts(env) {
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

/** mapped -> label, unmapped -> the raw org id (so you can copy it into ORG_NAMES)
 * @param {Record<string, string>} orgNames @param {string|undefined} orgId */
export const accountLabel = (orgNames, orgId) => {
  const name = orgNames[orgId ?? ""];
  return name ? name.toUpperCase() : (orgId ?? "unknown org"); // unmapped: raw id, so it can be copied
};

/** accounts that have an API key, sorted by sort_order (then ACCOUNT_ORDER / label)
 * @param {AccountsData} accountsData @returns {{ orgId: string, label: string }[]} */
export function menuAccounts(accountsData) {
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

/**
 * Resolves a user-supplied account label or org_id against loaded accounts.
 * @param {AccountsData} accountsData @param {string} input
 * @returns {{ orgId: string | null, label: string | null, validLabels: string[] }}
 */
export function resolveAccountByLabel(accountsData, input) {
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

/** Who may act, and where. Returns an error text, or null when allowed.
 * @param {Env} env @param {string} userId @param {string} channelId @returns {string|null} */
export function authorize(env, userId, channelId) {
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
