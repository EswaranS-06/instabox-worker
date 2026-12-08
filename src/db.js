// D1 database queries, upserts, reconciliation, and audit logging.

import { loadAccounts, resetAccountsCache } from "./accounts.js";
import { safeError } from "./config.js";
import { instabox } from "./instabox.js";

/** @typedef {import("./config.js").Env} Env */
/** @typedef {import("./config.js").AccountsData} AccountsData */

/**
 * Upserts a machine row on sandbox.* webhooks (first_seen on insert only, last_started on sandbox.started).
 * Applies only if the row is not state='deleted' and the event is not older than last_event_at.
 * Never throws so it cannot block Slack delivery.
 * @param {Env} env
 * @param {{ machineId: string, orgId: string, name: string | null, state?: string | null, isStarted?: boolean, isDeleted?: boolean, now: string }} info
 * @returns {Promise<{ ok: boolean, changes: number }>}
 */
export async function upsertMachineOnWebhook(env, { machineId, orgId, name, state = null, isStarted = false, isDeleted = false, now }) {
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
export async function syncMachineOnWebhook(env, info) {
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
export async function liveMachineCount(env, orgId) {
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
export async function reconcileOrg(env, orgId, accountsData = null) {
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
export async function getNotes(env, ids) {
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

/**
 * Lists up to 200 live (non-deleted) machines from D1 for the /note modal dropdown.
 * @param {Env} env @returns {Promise<any[]>}
 */
export async function listMachinesForModal(env) {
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
export async function listDeletedOrgPurposes(env) {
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
 * Writes an audit entry to actions_log (never throws, never stores secrets).
 * @param {Env} env
 * @param {{ userId: string, action: string, orgId?: string | null, machineId?: string | null, target?: string | null, ok: boolean, detail?: string | null }} entry
 */
export async function logAction(env, { userId, action, orgId = null, machineId = null, target = null, ok, detail = null }) {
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
 * Returns live (non-deleted) machine counts per org_id from D1.
 * @param {Env} env @returns {Promise<Record<string, number>>}
 */
export async function listLiveOrgCounts(env) {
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
 * Upserts a newly created machine into D1 (never revives state='deleted').
 * @param {Env} env
 * @param {{ machineId: string, orgId: string, name: string, userId: string }} info
 */
export async function upsertCreatedMachine(env, { machineId, orgId, name, userId }) {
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
 * Loads existing org_id -> label and lower(label) -> org_id mappings (env + D1).
 * @param {Env} env @returns {Promise<{ orgLabels: Record<string, string>, labelToOrg: Record<string, string> }>}
 */
export async function loadAccountRegistry(env) {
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
export async function upsertAccount(env, { orgId, label, apiKeyEnc, whsecEnc }) {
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
  resetAccountsCache();
}

/**
 * Marks a machine as permanently deleted in D1 (state='deleted', deleted_at=now).
 * @param {Env} env @param {{ machineId?: string | null, orgId?: string | null }} target
 */
export async function markMachineDeletedInDb(env, { machineId = null, orgId = null }) {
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
