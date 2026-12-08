// InstaBox API client, error explanations, quota checks, and input validation helpers.

import {
  ACCOUNT_LABEL_RE,
  ACTIONS,
  API_KEY_RE,
  DEFAULT_API_URL,
  MACHINE_NAME_RE,
  MAX_SECRET_INPUT_LEN,
  MAX_SNAP_NAME_LEN,
  ORG_ID,
  SNAPSHOT_NAME_RE,
  WHSEC_RE,
  stripControlSingle,
} from "./config.js";

/** @typedef {import("./config.js").Env} Env */

/**
 * One InstaBox API call.
 * @param {Env} env @param {string} key @param {string} method @param {string} path
 * @param {{ body?: unknown, idem?: string, confirmDelete?: string, timeoutMs?: number }} [opts]
 */
export async function instabox(env, key, method, path, opts = {}) {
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
export const callInstabox = (env, key, machineId, action, idempotencyKey) =>
  instabox(env, key, "POST", `/v1/machines/${machineId}/${ACTIONS[action].path}`, { body: {}, idem: idempotencyKey });

/** @param {Env} env @param {string} key @param {string} machineId @param {string} userId @param {number} ttlSeconds */
export const issueSshToken = (env, key, machineId, userId, ttlSeconds) =>
  instabox(env, key, "POST", `/v1/machines/${machineId}/ssh-tokens`, { body: { name: `slack-${userId}`.slice(0, 100), ttlSeconds } });

/** Plain-words explanation of an InstaBox error.
 * @param {string} verb @param {string} account @param {number} status @param {any} data @param {string|null} retryAfter @param {string|null} [neededScope] */
export function explainFailure(verb, account, status, data, retryAfter, neededScope = null) {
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

/** @param {number} minutes */
export function durationText(minutes) {
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return h > 0 ? `${h}h ${m}m` : `${m}m`;
}

/** @param {string} label @returns {string} */
export function snapshotSlug(label) {
  const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return (slug || "box").slice(0, 30);
}

/**
 * Generates a default snapshot name like `E27-20261208-0530` (valid under InstaBox naming rules).
 * @param {string} label @param {Date} [date] @returns {string}
 */
export function defaultSnapshotName(label, date = new Date()) {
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
export function validateSnapshotName(raw) {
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
export function formatSnapUsage(usage) {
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
 * Validates a machine name against InstaBox API rules (1-63 chars [a-z0-9-], starts with letter/digit).
 * @param {unknown} raw @returns {string | null}
 */
export function validateMachineName(raw) {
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
export function formatMachineUsage(usage) {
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
export function checkMachineCreateQuota(machinesRes, usageRes, account) {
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
 * Validates account label syntax (1-30 chars [A-Za-z0-9 _-]).
 * @param {unknown} raw @returns {string | null}
 */
export function validateAccountLabelSyntax(raw) {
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
export function validateApiKeyInput(raw) {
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
export function validateWhsecInput(raw) {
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
export function resolveOrgCandidates(meData, orgsData, usageData) {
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
export function formatAddUsageSummary(usage) {
  if (!usage || typeof usage !== "object") return "machines ?/1, snapshots ?/5";
  const m = formatMachineUsage(usage);
  const s = formatSnapUsage(usage);
  const mPart = m.unlimited ? `${m.used} (unlimited)` : (m.used === null ? "?/1" : `${m.used}/${m.max}`);
  const sPart = s.unlimited ? `${s.used} (unlimited)` : (s.used === null ? "?/5" : `${s.used}/${s.max}`);
  return `machines ${mPart}, snapshots ${sPart}`;
}
