// InstaBox webhook handler (signature check, D1 verification, Slack alert card) and /health endpoint.

import { loadAccounts } from "./accounts.js";
import { MACHINE_ID, ORG_ID, jsonResponse, parseList, safeError, safeLog } from "./config.js";
import { isValidSignature } from "./crypto.js";
import { reconcileOrg, syncMachineOnWebhook } from "./db.js";
import { buildView, postToSlack, renderClassic, renderContainer } from "./slack-ui.js";

/** @typedef {import("./config.js").Env} Env */
/** @typedef {import("./config.js").Ctx} Ctx */

/** InstaBox webhook -> Slack alert card
 * @param {Request} req @param {Env} env @param {URL} url @param {Ctx} ctx @returns {Promise<Response>} */
export async function handleInstaboxWebhook(req, env, url, ctx) {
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
export async function handleHealth(env) {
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
  return jsonResponse({ ok: missing.length === 0, missing, optionalMissing, accounts: count });
}
