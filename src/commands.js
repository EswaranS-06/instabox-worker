// Slack slash commands, alert-card button actions, and /menu control panel actions.

import { accountLabel, authorize, loadAccounts, menuAccounts, resolveAccountByLabel } from "./accounts.js";
import {
  ACTIONS,
  CARD_ACTIONS,
  MACHINE_ID,
  MAX_SNAPSHOT_LINES,
  MAX_TEXT,
  ORG_ID,
  PICK_ACTION_ID,
  SSH_ONE_DAY,
  SSH_ONE_HOUR,
  cut,
  esc,
  field,
  jsonResponse,
  mapWithConcurrency,
  safeCode,
  safeError,
  safeLog,
  whenText,
} from "./config.js";
import { isValidSlackSignature } from "./crypto.js";
import { listDeletedOrgPurposes, listLiveOrgCounts, listMachinesForModal, reconcileOrg } from "./db.js";
import { callInstabox, explainFailure, instabox, issueSshToken, snapshotSlug } from "./instabox.js";
import {
  ADD_CONFIRM_CALLBACK_ID,
  ADD_MODAL_CALLBACK_ID,
  ADD_PICK_ORG_CALLBACK_ID,
  ALL_ACCOUNTS_VALUE,
  CMD_ACCOUNTS_ACTION_ID,
  CMD_ACCOUNTS_BLOCK_ID,
  CMD_ACTION_BLOCK_ID,
  CMD_ACTION_SELECT_ID,
  CMD_MODAL_CALLBACK_ID,
  CMD_SNAP_ACTION_ID,
  CMD_SNAP_BLOCK_ID,
  CMD_STOP_CONFIRM_CALLBACK_ID,
  CMD_TTL_ACTION_ID,
  CMD_TTL_BLOCK_ID,
  CREATE_SNAP_CALLBACK_ID,
  CREATE_STEP1_CALLBACK_ID,
  DELETE_MODAL_CALLBACK_ID,
  NOTE_MODAL_CALLBACK_ID,
  SNAP_DELETE_CALLBACK_ID,
  SNAP_SAVE_CALLBACK_ID,
  SNAP_STEP1_CALLBACK_ID,
  buildAddModal,
  buildCommandModal,
  buildCommandResultModal,
  buildCommandWorkingView,
  buildCreateStep1Modal,
  buildDeleteModal,
  buildNoteModal,
  buildSnapStep1Modal,
  buildStopConfirmModal,
  handleAddConfirmReplaceSubmission,
  handleAddModalSubmission,
  handleAddPickOrgSubmission,
  handleCreateSnapSubmission,
  handleCreateStep1Submission,
  handleDeleteModalSubmission,
  handleNoteModalMachineSelect,
  handleNoteModalSubmission,
  handleSnapDeleteSubmission,
  handleSnapSaveSubmission,
  handleSnapStep1Submission,
  openNoteModalFromButton,
  parseViewMeta,
} from "./modals.js";
import {
  TTL_ACTION_ID,
  TTL_BLOCK_ID,
  deliverSsh,
  errorView,
  isSlackResponseUrl,
  noteBlock,
  openSlackModal,
  pickedOrgs,
  postContainersToSlack,
  renderContainer,
  renderContainers,
  replyCard,
  replyCards,
  replyToSlack,
  resultView,
  resultViews,
  sshItem,
  statusBlocks,
  updateSlackModal,
} from "./slack-ui.js";

/** @typedef {import("./config.js").Env} Env */
/** @typedef {import("./config.js").Ctx} Ctx */
/** @typedef {import("./config.js").AccountsData} AccountsData */
/** @typedef {import("./config.js").View} View */

// ---- 9a. buttons on alert cards (one machine, action chosen by the event) ----

/**
 * @param {Env} env @param {any} payload verified Slack interaction payload @param {string} base
 */
export async function runCardAction(env, payload, base) {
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
      const liveRows = await listMachinesForModal(env);
      /** @type {Record<string, any>} */
      const liveByOrg = {};
      for (const r of liveRows) {
        const o = String(r?.org_id ?? "");
        if (o && !(o in liveByOrg)) liveByOrg[o] = r;
      }
      const view = buildCommandModal({
        command: "/ssh",
        channelId,
        accounts: menuAccounts(accounts),
        liveByOrg,
        preselectedOrgIds: [orgId],
      });
      const opened = await openSlackModal(env, payload.trigger_id, view);
      if (!opened.ok) {
        return replyToSlack(responseUrl, "ephemeral", `Could not open SSH modal (${opened.error}).`, base);
      }
      return;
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


export const MENU_VERBS = /** @type {Record<string, string>} */ ({
  status: "Status",
  all: "Status",
  snaps: "Snapshots",
  snap: "Save snapshot",
  ssh1: "SSH 1h",
  ssh24: "SSH 24h",
});

/** @type {Record<string, number>} */
export const SSH_OPS = { ssh1: SSH_ONE_HOUR, ssh24: SSH_ONE_DAY };

/** icon (status icons already served by this Worker) per action
 * @type {Record<string, string>} */
export const ICON_FOR_ACTION = { start: "started", resume: "started", wake: "started", stop: "stopped", pause: "suspended", snap: "snapshot", status: "info", all: "info", snaps: "snapshot", ssh: "info" };

/**
 * Runs one menu action for one account. Never throws.
 * @param {Env} env @param {{ orgId: string, label: string }} account @param {string} key
 * @param {string} op @param {string} userId @param {string} triggerId
 * @returns {Promise<{ blocks: any[], ok: boolean }>}
 */
export async function menuJob(env, account, key, op, userId, triggerId) {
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
export async function runMenuAction(env, payload, requestedOp, base) {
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


/**
 * Reconciles tracked machines from InstaBox API for all configured accounts (max 5 in parallel)
 * and posts per-account status (machine, "no machine", or error).
 * @param {Env} env @param {AccountsData} accountsData @param {unknown} responseUrl @param {string} [base]
 */
export async function refreshMachines(env, accountsData, responseUrl, base = "") {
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


/**
 * Parses `/note <account label> <text>` (with optional `project=... | purpose` split at first ` | `).
 * Strips control chars and limits purpose to 300 chars.
 * @param {unknown} rawText
 * @returns {{ labelInput: string, project: string | null, purpose: string } | { error: string }}
 */
export function parseNoteCommand(rawText) {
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

/**
 * Handles `/note <account> <text>` slash command.
 * @param {URLSearchParams} form @param {Env} env @param {AccountsData} accountsData @param {string} [base]
 * @returns {Promise<{ response_type: string, text: string, blocks?: any[], views: View[] }>}
 */
export async function handleNoteCommand(form, env, accountsData, base = "") {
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
export async function handleMachinesCommand(env, accountsData, base = "") {
  /** @param {View | View[]} viewOrViews */
  const cards = (viewOrViews) => {
    const views = Array.isArray(viewOrViews) ? viewOrViews : [viewOrViews];
    const msg = renderContainers(views, base);
    return {
      response_type: "ephemeral",
      text: msg.text,
      blocks: msg.blocks,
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
  const cell = (text) => ({ type: "raw_text", text: cut(String(text || "-"), 200) });
  const headerRow = ["Account", "Machine", "State", "Purpose", "Last started"].map(cell);
  /** @type {any[][]} */
  const tableRows = [headerRow];
  for (const entry of entries) {
    if (entry.machines.length === 0) {
      tableRows.push([cell(entry.label), cell("no machine"), cell("-"), cell("-"), cell("-")]);
      continue;
    }
    for (const row of entry.machines) {
      const mName = String(row.name ?? row.machine_id ?? "unknown");
      const mState = String(row.state ?? "unknown");
      const purpose = String(row.purpose ?? "").trim() || "No purpose set";
      const startedText = row.last_started ? whenText(row.last_started) : "never";
      tableRows.push([cell(entry.label), cell(mName), cell(mState), cell(purpose), cell(startedText)]);
    }
  }
  const tableBlock = { type: "table", rows: tableRows.slice(0, 100) };
  const tableView = {
    ...resultView(
      "Tracked machines",
      `${entries.length} accounts · ${rows.length} live`,
      "info",
      [tableBlock],
      `Showing ${entries.length} accounts · ${rows.length} live machines`,
      "Tracked machines"
    ),
    body: [tableBlock],
    classicBody: sectionBlocks.slice(0, 9),
  };
  return cards(tableView);
}


export async function handleSlashCommand(form, env, ctx, base = "") {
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
    return jsonResponse({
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
  if (command === "/menu" || command === "/ssh" || command === "/mstatus" || command === "/start" || command === "/stop" || command === "/resume" || command === "/wake") {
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
    const view = buildCommandModal({ command, channelId, accounts, liveByOrg });
    const opened = await openSlackModal(env, form.get("trigger_id"), view);
    if (!opened.ok) {
      return await sendSlashCard("ephemeral", errorView(`Could not open ${command} modal (${opened.error}).`));
    }
    return new Response("");
  }
  return await sendSlashCard("ephemeral", errorView("Unknown command."));
}

/**
 * POST /slack  (Slack Request URL for interactivity and /menu).  Verify, acknowledge fast, work in the background.
 * @param {Request} req @param {Env} env @param {Ctx} ctx @returns {Promise<Response>}
 */
export async function handleSlackInteraction(req, env, ctx) {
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
    if (cb === CMD_MODAL_CALLBACK_ID) return await handleCommandModalSubmission(env, payload, base, ctx);
    if (cb === CMD_STOP_CONFIRM_CALLBACK_ID) return await handleStopConfirmSubmission(env, payload, base, ctx);
  }

  const actionId = String(payload?.actions?.[0]?.action_id ?? "");
  if (payload?.type === "block_actions") {
    if (payload?.view?.callback_id === NOTE_MODAL_CALLBACK_ID && actionId === "machine_id") {
      await handleNoteModalMachineSelect(env, payload);
    } else if (payload?.view?.callback_id === CMD_MODAL_CALLBACK_ID && actionId === CMD_ACTION_SELECT_ID) {
      const userId = String(payload.user?.id ?? "");
      const meta = parseViewMeta(payload);
      const channelId = String(meta.channelId ?? "");
      if (!authorize(env, userId, channelId)) {
        const accountsData = await loadAccounts(env);
        const liveRows = await listMachinesForModal(env);
        /** @type {Record<string, any>} */
        const liveByOrg = {};
        for (const r of liveRows) {
          const o = String(r?.org_id ?? "");
          if (o && !(o in liveByOrg)) liveByOrg[o] = r;
        }
        const selectedAction = String(payload.actions?.[0]?.selected_option?.value ?? "status");
        const view = buildCommandModal({
          command: String(meta.command ?? "/menu"),
          channelId,
          accounts: menuAccounts(accountsData),
          liveByOrg,
          selectedAction,
        });
        await updateSlackModal(env, payload.view.id, view);
      }
    } else if (actionId === "ib_note") await openNoteModalFromButton(env, payload, base);
    else if (actionId.startsWith("ib_") && actionId !== PICK_ACTION_ID) ctx.waitUntil(runCardAction(env, payload, base));
  }
  return new Response(""); // Slack needs a 200 within 3 seconds
}

/** @param {Env} env @param {any} payload @param {string} base @param {Ctx} ctx */
export async function handleCommandModalSubmission(env, payload, base, ctx) {
  const userId = String(payload?.user?.id ?? "");
  const meta = parseViewMeta(payload);
  const channelId = String(meta.channelId ?? "");
  const command = String(meta.command ?? "/menu");

  const denied = authorize(env, userId, channelId);
  if (denied) {
    return jsonResponse({ response_action: "errors", errors: { [CMD_ACCOUNTS_BLOCK_ID]: denied } });
  }

  const values = payload?.view?.state?.values ?? {};
  const selectedOptions = values?.[CMD_ACCOUNTS_BLOCK_ID]?.[CMD_ACCOUNTS_ACTION_ID]?.selected_options ?? [];
  if (!Array.isArray(selectedOptions) || selectedOptions.length === 0) {
    return jsonResponse({ response_action: "errors", errors: { [CMD_ACCOUNTS_BLOCK_ID]: "Select at least one account." } });
  }

  const accountsData = await loadAccounts(env);
  const allAccounts = menuAccounts(accountsData);
  const rawValues = selectedOptions.map((o) => String(o?.value ?? "")).filter(Boolean);
  const orgIds = rawValues.includes(ALL_ACCOUNTS_VALUE)
    ? allAccounts.map((a) => a.orgId)
    : rawValues.filter((id) => Boolean(accountsData.keys[id]));

  if (orgIds.length === 0) {
    return jsonResponse({ response_action: "errors", errors: { [CMD_ACCOUNTS_BLOCK_ID]: "No valid accounts selected." } });
  }

  const op = command === "/menu"
    ? String(values?.[CMD_ACTION_BLOCK_ID]?.[CMD_ACTION_SELECT_ID]?.selected_option?.value ?? "status")
    : (command === "/mstatus" ? "status" : command.slice(1));

  if (op === "stop") {
    const labels = orgIds.map((id) => accountLabel(accountsData.orgNames, id));
    return jsonResponse({
      response_action: "update",
      view: buildStopConfirmModal({ channelId, command, orgIds, labels }),
    });
  }

  const ttl = op === "ssh"
    ? Number(values?.[CMD_TTL_BLOCK_ID]?.[CMD_TTL_ACTION_ID]?.selected_option?.value ?? SSH_ONE_HOUR)
    : SSH_ONE_HOUR;
  const snapName = op === "snap"
    ? String(values?.[CMD_SNAP_BLOCK_ID]?.[CMD_SNAP_ACTION_ID]?.value ?? "").trim()
    : "";

  const work = executeCommandModalWork(env, {
    userId,
    viewId: String(payload?.view?.id ?? ""),
    command,
    op,
    orgIds,
    ttl,
    snapName,
    base,
  });
  if (ctx?.waitUntil) ctx.waitUntil(work);
  else await work;

  return jsonResponse({
    response_action: "update",
    view: buildCommandWorkingView(command === "/menu" ? "InstaBox Menu" : command.slice(1), `Running ${MENU_VERBS[op] ?? op} on ${orgIds.length} account(s)...`),
  });
}

/** @param {Env} env @param {any} payload @param {string} base @param {Ctx} ctx */
export async function handleStopConfirmSubmission(env, payload, base, ctx) {
  const userId = String(payload?.user?.id ?? "");
  const meta = parseViewMeta(payload);
  const channelId = String(meta.channelId ?? "");
  const orgIds = Array.isArray(meta.orgIds) ? meta.orgIds.map(String) : [];

  const denied = authorize(env, userId, channelId);
  if (denied) {
    return jsonResponse({ response_action: "update", view: buildCommandResultModal("Access Denied", [noteBlock(esc(denied))]) });
  }

  const work = executeCommandModalWork(env, {
    userId,
    viewId: String(payload?.view?.id ?? ""),
    command: "/stop",
    op: "stop",
    orgIds,
    ttl: SSH_ONE_HOUR,
    snapName: "",
    base,
  });
  if (ctx?.waitUntil) ctx.waitUntil(work);
  else await work;

  return jsonResponse({
    response_action: "update",
    view: buildCommandWorkingView("Stop Machines", `Stopping ${orgIds.length} account(s)...`),
  });
}

/** @param {Env} env @param {{ userId: string, viewId: string, command: string, op: string, orgIds: string[], ttl: number, snapName: string, base: string }} p */
export async function executeCommandModalWork(env, { userId, viewId, op, orgIds, ttl, base }) {
  const accountsData = await loadAccounts(env);
  const jobOp = op === "ssh" ? (ttl === SSH_ONE_DAY ? "ssh24" : "ssh1") : op;
  const triggerId = crypto.randomUUID();

  const results = await Promise.all(
    orgIds.map(async (orgId) => {
      const label = accountLabel(accountsData.orgNames, orgId);
      const key = accountsData.keys[orgId];
      if (!key) {
        return { ok: false, blocks: [noteBlock(`*${esc(label)}*: no API key stored.`)] };
      }
      return menuJob(env, { orgId, label }, key, jobOp, userId, triggerId);
    })
  );

  const allBlocks = results.flatMap((r) => r.blocks);
  const anyOk = results.some((r) => r.ok);

  if (op === "ssh") {
    // SSH commands: show ONLY inside the modal. Never post to channel or log them.
    await updateSlackModal(env, viewId, buildCommandResultModal("SSH Command", allBlocks.length ? allBlocks : [noteBlock("No SSH commands generated.")]));
    return;
  }

  if (!anyOk) {
    // Errors stay in the modal.
    await updateSlackModal(env, viewId, buildCommandResultModal("Error", allBlocks.length ? allBlocks : [noteBlock("Action failed.")]));
    return;
  }

  const verb = MENU_VERBS[jobOp] ?? CARD_ACTIONS[op]?.label ?? op;
  const labels = orgIds.map((id) => accountLabel(accountsData.orgNames, id));
  const card = resultView(
    `${verb} result`,
    labels.slice(0, 3).join(", ") + (labels.length > 3 ? ` +${labels.length - 3}` : ""),
    ICON_FOR_ACTION[op] ?? "info",
    [noteBlock(`<@${userId}> ran *${esc(verb)}* on ${orgIds.length} account(s).`), ...allBlocks],
    `requested by <@${userId}>`,
    `<@${userId}> ran ${verb}`
  );

  if (env.SLACK_URL) {
    await postContainersToSlack(env.SLACK_URL, card, base);
  }

  await updateSlackModal(env, viewId, buildCommandResultModal(`${verb} Done`, [noteBlock(`Posted result to channel for ${orgIds.length} account(s).`), ...allBlocks.slice(0, 10)]));
}

