// Slack modal builders and view_submission / interactive modal handlers.

import { accountLabel, authorize, loadAccounts, menuAccounts, resetAccountsCache } from "./accounts.js";
import {
  ACCOUNT_ORDER,
  API_MODAL_TIMEOUT_MS,
  MACHINE_ID,
  MAX_ACCOUNT_LABEL_LEN,
  MAX_MACHINE_NAME_LEN,
  MAX_SECRET_INPUT_LEN,
  MAX_SNAP_NAME_LEN,
  MAX_TEXT,
  MAX_TITLE,
  ORG_ID,
  WEBHOOK_EVENTS,
  cut,
  esc,
  jsonResponse,
  safeCode,
  safeError,
  safeLog,
  stripControlSingle,
} from "./config.js";
import { decryptSecret, encryptSecret } from "./crypto.js";
import {
  listDeletedOrgPurposes,
  listLiveOrgCounts,
  listMachinesForModal,
  loadAccountRegistry,
  logAction,
  markMachineDeletedInDb,
  reconcileOrg,
  upsertAccount,
  upsertCreatedMachine,
} from "./db.js";
import {
  checkMachineCreateQuota,
  defaultSnapshotName,
  explainFailure,
  formatAddUsageSummary,
  formatMachineUsage,
  formatSnapUsage,
  instabox,
  resolveOrgCandidates,
  validateAccountLabelSyntax,
  validateApiKeyInput,
  validateMachineName,
  validateSnapshotName,
  validateWhsecInput,
} from "./instabox.js";
import { openSlackModal, replyToSlack, updateSlackModal } from "./slack-ui.js";

/** @typedef {import("./config.js").Env} Env */
/** @typedef {import("./config.js").Ctx} Ctx */

export const NOTE_MODAL_CALLBACK_ID = "ib_note_modal";
export const NOTE_BLOCK_MACHINE = "ib_note_machine";
export const NOTE_BLOCK_PROJECT = "ib_note_project";
export const NOTE_BLOCK_PURPOSE = "ib_note_purpose";
export const NOTE_BLOCK_NOTES = "ib_note_notes";
export const MAX_MODAL_OPTIONS = 100;
export const MAX_OPTION_TEXT = 75;
export const MAX_PROJECT_LEN = 60;
export const MAX_PURPOSE_LEN = 300;
export const MAX_NOTES_LEN = 1000;
export const MAX_PRIVATE_METADATA = 3000;

/** @param {unknown} v */

/** @param {unknown} v */
export const stripControlMulti = (v) => String(v ?? "").replace(/[\x00-\x09\x0B-\x1F\x7F]/g, "").trim();

/**
 * Builds the Slack modal view for editing a machine note.
 * Pure function for easy testing.
 * @param {{ channelId: string, machineId?: string | null, machines: any[], orgNames: Record<string, string>, deletedPurposes?: Record<string, string> }} opts
 */
export function buildNoteModal({ channelId, machineId = null, machines, orgNames, deletedPurposes = {} }) {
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
export function buildNoteSavedView({ account, machineName, project, purpose }) {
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

/**
 * Handles `view_submission` for `ib_note_modal`.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
export async function handleNoteModalSubmission(env, payload) {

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
    return jsonResponse({ response_action: "errors", errors: { [NOTE_BLOCK_PURPOSE]: denied } });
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
    return jsonResponse({ response_action: "errors", errors });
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
    return jsonResponse({ response_action: "errors", errors });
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
    return jsonResponse({ response_action: "errors", errors: { [NOTE_BLOCK_PURPOSE]: "Failed to save note to D1." } });
  }

  const account = accountLabel(accounts.orgNames, orgId);
  const machineName = String(row.name ?? machineId);
  return jsonResponse({
    response_action: "update",
    view: buildNoteSavedView({ account, machineName, project: project || null, purpose }),
  });
}

/**
 * Opens the note modal from a card's "Note" button click.
 * @param {Env} env @param {any} payload @param {string} [base]
 */
export async function openNoteModalFromButton(env, payload, base = "") {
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
export async function handleNoteModalMachineSelect(env, payload) {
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

export const SNAP_STEP1_CALLBACK_ID = "ib_snap_step1";
export const SNAP_SAVE_CALLBACK_ID = "ib_snap_save";
export const SNAP_DELETE_CALLBACK_ID = "ib_snap_delete";
export const SNAP_BLOCK_ACCOUNT = "ib_snap_account";
export const SNAP_BLOCK_ACTION = "ib_snap_action";
export const SNAP_BLOCK_NAME = "ib_snap_name";
export const SNAP_BLOCK_DESC = "ib_snap_desc";
export const SNAP_BLOCK_PICK = "ib_snap_pick";
export const SNAP_BLOCK_CONFIRM = "ib_snap_confirm";
export const MAX_SNAP_DESC_LEN = 300;

/**
 * Parses `private_metadata` JSON safely.
 * @param {any} payload @returns {Record<string, any>}
 */
export function parseViewMeta(payload) {
  try {
    const parsed = JSON.parse(String(payload?.view?.private_metadata ?? "{}"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

/**
 * Pure builder for /snap Modal 1 (account dropdown + Save/Delete radio).
 * @param {{ channelId: string, accounts: { orgId: string, label: string }[] }} opts
 */
export function buildSnapStep1Modal({ channelId, accounts }) {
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
export function buildSnapSaveModal({ channelId, orgId, account, machineId, machineName, machineState = "", usage = null, defaultName }) {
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
export function buildSnapDeleteModal({ channelId, orgId, account, snapshots, usage = null }) {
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
export function buildSnapResultView({ title, account, targetName, message }) {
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
export async function handleSnapStep1Submission(env, payload) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: denied } });

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[SNAP_BLOCK_ACCOUNT]?.org_id?.selected_option?.value ?? "").trim();
  const action = String(values?.[SNAP_BLOCK_ACTION]?.action?.selected_option?.value ?? "").trim();

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "Unknown account or missing API key." } });
  }
  if (action !== "save" && action !== "delete") {
    return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACTION]: "Choose Save or Delete." } });
  }

  try {
    if (action === "save") {
      const [machinesRes, usageRes] = await Promise.all([
        instabox(env, key, "GET", "/v1/machines?limit=20", { timeoutMs: API_MODAL_TIMEOUT_MS }),
        instabox(env, key, "GET", "/v1/usage", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      ]);

      if (machinesRes.timedOut) {
        return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "InstaBox timed out checking machines. Try again." } });
      }
      if (!machinesRes.ok) {
        const scope = machinesRes.status === 403 ? "machines:read" : null;
        return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: explainFailure("List machines", account, machinesRes.status, machinesRes.data, machinesRes.retryAfter, scope) } });
      }
      if (usageRes.status === 401 || usageRes.status === 403) {
        const scope = usageRes.status === 403 ? "images:read" : null;
        return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: explainFailure("Read usage", account, usageRes.status, usageRes.data, usageRes.retryAfter, scope) } });
      }

      const usage = usageRes.ok ? usageRes.data : null;
      const usageInfo = formatSnapUsage(usage);
      if (usageInfo.atLimit) {
        return jsonResponse({
          response_action: "errors",
          errors: {
            [SNAP_BLOCK_ACTION]: `Snapshot limit reached (${usageInfo.text}). Choose Delete snapshot to free a slot first.`,
          },
        });
      }

      const machines = Array.isArray(machinesRes.data?.machines) ? machinesRes.data.machines : [];
      if (machines.length === 0) {
        return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: `No live machine in ${account}. Create one first.` } });
      }
      if (machines.length > 1) {
        return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: `Multiple machines in ${account} (${machines.length}); expected one.` } });
      }
      const machine = machines[0];
      if (!MACHINE_ID.test(String(machine?.id ?? ""))) {
        return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: `Unexpected machine id on ${account}.` } });
      }

      return jsonResponse({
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
      return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "InstaBox timed out listing snapshots. Try again." } });
    }
    if (!snapsRes.ok) {
      const scope = snapsRes.status === 403 ? "images:read" : null;
      return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: explainFailure("List snapshots", account, snapsRes.status, snapsRes.data, snapsRes.retryAfter, scope) } });
    }

    const allSnaps = Array.isArray(snapsRes.data?.snapshots) ? snapsRes.data.snapshots : [];
    const snapshots = allSnaps.filter((s) => !s?.orgId || s.orgId === orgId);
    if (snapshots.length === 0) {
      return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACTION]: `No snapshots found on ${account}.` } });
    }

    return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_ACCOUNT]: "Could not reach InstaBox." } });
  }
}

/**
 * Handles /snap Step 2 Save submission -> POST /v1/machines/{id}/snapshots.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
export async function handleSnapSaveSubmission(env, payload) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: denied } });

  const orgId = String(meta?.org_id ?? "");
  const machineId = String(meta?.machine_id ?? "");
  const values = payload?.view?.state?.values ?? {};
  const name = stripControlSingle(values?.[SNAP_BLOCK_NAME]?.name?.value ?? "");
  const description = stripControlSingle(values?.[SNAP_BLOCK_DESC]?.description?.value ?? "");

  const nameErr = validateSnapshotName(name);
  if (nameErr) return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: nameErr } });

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !MACHINE_ID.test(machineId) || !key) {
    return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: "Invalid account or machine context." } });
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
      return jsonResponse({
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
      return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: errMsg } });
    }

    const snapStatus = String(res.data?.status ?? (res.status === 201 ? "ready" : "pending"));
    const isSyncDone = res.status === 201 || snapStatus === "ready";
    const msg = isSyncDone
      ? "Snapshot saved (201 done — status: ready). Watch the channel for the snapshot.created card."
      : "Snapshot saving in background (202 pending). Watch the channel for the snapshot.created card.";

    await logAction(env, { userId, action: "snapshot.save", orgId, machineId, target: name, ok: true, detail: `${res.status} ${snapStatus}` });
    return jsonResponse({
      response_action: "update",
      view: buildSnapResultView({ title: "Save snapshot", account, targetName: name, message: msg }),
    });
  } catch (err) {
    safeError("snap save error:", String(err));
    await logAction(env, { userId, action: "snapshot.save", orgId, machineId, target: name, ok: false, detail: "network_error" });
    return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_NAME]: `Save snapshot on ${account} failed: could not reach InstaBox.` } });
  }
}

/**
 * Handles /snap Step 2 Delete submission -> verifies name via GET, sends DELETE with X-Confirm-Delete.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
export async function handleSnapDeleteSubmission(env, payload) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: denied } });

  const orgId = String(meta?.org_id ?? "");
  const values = payload?.view?.state?.values ?? {};
  const snapshotId = String(values?.[SNAP_BLOCK_PICK]?.snapshot_id?.selected_option?.value ?? "").trim();
  const typedName = stripControlSingle(values?.[SNAP_BLOCK_CONFIRM]?.confirm_name?.value ?? "");

  if (!snapshotId) return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_PICK]: "Select a snapshot." } });
  if (!typedName) return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: "Type the exact snapshot name to confirm." } });

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_PICK]: "Invalid account context." } });
  }

  const deadline = Date.now() + API_MODAL_TIMEOUT_MS;
  const remaining = () => Math.max(400, deadline - Date.now());

  try {
    const getRes = await instabox(env, key, "GET", `/v1/snapshots/${encodeURIComponent(snapshotId)}`, { timeoutMs: remaining() });
    if (getRes.timedOut) {
      return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: "InstaBox timed out verifying snapshot. Try again." } });
    }
    if (!getRes.ok) {
      const code = String(getRes.data?.code ?? getRes.data?.error?.code ?? "");
      await logAction(env, { userId, action: "snapshot.delete", orgId, target: typedName, ok: false, detail: `verify ${getRes.status} ${code}`.trim() });
      const scope = getRes.status === 403 ? "images:read" : null;
      return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_PICK]: explainFailure("Verify snapshot", account, getRes.status, getRes.data, getRes.retryAfter, scope) } });
    }

    const exactName = String(getRes.data?.name ?? "");
    if (!exactName || typedName !== exactName) {
      return jsonResponse({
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
      return jsonResponse({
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
      return jsonResponse({
        response_action: "errors",
        errors: { [SNAP_BLOCK_CONFIRM]: explainFailure("Delete snapshot", account, delRes.status, delRes.data, delRes.retryAfter, scope) },
      });
    }

    await logAction(env, { userId, action: "snapshot.delete", orgId, target: exactName, ok: true, detail: `${delRes.status}` });
    return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [SNAP_BLOCK_CONFIRM]: `Delete snapshot on ${account} failed: could not reach InstaBox.` } });
  }
}


export const CREATE_STEP1_CALLBACK_ID = "ib_create_step1";
export const CREATE_SNAP_CALLBACK_ID = "ib_create_snap";
export const CREATE_BLOCK_ACCOUNT = "ib_create_account";
export const CREATE_BLOCK_NAME = "ib_create_name";
export const CREATE_BLOCK_SOURCE = "ib_create_source";
export const CREATE_BLOCK_SNAPSHOT = "ib_create_snapshot";

/**
 * Pure builder for /create Modal 1. Lists all accounts with a key, tagging busy ones "has machine".
 * @param {{ channelId: string, accounts?: { orgId: string, label: string }[], freeAccounts?: { orgId: string, label: string }[], liveCounts?: Record<string, number> }} opts
 */
export function buildCreateStep1Modal({ channelId, accounts, freeAccounts, liveCounts = {} }) {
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
export function buildCreateSnapshotModal({ channelId, orgId, account, name, snapshots, usage = null }) {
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
export function buildCreateResultView({ account, machineName, machineId = "", message }) {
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

/**
 * Shared create execution: re-checks API machine list & usage quota in parallel,
 * calls POST /v1/machines without size/disk, upserts returned machine_id, and logs.
 * @param {Env} env
 * @param {{ userId: string, viewId: string, orgId: string, account: string, key: string, name: string, snapshotId?: string | null, errorBlockId: string }} opts
 * @returns {Promise<Response>}
 */
export async function executeCreateMachine(env, { userId, viewId, orgId, account, key, name, snapshotId = null, errorBlockId }) {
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
      return jsonResponse({ response_action: "errors", errors: { [errorBlockId]: quota.error } });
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
      return jsonResponse({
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
      return jsonResponse({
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

    return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [errorBlockId]: `Create machine on ${account} failed: could not reach InstaBox.` } });
  }
}

/**
 * Handles /create Modal 1 submission.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
export async function handleCreateStep1Submission(env, payload) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_ACCOUNT]: denied } });

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[CREATE_BLOCK_ACCOUNT]?.org_id?.selected_option?.value ?? "").trim();
  const name = stripControlSingle(values?.[CREATE_BLOCK_NAME]?.name?.value ?? "");
  const source = String(values?.[CREATE_BLOCK_SOURCE]?.source?.selected_option?.value ?? "").trim();

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_ACCOUNT]: "Unknown account or missing API key." } });
  }

  const nameErr = validateMachineName(name);
  if (nameErr) return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_NAME]: nameErr } });

  if (source !== "template" && source !== "snapshot") {
    return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: "Choose Template default or From snapshot." } });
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
      return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_ACCOUNT]: quota.error } });
    }
    if (snapsRes.timedOut) {
      return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: "InstaBox timed out listing snapshots. Try again." } });
    }
    if (!snapsRes.ok) {
      const scope = snapsRes.status === 403 ? "images:read" : null;
      return jsonResponse({
        response_action: "errors",
        errors: { [CREATE_BLOCK_SOURCE]: explainFailure("List snapshots", account, snapsRes.status, snapsRes.data, snapsRes.retryAfter, scope) },
      });
    }

    const allSnaps = Array.isArray(snapsRes.data?.snapshots) ? snapsRes.data.snapshots : [];
    const snapshots = allSnaps.filter((s) => !s?.orgId || s.orgId === orgId);
    if (snapshots.length === 0) {
      return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: `No snapshots found on ${account}. Choose Template default or create one with /snap.` } });
    }

    return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_SOURCE]: "Could not reach InstaBox." } });
  }
}

/**
 * Handles /create Step 2 (From snapshot) submission.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
export async function handleCreateSnapSubmission(env, payload) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_SNAPSHOT]: denied } });

  const orgId = String(meta?.org_id ?? "");
  const name = String(meta?.name ?? "");
  const values = payload?.view?.state?.values ?? {};
  const snapshotId = String(values?.[CREATE_BLOCK_SNAPSHOT]?.snapshot_id?.selected_option?.value ?? "").trim();

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key || validateMachineName(name)) {
    return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_SNAPSHOT]: "Invalid account or machine name context." } });
  }
  if (!snapshotId) {
    return jsonResponse({ response_action: "errors", errors: { [CREATE_BLOCK_SNAPSHOT]: "Select a snapshot." } });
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


export const ADD_MODAL_CALLBACK_ID = "ib_add_modal";
export const ADD_PICK_ORG_CALLBACK_ID = "ib_add_pick_org";
export const ADD_CONFIRM_CALLBACK_ID = "ib_add_confirm";
export const ADD_BLOCK_LABEL = "ib_add_label";
export const ADD_BLOCK_KEY = "ib_add_key";
export const ADD_BLOCK_WHSEC = "ib_add_whsec";
export const ADD_BLOCK_CREATE_WH = "ib_add_create_wh";
export const ADD_BLOCK_ORG = "ib_add_org";

/**
 * Pure builder for /add Modal 1. private_metadata carries channel_id only.
 * @param {{ channelId: string }} opts
 */
export function buildAddModal({ channelId }) {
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
export function buildAddPickOrgModal({ channelId, label, candidates, keyEnc, whsecEnc, createWebhook, usageSummary, webhooksEnabled = true }) {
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
export function buildAddConfirmReplaceModal({ channelId, orgId, existingLabel, nextLabel, keyEnc, whsecEnc, createWebhook, usageSummary, webhooksEnabled = true }) {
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
export function buildAddWorkingView({ label, orgId, isRotation }) {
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
export function buildAddResultView({ label, orgId, isRotation, usageSummary, webhookStatus, testResult, liveMachines, manualSteps = "" }) {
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
 * Background /add setup: creates & tests webhook if requested, reconciles machines,
 * logs to actions_log (no secrets), and updates the Slack modal by view_id.
 * @param {Env} env
 * @param {{ userId: string, viewId: string, orgId: string, label: string, apiKey: string, hasManualWhsec: boolean, createWebhook: boolean, webhooksEnabled: boolean, isRotation: boolean, initialUsageSummary: string, webhookBase: string }} opts
 */
export async function completeAddAccountBackground(env, {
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
            resetAccountsCache();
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
export async function saveAddAccountAndStartBg(env, {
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

  return jsonResponse({
    response_action: "update",
    view: buildAddWorkingView({ label, orgId, isRotation }),
  });
}

/**
 * Handles /add Modal 1 submission (ib_add_modal).
 * @param {Env} env @param {any} payload @param {string} webhookBase @param {Ctx} [ctx]
 * @returns {Promise<Response>}
 */
export async function handleAddModalSubmission(env, payload, webhookBase = "https://worker.example", ctx) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: denied } });

  if (!String(env.ENCRYPTION_KEY ?? "").trim()) {
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "ENCRYPTION_KEY is not configured." } });
  }
  if (!env.DB) {
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "Database (DB) is not configured." } });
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
  if (Object.keys(errors).length > 0) return jsonResponse({ response_action: "errors", errors });

  try {
    const [meRes, orgsRes, usageRes] = await Promise.all([
      instabox(env, apiKey, "GET", "/v1/me", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      instabox(env, apiKey, "GET", "/v1/orgs", { timeoutMs: API_MODAL_TIMEOUT_MS }),
      instabox(env, apiKey, "GET", "/v1/usage", { timeoutMs: API_MODAL_TIMEOUT_MS }),
    ]);

    if (meRes.timedOut || orgsRes.timedOut || usageRes.timedOut) {
      return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "InstaBox timed out verifying this API key. Try again." } });
    }
    if (!meRes.ok) {
      return jsonResponse({
        response_action: "errors",
        errors: { [ADD_BLOCK_KEY]: explainFailure("Verify key (/v1/me)", label, meRes.status, meRes.data, meRes.retryAfter) },
      });
    }
    if (!orgsRes.ok) {
      return jsonResponse({
        response_action: "errors",
        errors: { [ADD_BLOCK_KEY]: explainFailure("List orgs (/v1/orgs)", label, orgsRes.status, orgsRes.data, orgsRes.retryAfter) },
      });
    }
    if (!usageRes.ok) {
      const scope = usageRes.status === 403 ? "machines:read or images:read" : null;
      return jsonResponse({
        response_action: "errors",
        errors: { [ADD_BLOCK_KEY]: explainFailure("Read usage (/v1/usage)", label, usageRes.status, usageRes.data, usageRes.retryAfter, scope) },
      });
    }

    const candidates = resolveOrgCandidates(meRes.data, orgsRes.data, usageRes.data);
    if (candidates.length === 0) {
      return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "Could not determine an organization ID for this API key." } });
    }

    const usageSummary = formatAddUsageSummary(usageRes.data);
    const webhooksEnabled = meRes.data?.webhooksEnabled !== false;
    const keyEnc = await encryptSecret(apiKey, String(env.ENCRYPTION_KEY));
    const whsecEnc = whsec ? await encryptSecret(whsec, String(env.ENCRYPTION_KEY)) : null;

    if (candidates.length > 1) {
      return jsonResponse({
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
      return jsonResponse({
        response_action: "errors",
        errors: { [ADD_BLOCK_LABEL]: `Label "${label}" is already used by ${clashOrg}. Choose a unique label.` },
      });
    }

    const existingLabel = registry.orgLabels[orgId];
    if (existingLabel) {
      const nextLabel = label.toLowerCase() === existingLabel.toLowerCase() ? existingLabel : label;
      return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_KEY]: "Could not verify API key with InstaBox." } });
  }
}

/**
 * Handles /add ambiguous-org picker submission (ib_add_pick_org).
 * @param {Env} env @param {any} payload @param {string} webhookBase @param {Ctx} [ctx]
 * @returns {Promise<Response>}
 */
export async function handleAddPickOrgSubmission(env, payload, webhookBase = "https://worker.example", ctx) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: denied } });

  if (!String(env.ENCRYPTION_KEY ?? "").trim() || !env.DB) {
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: "ENCRYPTION_KEY or DB is not configured." } });
  }

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[ADD_BLOCK_ORG]?.org_id?.selected_option?.value ?? "").trim();
  if (!ORG_ID.test(orgId)) {
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: "Select an organization." } });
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
    return jsonResponse({
      response_action: "errors",
      errors: { [ADD_BLOCK_ORG]: `Label "${label}" is already used by ${clashOrg}. Re-run /add with a unique label.` },
    });
  }

  const existingLabel = registry.orgLabels[orgId];
  if (existingLabel) {
    const nextLabel = label.toLowerCase() === existingLabel.toLowerCase() ? existingLabel : label;
    return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_ORG]: "Could not decrypt submitted credentials; re-run /add." } });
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
export async function handleAddConfirmReplaceSubmission(env, payload, webhookBase = "https://worker.example", ctx) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: denied } });

  if (!String(env.ENCRYPTION_KEY ?? "").trim() || !env.DB) {
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "ENCRYPTION_KEY or DB is not configured." } });
  }

  const orgId = String(meta?.org_id ?? "");
  const existingLabel = String(meta?.existing_label ?? "");
  const values = payload?.view?.state?.values ?? {};
  const rawLabel = stripControlSingle(values?.[ADD_BLOCK_LABEL]?.label?.value ?? "");
  const label = rawLabel || existingLabel;
  const labelErr = validateAccountLabelSyntax(label);
  if (labelErr) return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: labelErr } });
  if (!ORG_ID.test(orgId)) return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "Invalid organization context." } });

  const registry = await loadAccountRegistry(env);
  const clashOrg = registry.labelToOrg[label.toLowerCase()];
  if (clashOrg && clashOrg !== orgId) {
    return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [ADD_BLOCK_LABEL]: "Could not decrypt submitted credentials; re-run /add." } });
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


export const DELETE_MODAL_CALLBACK_ID = "ib_delete_modal";
export const DELETE_BLOCK_ACCOUNT = "ib_del_account";
export const DELETE_BLOCK_CONFIRM = "ib_del_confirm";

/**
 * Pure builder for /delete modal: pick account + type exact machine name to confirm.
 * @param {{ channelId: string, accounts: { orgId: string, label: string }[], liveByOrg?: Record<string, any> }} opts
 */
export function buildDeleteModal({ channelId, accounts, liveByOrg = {} }) {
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
export function buildDeleteResultView({ account, machineName, message }) {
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
 * Handles /delete modal submission within Slack's 3s limit.
 * @param {Env} env @param {any} payload @returns {Promise<Response>}
 */
export async function handleDeleteModalSubmission(env, payload) {
  const meta = parseViewMeta(payload);
  const userId = String(payload?.user?.id ?? "");
  const channelId = String(meta?.channel_id ?? "");
  const denied = authorize(env, userId, channelId);
  if (denied) return jsonResponse({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: denied } });

  const values = payload?.view?.state?.values ?? {};
  const orgId = String(values?.[DELETE_BLOCK_ACCOUNT]?.org_id?.selected_option?.value ?? "").trim();
  const typedName = stripControlSingle(values?.[DELETE_BLOCK_CONFIRM]?.confirm_name?.value ?? "");

  const accounts = await loadAccounts(env);
  const key = accounts.keys?.[orgId];
  const account = accountLabel(accounts.orgNames, orgId);
  if (!ORG_ID.test(orgId) || !key) {
    return jsonResponse({ response_action: "errors", errors: { [DELETE_BLOCK_ACCOUNT]: "Unknown account or missing API key." } });
  }
  if (!typedName) {
    return jsonResponse({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: "Type the exact machine name to confirm." } });
  }

  const deadline = Date.now() + API_MODAL_TIMEOUT_MS;
  const remaining = () => Math.max(400, deadline - Date.now());

  try {
    const listRes = await instabox(env, key, "GET", "/v1/machines?limit=20", { timeoutMs: remaining() });
    if (listRes.timedOut) {
      return jsonResponse({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: "InstaBox timed out checking machines. Try again." } });
    }
    if (!listRes.ok) {
      const scope = listRes.status === 403 ? "machines:read" : null;
      return jsonResponse({
        response_action: "errors",
        errors: { [DELETE_BLOCK_ACCOUNT]: explainFailure("List machines", account, listRes.status, listRes.data, listRes.retryAfter, scope) },
      });
    }

    const machines = Array.isArray(listRes.data?.machines) ? listRes.data.machines : [];
    if (machines.length === 0) {
      await markMachineDeletedInDb(env, { orgId });
      await logAction(env, { userId, action: "machine.delete", orgId, target: typedName, ok: false, detail: "no_machine" });
      return jsonResponse({ response_action: "errors", errors: { [DELETE_BLOCK_ACCOUNT]: `No live machine found in ${account}.` } });
    }

    const matched = machines.find((m) => String(m?.name ?? "") === typedName);
    if (!matched) {
      const hintName = machines.length === 1 && machines[0]?.name ? ` Expected: ${String(machines[0].name)}` : "";
      return jsonResponse({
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
      return jsonResponse({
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
      return jsonResponse({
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
      return jsonResponse({
        response_action: "errors",
        errors: { [DELETE_BLOCK_CONFIRM]: explainFailure("Delete machine", account, delRes.status, delRes.data, delRes.retryAfter, scope) },
      });
    }

    await markMachineDeletedInDb(env, { machineId });
    await logAction(env, { userId, action: "machine.delete", orgId, machineId, target: exactName, ok: true, detail: `${delRes.status}` });
    return jsonResponse({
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
    return jsonResponse({ response_action: "errors", errors: { [DELETE_BLOCK_CONFIRM]: `Delete machine on ${account} failed: could not reach InstaBox.` } });
  }
}

// ------------------------- COMMAND MODALS (/menu, /ssh, /mstatus, /start, /stop, /resume, /wake) -------------------------

export const CMD_MODAL_CALLBACK_ID = "ib_cmd_modal";
export const CMD_STOP_CONFIRM_CALLBACK_ID = "ib_cmd_stop_confirm";
export const CMD_ACCOUNTS_BLOCK_ID = "ib_cmd_accounts";
export const CMD_ACCOUNTS_ACTION_ID = "ib_cmd_accounts_pick";
export const CMD_ACTION_BLOCK_ID = "ib_cmd_action_block";
export const CMD_ACTION_SELECT_ID = "ib_cmd_action";
export const CMD_TTL_BLOCK_ID = "ib_cmd_ttl";
export const CMD_TTL_ACTION_ID = "ib_cmd_ttl_pick";
export const CMD_SNAP_BLOCK_ID = "ib_cmd_snap";
export const CMD_SNAP_ACTION_ID = "ib_cmd_snap_name";
export const ALL_ACCOUNTS_VALUE = "__ALL__";

const CMD_TITLES = /** @type {Record<string, string>} */ ({
  "/menu": "InstaBox Menu",
  "/ssh": "SSH Token",
  "/mstatus": "Machine Status",
  "/start": "Start Machines",
  "/stop": "Stop Machines",
  "/resume": "Resume Machines",
  "/wake": "Wake Machines",
});

const MENU_ACTION_OPTIONS = [
  { label: "Check status", value: "status" },
  { label: "Start", value: "start" },
  { label: "Stop", value: "stop" },
  { label: "Resume", value: "resume" },
  { label: "Wake", value: "wake" },
  { label: "Get SSH command", value: "ssh" },
  { label: "Save snapshot", value: "snap" },
  { label: "List snapshots", value: "snaps" },
];

const TTL_OPTIONS = [
  { text: { type: "plain_text", text: "1 hour" }, value: "3600" },
  { text: { type: "plain_text", text: "24 hours" }, value: "86400" },
];

/** Builds the modal for /menu, /ssh, /mstatus, /start, /stop, /resume, /wake.
 * @param {{ command: string, channelId: string, accounts: { orgId: string, label: string }[], liveByOrg?: Record<string, any>, selectedAction?: string | null, preselectedOrgIds?: string[] }} p */
export function buildCommandModal({ command, channelId, accounts, liveByOrg = {}, selectedAction = null, preselectedOrgIds = [] }) {
  const title = cut(CMD_TITLES[command] ?? "InstaBox", 24);
  const action = command === "/menu" ? (selectedAction || "status") : command.slice(1);
  const accountOptions = [
    { text: { type: "plain_text", text: "All accounts" }, value: ALL_ACCOUNTS_VALUE },
    ...accounts.slice(0, 99).map((a) => {
      const r = liveByOrg[a.orgId];
      const text = r ? `${a.label} · ${r.name || r.machine_id} (${r.state || "unknown"})` : a.label;
      return { text: { type: "plain_text", text: cut(text, 75) }, value: a.orgId };
    }),
  ];
  const initialAccounts = preselectedOrgIds.length > 0
    ? accountOptions.filter((o) => preselectedOrgIds.includes(o.value))
    : undefined;

  /** @type {any} */
  const accountsElement = {
    type: "multi_static_select",
    action_id: CMD_ACCOUNTS_ACTION_ID,
    placeholder: { type: "plain_text", text: "Select accounts" },
    options: accountOptions,
  };
  if (initialAccounts && initialAccounts.length > 0) {
    accountsElement.initial_options = initialAccounts;
  }

  /** @type {any[]} */
  const blocks = [
    {
      type: "input",
      block_id: CMD_ACCOUNTS_BLOCK_ID,
      label: { type: "plain_text", text: "Accounts" },
      element: accountsElement,
    },
  ];

  if (command === "/menu") {
    const actionOptions = MENU_ACTION_OPTIONS.map((o) => ({
      text: { type: "plain_text", text: o.label },
      value: o.value,
    }));
    const initialAction = actionOptions.find((o) => o.value === action) ?? actionOptions[0];
    blocks.push({
      type: "input",
      block_id: CMD_ACTION_BLOCK_ID,
      dispatch_action: true,
      label: { type: "plain_text", text: "Action" },
      element: {
        type: "static_select",
        action_id: CMD_ACTION_SELECT_ID,
        options: actionOptions,
        initial_option: initialAction,
      },
    });
  }

  if (command === "/ssh" || (command === "/menu" && action === "ssh")) {
    blocks.push({
      type: "input",
      block_id: CMD_TTL_BLOCK_ID,
      label: { type: "plain_text", text: "Token lifetime" },
      element: {
        type: "static_select",
        action_id: CMD_TTL_ACTION_ID,
        options: TTL_OPTIONS,
        initial_option: TTL_OPTIONS[0],
      },
    });
  }

  if (command === "/menu" && action === "snap") {
    blocks.push({
      type: "input",
      block_id: CMD_SNAP_BLOCK_ID,
      optional: true,
      label: { type: "plain_text", text: "Snapshot name" },
      element: {
        type: "plain_text_input",
        action_id: CMD_SNAP_ACTION_ID,
        placeholder: { type: "plain_text", text: "Optional snapshot name" },
      },
    });
  }

  return {
    type: "modal",
    callback_id: CMD_MODAL_CALLBACK_ID,
    private_metadata: JSON.stringify({ channelId, command }),
    title: { type: "plain_text", text: title },
    submit: { type: "plain_text", text: "Run" },
    close: { type: "plain_text", text: "Cancel" },
    blocks,
  };
}

/** Second confirm view for /stop.
 * @param {{ channelId: string, command: string, orgIds: string[], labels: string[] }} p */
export function buildStopConfirmModal({ channelId, command, orgIds, labels }) {
  return {
    type: "modal",
    callback_id: CMD_STOP_CONFIRM_CALLBACK_ID,
    private_metadata: JSON.stringify({ channelId, command, orgIds }),
    title: { type: "plain_text", text: "Confirm Stop" },
    submit: { type: "plain_text", text: "Stop" },
    close: { type: "plain_text", text: "Cancel" },
    blocks: [
      {
        type: "section",
        text: {
          type: "mrkdwn",
          text: `Stop ${orgIds.length} account(s)?\n${labels.map((l) => `• *${esc(l)}*`).join("\n")}`,
        },
      },
    ],
  };
}

/** Immediate "Working..." view returned within 3s on modal submit.
 * @param {string} title @param {string} detail */
export function buildCommandWorkingView(title, detail = "Working...") {
  return {
    type: "modal",
    title: { type: "plain_text", text: cut(title, 24) },
    close: { type: "plain_text", text: "Close" },
    blocks: [
      {
        type: "section",
        text: { type: "mrkdwn", text: `:hourglass_flowing_sand: *Working...*\n${esc(detail)}` },
      },
    ],
  };
}

/** Result view shown inside the modal via views.update.
 * @param {string} title @param {any[]} blocks */
export function buildCommandResultModal(title, blocks) {
  return {
    type: "modal",
    title: { type: "plain_text", text: cut(title, 24) },
    close: { type: "plain_text", text: "Done" },
    blocks: blocks.slice(0, 100),
  };
}
