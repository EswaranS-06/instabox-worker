// =============================================================================
//  InstaBox <-> Slack relay   (Cloudflare Worker)
//
//  Router and scheduled handler entrypoint.
// =============================================================================

import {
  accountLabel,
  authorize,
  loadAccounts,
  menuAccounts,
  resetAccountsCache,
  resolveAccountByLabel,
} from "./accounts.js";
import {
  handleMachinesCommand,
  handleNoteCommand,
  handleSlackInteraction,
  parseNoteCommand,
  refreshMachines,
} from "./commands.js";
import {
  EVENT_CATALOG,
  mapWithConcurrency,
  parseList,
  parseMap,
  redactSecrets,
  safeError,
  safeLog,
} from "./config.js";
import {
  decryptSecret,
  encryptSecret,
  isValidSignature,
  isValidSlackSignature,
} from "./crypto.js";
import {
  getNotes,
  listDeletedOrgPurposes,
  listLiveOrgCounts,
  listMachinesForModal,
  liveMachineCount,
  logAction,
  reconcileOrg,
  syncMachineOnWebhook,
  upsertMachineOnWebhook,
} from "./db.js";
import {
  defaultSnapshotName,
  formatMachineUsage,
  formatSnapUsage,
  resolveOrgCandidates,
  validateAccountLabelSyntax,
  validateApiKeyInput,
  validateMachineName,
  validateSnapshotName,
  validateWhsecInput,
} from "./instabox.js";
import {
  buildAddConfirmReplaceModal,
  buildAddModal,
  buildAddPickOrgModal,
  buildAddResultView,
  buildAddWorkingView,
  buildCreateResultView,
  buildCreateSnapshotModal,
  buildCreateStep1Modal,
  buildDeleteModal,
  buildDeleteResultView,
  buildNoteModal,
  buildNoteSavedView,
  buildSnapDeleteModal,
  buildSnapResultView,
  buildSnapSaveModal,
  buildSnapStep1Modal,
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
} from "./modals.js";
import {
  accountPicker,
  buildCommandPanel,
  buildCommandPanelView,
  buildMenuBlocks,
  buildView,
  errorView,
  openSlackModal,
  pickedOrgs,
  renderClassic,
  renderContainer,
  replyCards,
  resultView,
  resultViews,
  separate,
  serveIcon,
  sshItem,
  statusBlocks,
  updateSlackModal,
} from "./slack-ui.js";
import { handleHealth, handleInstaboxWebhook } from "./webhook.js";

/** @typedef {import("./config.js").Env} Env */
/** @typedef {import("./config.js").Ctx} Ctx */

export default {
  /** @param {Request} req @param {Env} env @param {Ctx} ctx */
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (req.method === "GET") {
      if (url.pathname === "/health") return await handleHealth(env);
      const icon = serveIcon(url.pathname);
      if (icon) return icon;
      return new Response("ok");
    }
    if (req.method === "POST" && url.pathname === "/slack") return handleSlackInteraction(req, env, ctx);
    if (req.method === "POST") return handleInstaboxWebhook(req, env, url, ctx);
    return new Response("not found", { status: 404 });
  },

  /** Hourly cron: reconciles all configured accounts (max 5 parallel).
   * @param {any} _event @param {Env} env @param {Ctx} ctx */
  async scheduled(_event, env, ctx) {
    const work = (async () => {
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
  resetAccountsCache,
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
