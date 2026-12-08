// @ts-ignore node built-in
import test from "node:test";
// @ts-ignore node built-in
import assert from "node:assert/strict";
import { buildCommandModal } from "../src/modals.js";
// @ts-ignore node built-in
import { webcrypto } from "node:crypto";
// @ts-ignore node built-in
import { readFileSync } from "node:fs";
import worker, { __test } from "../src/index.js";

const {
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
  upsertMachineOnWebhook,
  syncMachineOnWebhook,
  liveMachineCount,
  reconcileOrg,
  getNotes,
  parseNoteCommand,
  handleNoteCommand,
  handleMachinesCommand,
  buildNoteModal,
  buildNoteSavedView,
  listMachinesForModal,
  listDeletedOrgPurposes,
  openSlackModal,
  handleNoteModalSubmission,
  handleNoteModalMachineSelect,
  openNoteModalFromButton,
  refreshMachines,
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
} = __test;

/** Generates a random 32-byte base64 key for tests. */
function makeTestKey() {
  const bytes = webcrypto.getRandomValues(new Uint8Array(32));
  return Buffer.from(bytes).toString("base64");
}

/** Builds a valid Standard Webhooks signature header set. */
async function signInstabox(body, secret, tsSec = Math.floor(Date.now() / 1000)) {
  const id = "msg_test_1";
  const rawSecret = Buffer.from(secret.replace(/^whsec_/, ""), "base64");
  const key = await webcrypto.subtle.importKey("raw", rawSecret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await webcrypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${id}.${tsSec}.${body}`));
  const sig = Buffer.from(mac).toString("base64");
  return new Headers({
    "webhook-id": id,
    "webhook-timestamp": String(tsSec),
    "webhook-signature": `v1,${sig}`,
  });
}

/** Builds a valid Slack v0 signature header set. */
async function signSlack(rawBody, signingSecret, tsSec = Math.floor(Date.now() / 1000)) {
  const key = await webcrypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(signingSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await webcrypto.subtle.sign("HMAC", key, new TextEncoder().encode(`v0:${tsSec}:${rawBody}`));
  const hex = Buffer.from(mac).toString("hex");
  return new Headers({
    "x-slack-request-timestamp": String(tsSec),
    "x-slack-signature": `v0=${hex}`,
  });
}

/** Creates a fake D1 database binding returning canned rows or throwing. */
function makeFakeDb({ rows = [], fail = false } = {}) {
  return {
    prepare() {
      return {
        all: async () => {
          if (fail) throw new Error("D1 unavailable");
          return { results: rows };
        },
      };
    },
  };
}

test("encryptSecret / decryptSecret round trip, wrong key, bad format", async () => {
  const key1 = makeTestKey();
  const key2 = makeTestKey();
  const enc = await encryptSecret("ibk_test_secret_value", key1);
  assert.match(enc, /^[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$/);
  assert.equal(await decryptSecret(enc, key1), "ibk_test_secret_value");

  await assert.rejects(() => decryptSecret(enc, key2));
  await assert.rejects(() => decryptSecret("not-colon-separated", key1));
  await assert.rejects(() => decryptSecret("AA==:AA==", key1));
});

test("isValidSignature: valid, wrong secret, tampered body, old timestamp", async () => {
  const secret = "whsec_" + Buffer.from(webcrypto.getRandomValues(new Uint8Array(24))).toString("base64");
  const wrongSecret = "whsec_" + Buffer.from(webcrypto.getRandomValues(new Uint8Array(24))).toString("base64");
  const body = JSON.stringify({ type: "webhook.test", orgId: "org_abc123" });

  const headers = await signInstabox(body, secret);
  assert.equal(await isValidSignature(body, headers, [secret]), true);
  assert.equal(await isValidSignature(body, headers, [wrongSecret]), false);
  assert.equal(await isValidSignature(body + " ", headers, [secret]), false);

  const oldHeaders = await signInstabox(body, secret, Math.floor(Date.now() / 1000) - 600);
  assert.equal(await isValidSignature(body, oldHeaders, [secret]), false);
});

test("isValidSlackSignature: valid, wrong secret, tampered body, old timestamp", async () => {
  const secret = "slack_signing_secret_test";
  const body = "payload=%7B%7D";

  const headers = await signSlack(body, secret);
  assert.equal(await isValidSlackSignature(body, headers, secret), true);
  assert.equal(await isValidSlackSignature(body, headers, "wrong_secret"), false);
  assert.equal(await isValidSlackSignature(body + "x", headers, secret), false);

  const oldHeaders = await signSlack(body, secret, Math.floor(Date.now() / 1000) - 600);
  assert.equal(await isValidSlackSignature(body, oldHeaders, secret), false);
});

test("parseMap and parseList: JSON, comma form, empty, broken JSON", () => {
  assert.deepEqual(parseMap('{"org_a":"E27","org_b":"Fin"}'), { org_a: "E27", org_b: "Fin" });
  assert.deepEqual(parseMap("org_a=E27, org_b=Fin"), { org_a: "E27", org_b: "Fin" });
  assert.deepEqual(parseMap(""), {});
  assert.deepEqual(parseMap("{broken"), {});

  assert.deepEqual(parseList('["U1","U2"]'), ["U1", "U2"]);
  assert.deepEqual(parseList("U1, U2"), ["U1", "U2"]);
  assert.deepEqual(parseList(""), []);
  assert.deepEqual(parseList("[broken"), []);
});

test("loadAccounts: D1 wins, enabled=0 removes org, env-only survives, DB/key errors fall back", async () => {
  const testKey = makeTestKey();
  const envBase = {
    INSTABOX_KEYS: JSON.stringify({ org_a: "env_key_a", org_b: "env_key_b", org_c: "env_key_c" }),
    ORG_NAMES: JSON.stringify({ org_a: "EnvA", org_b: "EnvB", org_c: "EnvC" }),
    WHSEC_LIST: "whsec_env1,whsec_env2",
  };

  resetAccountsCache();
  const d1KeyA = await encryptSecret("d1_key_a", testKey);
  const d1WhsecA = await encryptSecret("whsec_d1a", testKey);
  const db = makeFakeDb({
    rows: [
      { org_id: "org_a", label: "D1A", enabled: 1, api_key_enc: d1KeyA, whsec_enc: d1WhsecA },
      { org_id: "org_b", label: "EnvB", enabled: 0, api_key_enc: null, whsec_enc: null },
    ],
  });

  const merged = await loadAccounts({ ...envBase, DB: db, ENCRYPTION_KEY: testKey });
  assert.equal(merged.keys.org_a, "d1_key_a");
  assert.equal(merged.orgNames.org_a, "D1A");
  assert.equal(merged.whsecByOrg.org_a, "whsec_d1a");
  assert.equal("org_b" in merged.keys, false);
  assert.equal("org_b" in merged.orgNames, false);
  assert.equal(merged.keys.org_c, "env_key_c");
  assert.equal(merged.orgNames.org_c, "EnvC");
  assert.deepEqual(merged.whsecs, ["whsec_env1", "whsec_env2", "whsec_d1a"]);

  resetAccountsCache();
  const dbErr = await loadAccounts({ ...envBase, DB: makeFakeDb({ fail: true }), ENCRYPTION_KEY: testKey });
  assert.deepEqual(dbErr.keys, { org_a: "env_key_a", org_b: "env_key_b", org_c: "env_key_c" });

  resetAccountsCache();
  const noEncKey = await loadAccounts({ ...envBase, DB: db });
  assert.deepEqual(noEncKey.keys, { org_a: "env_key_a", org_b: "env_key_b", org_c: "env_key_c" });
});

test("authorize(): missing config names setting, wrong user, wrong channel, allowed", () => {
  const errUsers = authorize({ SLACK_ALLOWED_CHANNEL: "C1" }, "U1", "C1");
  assert.match(errUsers ?? "", /SLACK_ALLOWED_USERS/);

  const errChan = authorize({ SLACK_ALLOWED_USERS: "U1" }, "U1", "C1");
  assert.match(errChan ?? "", /SLACK_ALLOWED_CHANNEL/);

  const env = { SLACK_ALLOWED_USERS: "U1,U2", SLACK_ALLOWED_CHANNEL: "C1" };
  assert.match(authorize(env, "U99", "C1") ?? "", /not on the allowed list/i);
  assert.match(authorize(env, "U1", "C99") ?? "", /monitoring channel/i);
  assert.equal(authorize(env, "U1", "C1"), null);
});

test("Slack block limits across EVENT_CATALOG, unknown event, and resultView/separate", () => {
  const env = { SLACK_SIGNING_SECRET: "sec" };
  const accounts = { keys: { org_test1: "ibk_test" }, orgNames: { org_test1: "TEST" }, whsecs: [], whsecByOrg: {} };
  const types = [...Object.keys(EVENT_CATALOG), "custom.unknown"];

  for (const type of types) {
    const isSnap = type.startsWith("snapshot.");
    const ev = {
      type,
      orgId: "org_test1",
      timestamp: "2026-12-06T00:00:00Z",
      data: {
        state: "running",
        reason: "user",
        sandbox: isSnap ? undefined : { id: "sbx_1234", name: "dev-box", spec: "small", region: "us" },
        snapshot: isSnap ? { id: "snp_1234", name: "snap-1", sizeMb: 512 } : undefined,
        error: type.includes("error") || type.includes("failed") ? "boom" : undefined,
      },
    };
    const view = buildView(ev, env, accounts);
    const containerMsg = renderContainer(view, "https://example.com/icon/started.png");
    const container = containerMsg.blocks[0];
    const expectedCollapsed = !(type.includes("error") || type.includes("failed") || view.icon === "error");
    assert.equal(container.default_collapsed, expectedCollapsed);
    assert.ok(container.child_blocks.length <= 10, `${type}: child_blocks <= 10`);
    assert.ok(container.title.text.length <= 150);
    assert.ok(container.subtitle.text.length <= 150);

    const classicMsg = renderClassic(view);
    for (const block of [...container.child_blocks, ...classicMsg.blocks]) {
      if (block.type === "section") {
        if (block.text) assert.ok(block.text.text.length <= 3000);
        if (block.fields) {
          assert.ok(block.fields.length <= 10);
          for (const f of block.fields) assert.ok(f.text.length <= 2000);
        }
      }
      if (block.type === "actions") {
        assert.ok(block.elements.length <= 25);
        for (const el of block.elements) {
          if (el.type === "button") {
            assert.ok(el.text.text.length <= 75);
            assert.ok(el.action_id.length <= 255);
            if (el.value) assert.ok(el.value.length <= 2000);
          }
        }
      }
    }
  }

  for (const count of [1, 5, 20]) {
    const items = Array.from({ length: count }, (_, i) => ({ type: "section", text: { type: "mrkdwn", text: `item ${i}` } }));
    const sep = separate(items);
    const expectedSep = count < 2 ? count : (count * 2 - 1 <= 10 ? count * 2 - 1 : count);
    assert.equal(sep.length, expectedSep);
    const rv = resultView("Title", "Sub", "info", items, "footer");
    assert.ok(rv.body.length <= 10);
  }
});

test("fetch() webhook handler and GET /health", async () => {
  const testKey = makeTestKey();
  const whsec = "whsec_" + Buffer.from(webcrypto.getRandomValues(new Uint8Array(24))).toString("base64");
  const whsecEnc = await encryptSecret(whsec, testKey);
  const db = makeFakeDb({
    rows: [{ org_id: "org_test1", label: "TEST", enabled: 1, api_key_enc: null, whsec_enc: whsecEnc }],
  });

  const env = {
    SLACK_URL: "https://hooks.slack.com/services/T000/B000/XXX",
    SLACK_SIGNING_SECRET: "slack_sec",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    ENCRYPTION_KEY: testKey,
    DB: db,
  };

  resetAccountsCache();
  const healthRes = await worker.fetch(new Request("https://worker.example/health"), env, { waitUntil() {} });
  assert.equal(healthRes.status, 200);
  const healthJson = await healthRes.json();
  assert.deepEqual(healthJson, { ok: true, missing: [], optionalMissing: ["SLACK_BOT_TOKEN"], accounts: 1 });

  const iconRes = await worker.fetch(new Request("https://worker.example/icon/started.png"), env, { waitUntil() {} });
  assert.equal(iconRes.status, 200);

  const origFetch = globalThis.fetch;
  let slackCalls = [];
  let slackResponses = [];
  globalThis.fetch = async (url, init) => {
    slackCalls.push({ url, body: JSON.parse(String(init?.body ?? "{}")) });
    const next = slackResponses.shift() ?? { status: 200, text: "ok" };
    return new Response(next.text, { status: next.status });
  };

  try {
    const body = JSON.stringify({ type: "webhook.test", orgId: "org_test1", timestamp: "2026-12-06T00:00:00Z", data: {} });
    const headers = await signInstabox(body, whsec);

    // 1. Valid -> 200
    slackCalls = [];
    slackResponses = [{ status: 200, text: "ok" }];
    const okRes = await worker.fetch(new Request("https://worker.example/", { method: "POST", headers, body }), env, { waitUntil() {} });
    assert.equal(okRes.status, 200);
    assert.equal(slackCalls.length, 1);
    assert.equal(slackCalls[0].url, env.SLACK_URL);

    // 2. Bad signature -> 401
    const badRes = await worker.fetch(
      new Request("https://worker.example/", { method: "POST", headers: { "webhook-id": "1", "webhook-timestamp": "1", "webhook-signature": "v1,bad" }, body }),
      env,
      { waitUntil() {} }
    );
    assert.equal(badRes.status, 401);

    // 3. Bad JSON with valid signature -> 400
    const badJsonBody = "{not-json";
    const badJsonHeaders = await signInstabox(badJsonBody, whsec);
    const badJsonRes = await worker.fetch(new Request("https://worker.example/", { method: "POST", headers: badJsonHeaders, body: badJsonBody }), env, { waitUntil() {} });
    assert.equal(badJsonRes.status, 400);

    // 4. Slack 400 triggers classic retry
    slackCalls = [];
    slackResponses = [{ status: 400, text: "invalid_blocks" }, { status: 200, text: "ok" }];
    const retryRes = await worker.fetch(new Request("https://worker.example/", { method: "POST", headers, body }), env, { waitUntil() {} });
    assert.equal(retryRes.status, 200);
    assert.equal(slackCalls.length, 2);
    assert.equal(slackCalls[1].body.blocks[0].type, "header");

    // 5. Slack 500 -> 502
    slackCalls = [];
    slackResponses = [{ status: 500, text: "err" }];
    const errRes = await worker.fetch(new Request("https://worker.example/", { method: "POST", headers, body }), env, { waitUntil() {} });
    assert.equal(errRes.status, 502);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Part 2: parseNoteCommand, control char stripping, 300-char trim", () => {
  assert.deepEqual(parseNoteCommand("E27 Postgres host"), {
    labelInput: "E27",
    project: null,
    purpose: "Postgres host",
  });
  assert.deepEqual(parseNoteCommand("E27 project=secondbrain | Postgres\x00\x07 host"), {
    labelInput: "E27",
    project: "secondbrain",
    purpose: "Postgres host",
  });
  const longText = "a".repeat(350);
  const trimmed = parseNoteCommand(`E27 ${longText}`);
  assert.equal("error" in trimmed ? -1 : trimmed.purpose.length, 300);
  assert.ok("error" in parseNoteCommand("E27"));
});

test("Part 2: upsertMachineOnWebhook, getNotes, buildView Purpose field", async () => {
  /** @type {{ sql: string, args: any[] }[]} */
  const queries = [];
  const fakeDb = {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            run: async () => {
              queries.push({ sql, args });
              return { success: true };
            },
            all: async () => {
              queries.push({ sql, args });
              return {
                results: [
                  {
                    machine_id: "sbx_1234",
                    org_id: "org_test1",
                    name: "dev-box",
                    purpose: "SecondBrain <prod> & DB",
                    project: "secondbrain",
                  },
                ],
              };
            },
          };
        },
      };
    },
  };

  await upsertMachineOnWebhook(
    { DB: fakeDb },
    { machineId: "sbx_1234", orgId: "org_test1", name: "dev-box", isStarted: true, now: "2026-12-06T08:00:00Z" }
  );
  assert.equal(queries.length, 1);
  assert.match(queries[0].sql, /INSERT INTO machines/i);
  assert.match(queries[0].sql, /ON CONFLICT\(machine_id\) DO UPDATE/i);
  assert.equal(queries[0].args[4], "2026-12-06T08:00:00Z"); // last_started set on sandbox.started

  await upsertMachineOnWebhook(
    { DB: fakeDb },
    { machineId: "sbx_1234", orgId: "org_test1", name: "dev-box", isStarted: false, now: "2026-12-06T08:05:00Z" }
  );
  assert.equal(queries[1].args[4], null); // last_started null on non-start event

  const notesMap = await getNotes({ DB: fakeDb }, ["sbx_1234"]);
  assert.equal(notesMap.sbx_1234.purpose, "SecondBrain <prod> & DB");

  const accounts = { keys: {}, orgNames: { org_test1: "E27" }, whsecs: [], whsecByOrg: {} };
  const ev = {
    type: "sandbox.started",
    orgId: "org_test1",
    createdAt: "2026-12-06T08:00:00Z",
    data: { state: "running", sandbox: { id: "sbx_1234", name: "dev-box" } },
  };
  const viewWithNote = buildView(ev, {}, accounts, { ...notesMap.sbx_1234, notes: "SSH on port 22" });
  const purposeField = viewWithNote.body[0].fields.find((f) => f.text.startsWith("*Purpose*"));
  const projectField = viewWithNote.body[0].fields.find((f) => f.text.startsWith("*Project*"));
  const notesField = viewWithNote.body[0].fields.find((f) => f.text.startsWith("*Notes*"));
  assert.ok(purposeField && projectField && notesField);
  assert.match(purposeField.text, /SecondBrain &lt;prod&gt; &amp; DB/);
  assert.match(projectField.text, /secondbrain/);
  assert.match(notesField.text, /SSH on port 22/);

  const viewNoNote = buildView(ev, {}, accounts, null);
  const emptyPurposeField = viewNoNote.body[0].fields.find((f) => f.text.startsWith("*Purpose*"));
  assert.match(emptyPurposeField.text, /_No purpose set - use \/note_/);

  const stBlocks = statusBlocks("E27", { id: "sbx_1", name: "dev-box", state: "running", project: "sb", purpose: "API" });
  assert.equal(stBlocks[0].fields[0].text, "*Project*\nsb");
  assert.equal(stBlocks[0].fields[1].text, "*Purpose*\nAPI");
  const stEmpty = statusBlocks("E27", { id: "sbx_1", name: "dev-box", state: "stopped" });
  assert.match(stEmpty[0].fields[1].text, /_No purpose set - use \/note_/);

  const sshBlock = sshItem("E27", "dev-box", "ssh user@1.2.3.4", "2026-12-06T09:00:00Z", "running");
  assert.match(sshBlock.fields[0].text, /Use this command to connect to the machine/);
});

test("Part 2: handleNoteCommand unknown label & upsert, handleMachinesCommand output limits", async () => {
  const manyRows = Array.from({ length: 20 }, (_, i) => ({
    machine_id: `sbx_${i}`,
    org_id: "org_test1",
    name: `box-${i}`,
    purpose: i === 0 ? "" : `Purpose ${i}`,
    project: i === 0 ? "" : "proj",
    last_started: i === 0 ? null : "2026-12-06T08:00:00Z",
    last_seen: "2026-12-06T08:00:00Z",
  }));

  /** @type {any} */
  let upsertedArgs = null;
  const fakeDb = {
    prepare(sql) {
      const exec = (args) => ({
        all: async () => {
          if (sql.includes("WHERE org_id = ?")) return { results: [{ machine_id: "sbx_1", name: "box-1" }] };
          return { results: manyRows };
        },
        run: async () => {
          upsertedArgs = args;
          return { success: true };
        },
      });
      return {
        bind: (...args) => exec(args),
        all: () => exec([]).all(),
      };
    },
  };

  const accountsData = { keys: { org_test1: "ibk_1" }, orgNames: { org_test1: "E27" }, whsecs: [], whsecByOrg: {} };
  const unknownRes = await handleNoteCommand(new URLSearchParams({ text: "NOPE hello", user_id: "U1" }), { DB: fakeDb }, accountsData);
  assert.match(unknownRes.text, /Valid labels: E27/);

  const okRes = await handleNoteCommand(
    new URLSearchParams({ text: "e27 project=secondbrain | Postgres host", user_id: "U1" }),
    { DB: fakeDb },
    accountsData
  );
  assert.equal(okRes.text, "Machine note saved");
  assert.ok(Array.isArray(okRes.blocks) && okRes.blocks.length === 1);
  assert.equal(okRes.blocks[0].type, "container");
  assert.equal(okRes.blocks[0].default_collapsed, true);
  assert.match(okRes.blocks[0].child_blocks[0].fields[0].text, /E27/);
  assert.match(okRes.blocks[0].child_blocks[0].fields[2].text, /secondbrain/);
  assert.match(okRes.blocks[0].child_blocks[0].fields[3].text, /Postgres host/);
  assert.ok(upsertedArgs);
  assert.equal(upsertedArgs[3], "Postgres host");
  assert.equal(upsertedArgs[4], "secondbrain");

  const machinesRes = await handleMachinesCommand({ DB: fakeDb }, accountsData);
  // 1 account entry (all 20 machines of org_test1) + 1 context footer inside 1 container card
  assert.equal(machinesRes.blocks.length, 1);
  assert.equal(machinesRes.blocks[0].type, "container");
  assert.equal(machinesRes.blocks[0].default_collapsed, true);
  assert.ok(machinesRes.blocks[0].child_blocks.length <= 10);
  assert.equal(machinesRes.blocks[0].child_blocks[0].type, "table");
  assert.equal(machinesRes.blocks[0].child_blocks[0].rows.length, 21);
  assert.match(machinesRes.blocks[0].child_blocks[1].elements[0].text, /Showing 1 accounts · 20 live machines/);
  for (const b of machinesRes.blocks[0].child_blocks) {
    if (b.text) assert.ok(b.text.text.length <= 3000);
  }
});

test("notes-modal: buildNoteModal limits, empty state, preselect & prefill, buildNoteSavedView", () => {
  const emptyModal = buildNoteModal({ channelId: "C1", machines: [], orgNames: { org_1: "E27" } });
  assert.equal(emptyModal.callback_id, "ib_note_modal");
  assert.equal(emptyModal.submit, undefined);
  assert.match(emptyModal.blocks[0].text.text, /\/machines refresh/);

  const manyMachines = Array.from({ length: 120 }, (_, i) => ({
    machine_id: `m_${i}`,
    org_id: i % 2 === 0 ? "org_1" : "org_2",
    name: `box-${i}`,
    project: `proj-${i}`,
    purpose: `purpose-${i}`,
    notes: `notes-${i}`,
  }));
  const modal = buildNoteModal({
    channelId: "C1",
    machineId: "m_1",
    machines: manyMachines,
    orgNames: { org_1: "E27", org_2: "FIN" },
  });

  assert.equal(modal.type, "modal");
  assert.equal(modal.callback_id, "ib_note_modal");
  assert.equal(modal.title.text, "Machine note");
  assert.equal(modal.submit.text, "Save");
  assert.equal(modal.close.text, "Cancel");
  assert.ok(modal.private_metadata.length <= 3000);
  assert.deepEqual(JSON.parse(modal.private_metadata), { channel_id: "C1", machine_id: "m_1" });

  // 1 static_select + 3 text input blocks
  assert.equal(modal.blocks.length, 4);
  const selectEl = modal.blocks[0].element;
  assert.equal(selectEl.type, "static_select");
  const totalOptions = selectEl.option_groups.reduce((sum, g) => sum + g.options.length, 0);
  assert.equal(totalOptions, 100);
  assert.equal(selectEl.initial_option.value, "m_1");
  assert.equal(selectEl.initial_option.text.text, "FIN · box-1");

  const textInputs = modal.blocks.slice(1);
  assert.equal(textInputs.length, 3);
  assert.equal(textInputs[0].element.max_length, 60);
  assert.equal(textInputs[0].element.initial_value, "proj-1");
  assert.equal(textInputs[1].element.max_length, 300);
  assert.equal(textInputs[1].element.initial_value, "purpose-1");
  assert.equal(textInputs[2].element.max_length, 1000);
  assert.equal(textInputs[2].element.multiline, true);
  assert.equal(textInputs[2].element.initial_value, "notes-1");

  const saved = buildNoteSavedView({ account: "FIN", machineName: "box-1", project: "proj-1", purpose: "purpose-1" });
  assert.equal(saved.type, "modal");
  assert.equal(saved.submit, undefined);
  assert.equal(saved.close.text, "Close");
  assert.match(saved.blocks[0].text.text, /FIN/);
  assert.match(saved.blocks[0].text.text, /box-1/);
});

test("notes-modal: /note opens views.open on empty text, handles errors, keeps /note E27 shortcut", async () => {
  const signingSecret = "slack_sec";
  const db = {
    prepare() {
      return {
        all: async () => ({
          results: [{ machine_id: "m_1", org_id: "org_1", name: "box-1", project: "p1", purpose: "purp", notes: "n1" }],
        }),
      };
    },
  };
  const baseEnv = {
    SLACK_SIGNING_SECRET: signingSecret,
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    ORG_NAMES: JSON.stringify({ org_1: "E27" }),
    INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_1" }),
    DB: db,
  };

  const makeSlashReq = async (params) => {
    const body = new URLSearchParams(params).toString();
    const headers = await signSlack(body, signingSecret);
    return new Request("https://worker.example/slack", { method: "POST", headers, body });
  };

  // 1) Missing SLACK_BOT_TOKEN -> ephemeral error
  resetAccountsCache();
  const missingTokenRes = await worker.fetch(
    await makeSlashReq({ command: "/note", text: "", user_id: "U1", channel_id: "C1", trigger_id: "trig_1" }),
    baseEnv,
    { waitUntil() {} }
  );
  const missingTokenJson = await missingTokenRes.json();
  assert.equal(missingTokenJson.response_type, "ephemeral");
  assert.match(missingTokenJson.text, /missing_slack_bot_token/);

  // 2) Slack views.open ok:true -> empty 200 and verify call shape
  const origFetch = globalThis.fetch;
  let fetchCalls = [];
  globalThis.fetch = async (url, init) => {
    fetchCalls.push({ url, headers: init?.headers, body: JSON.parse(String(init?.body ?? "{}")) });
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  try {
    const okRes = await worker.fetch(
      await makeSlashReq({ command: "/note", text: "", user_id: "U1", channel_id: "C1", trigger_id: "trig_2" }),
      { ...baseEnv, SLACK_BOT_TOKEN: "xoxb-test" },
      { waitUntil() {} }
    );
    assert.equal(okRes.status, 200);
    assert.equal(await okRes.text(), "");
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "https://slack.com/api/views.open");
    assert.equal(fetchCalls[0].headers.authorization, "Bearer xoxb-test");
    assert.equal(fetchCalls[0].body.trigger_id, "trig_2");
    assert.equal(fetchCalls[0].body.view.callback_id, "ib_note_modal");

    // 3) Slack views.open ok:false -> ephemeral with Slack error name
    globalThis.fetch = async () => new Response(JSON.stringify({ ok: false, error: "expired_trigger_id" }), { status: 200 });
    const errRes = await worker.fetch(
      await makeSlashReq({ command: "/note", text: "", user_id: "U1", channel_id: "C1", trigger_id: "trig_3" }),
      { ...baseEnv, SLACK_BOT_TOKEN: "xoxb-test" },
      { waitUntil() {} }
    );
    const errJson = await errRes.json();
    assert.equal(errJson.response_type, "ephemeral");
    assert.match(errJson.text, /expired_trigger_id/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("notes-modal: view_submission success, unknown machine, empty purpose, unauthorized user", async () => {
  /** @type {any[] | null} */
  let updatedArgs = null;
  const db = {
    prepare(sql) {
      const exec = (args) => ({
        all: async () => {
          if (sql.includes("WHERE machine_id = ?") && args[0] === "m_1") {
            return { results: [{ machine_id: "m_1", org_id: "org_1", name: "box-1" }] };
          }
          return { results: [] };
        },
        run: async () => {
          updatedArgs = args;
          return { success: true };
        },
      });
      return { bind: (...args) => exec(args) };
    },
  };
  const env = {
    SLACK_SIGNING_SECRET: "slack_sec",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    ORG_NAMES: JSON.stringify({ org_1: "E27" }),
    INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_1" }),
    DB: db,
  };
  resetAccountsCache();

  const makeSubmit = (overrides = {}) => ({
    type: "view_submission",
    user: { id: overrides.userId ?? "U1" },
    view: {
      callback_id: "ib_note_modal",
      private_metadata: JSON.stringify({ channel_id: overrides.channelId ?? "C1" }),
      state: {
        values: {
          ib_note_machine: { machine_id: { selected_option: { value: overrides.machineId ?? "m_1" } } },
          ib_note_project: { project: { value: overrides.project ?? "secondbrain\x00" } },
          ib_note_purpose: { purpose: { value: overrides.purpose ?? "Main dev box\x07" } },
          ib_note_notes: { notes: { value: overrides.notes ?? "Line 1\nLine 2\x00" } },
        },
      },
    },
  });

  // Unauthorized user
  const unauth = await (await handleNoteModalSubmission(env, makeSubmit({ userId: "U99" }))).json();
  assert.equal(unauth.response_action, "errors");
  assert.ok(unauth.errors.ib_note_purpose);

  // Empty purpose
  const emptyPurp = await (await handleNoteModalSubmission(env, makeSubmit({ purpose: "   " }))).json();
  assert.equal(emptyPurp.response_action, "errors");
  assert.ok(emptyPurp.errors.ib_note_purpose);

  // Unknown machine
  const unknownMach = await (await handleNoteModalSubmission(env, makeSubmit({ machineId: "m_nope" }))).json();
  assert.equal(unknownMach.response_action, "errors");
  assert.ok(unknownMach.errors.ib_note_machine);

  // Success
  const ok = await (await handleNoteModalSubmission(env, makeSubmit())).json();
  assert.equal(ok.response_action, "update");
  assert.equal(ok.view.close.text, "Close");
  assert.ok(updatedArgs);
  assert.equal(updatedArgs[0], "secondbrain");
  assert.equal(updatedArgs[1], "Main dev box");
  assert.equal(updatedArgs[2], "Line 1\nLine 2");
  assert.equal(updatedArgs[3], "U1");
  assert.equal(updatedArgs[5], "m_1");
});

test("notes-modal: card Note button on all sandbox states and /machines refresh upsert", async () => {
  const accounts = { keys: { org_1: "ibk_1", org_2: "ibk_2" }, orgNames: { org_1: "E27", org_2: "FIN" }, whsecs: [], whsecByOrg: {} };
  const env = { SLACK_SIGNING_SECRET: "slack_sec", SLACK_BOT_TOKEN: "xoxb-test", SLACK_ALLOWED_USERS: "U1", SLACK_ALLOWED_CHANNEL: "C1" };

  for (const evType of ["sandbox.created", "sandbox.started", "sandbox.stopped", "sandbox.suspended", "sandbox.error", "sandbox.deleted"]) {
    const view = buildView({
      type: evType,
      orgId: "org_1",
      createdAt: "2026-12-06T00:00:00Z",
      data: { sandbox: { id: "m_1", name: "box-1" }, state: "running" },
    }, env, accounts, null);
    const actionsBlock = view.body.find((b) => b.type === "actions");
    assert.ok(actionsBlock, `expected actions block on ${evType}`);
    assert.ok(actionsBlock.elements.some((el) => el.action_id === "ib_note"), `expected ib_note button on ${evType}`);
  }

  // Test refreshMachines upsert + response_url summary
  const sqlRuns = [];
  const fakeDb = {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            run: async () => {
              sqlRuns.push({ sql, args });
              return { success: true, meta: { changes: 0 } };
            },
          };
        },
      };
    },
  };

  const origFetch = globalThis.fetch;
  /** @type {any} */
  let slackReply = null;
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith("https://api.instabox.sh/v1/machines")) {
      const h = /** @type {any} */ (init?.headers ?? {});
      const auth = String(h["X-API-Key"] ?? h["x-api-key"] ?? "");
      const machines = auth.includes("ibk_1")
        ? [{ id: "m_1", name: "box-1", state: "running" }, { id: "m_2", name: "box-2", state: "stopped" }]
        : [{ id: "m_3", name: "fin-1", state: "suspended" }];
      return new Response(JSON.stringify({ machines }), { status: 200 });
    }
    if (String(url) === "https://hooks.slack.com/actions/resp") {
      slackReply = JSON.parse(String(init?.body ?? "{}"));
      return new Response("ok", { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
  try {
    await refreshMachines({ ...env, DB: fakeDb }, accounts, "https://hooks.slack.com/actions/resp");
    const upsertRuns = sqlRuns.filter((q) => /INSERT INTO machines/i.test(q.sql));
    assert.equal(upsertRuns.length, 3);
    assert.ok(slackReply);
    assert.equal(slackReply.response_type, "ephemeral");
    assert.equal(slackReply.text, "3 live machines, 0 removed");
  } finally {
    globalThis.fetch = origFetch;
  }

  // Test card Note button via block_actions -> views.open preselected
  /** @type {any} */
  let openedPayload = null;
  globalThis.fetch = async (url, init) => {
    if (String(url) === "https://slack.com/api/views.open") {
      openedPayload = JSON.parse(String(init?.body ?? "{}"));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    return new Response("ok", { status: 200 });
  };
  try {
    const dbWithMachine = {
      prepare(sql) {
        const exec = () => ({
          all: async () => {
            if (/deleted_at IS NOT NULL/i.test(sql)) return { results: [] };
            return {
              results: [{ machine_id: "m_1", org_id: "org_1", name: "box-1", project: "p1", purpose: "purp", notes: "n1" }],
            };
          },
        });
        return {
          all: () => exec().all(),
          bind: () => exec(),
        };
      },
    };
    resetAccountsCache();
    await openNoteModalFromButton(
      { ...env, DB: dbWithMachine, ORG_NAMES: JSON.stringify({ org_1: "E27" }), INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_1" }) },
      {
        type: "block_actions",
        trigger_id: "trig_btn",
        user: { id: "U1" },
        channel: { id: "C1" },
        response_url: "https://hooks.slack.com/actions/resp",
        actions: [{ action_id: "ib_note", value: JSON.stringify({ o: "org_1", m: "m_1", a: "note", n: "box-1" }) }],
      }
    );
    assert.ok(openedPayload);
    assert.equal(openedPayload.trigger_id, "trig_btn");
    assert.equal(openedPayload.view.blocks[0].element.initial_option.value, "m_1");
    assert.equal(openedPayload.view.blocks[1].element.initial_value, "p1");
    assert.equal(openedPayload.view.blocks[2].element.initial_value, "purp");
    assert.equal(openedPayload.view.blocks[3].element.initial_value, "n1");
  } finally {
    globalThis.fetch = origFetch;
  }
});

/** Creates an in-memory stateful fake D1 database for Phase 1 lifecycle tests. */
function makeStatefulMachineDb(initialRows = []) {
  /** @type {Map<string, any>} */
  const rows = new Map(initialRows.map((r) => [r.machine_id, { ...r }]));
  /** @type {{ sql: string, args: any[] }[]} */
  const log = [];

  const db = {
    rows,
    log,
    prepare(sql) {
      const runWithArgs = (args = []) => ({
        all: async () => {
          log.push({ sql, args });
          if (/SELECT COUNT\(\*\) AS cnt FROM machines WHERE org_id = \? AND deleted_at IS NULL/i.test(sql)) {
            const orgId = args[0];
            const cnt = [...rows.values()].filter((r) => r.org_id === orgId && r.deleted_at == null).length;
            return { results: [{ cnt }] };
          }
          if (/WHERE\s+deleted_at\s+IS\s+NOT\s+NULL/i.test(sql)) {
            const matched = [...rows.values()]
              .filter((r) => r.deleted_at != null && r.purpose && String(r.purpose).trim() !== "")
              .sort((a, b) => String(b.deleted_at ?? "").localeCompare(String(a.deleted_at ?? "")));
            return { results: matched };
          }
          if (/WHERE\s+deleted_at\s+IS\s+NULL/i.test(sql)) {
            const matched = [...rows.values()]
              .filter((r) => r.deleted_at == null)
              .sort((a, b) => String(b.last_seen ?? "").localeCompare(String(a.last_seen ?? "")));
            return { results: matched };
          }
          if (/WHERE machine_id = \? AND deleted_at IS NULL/i.test(sql)) {
            const r = rows.get(args[0]);
            return { results: r && r.deleted_at == null ? [r] : [] };
          }
          if (/WHERE org_id = \? AND deleted_at IS NULL/i.test(sql)) {
            const matched = [...rows.values()]
              .filter((r) => r.org_id === args[0] && r.deleted_at == null)
              .sort((a, b) => String(b.last_seen ?? "").localeCompare(String(a.last_seen ?? "")));
            return { results: matched };
          }
          if (/WHERE\s+machine_id\s*=\s*\?\s+LIMIT\s+1/i.test(sql)) {
            const r = rows.get(args[0]);
            return { results: r ? [{ ...r }] : [] };
          }
          if (/WHERE machine_id IN/i.test(sql)) {
            return { results: args.map((id) => rows.get(id)).filter(Boolean).map((r) => ({ ...r })) };
          }
          return { results: [...rows.values()].map((r) => ({ ...r })) };
        },
        run: async () => {
          log.push({ sql, args });
          if (/INSERT INTO machines/i.test(sql)) {
            const [machineId, orgId, name, firstSeen, lastStarted, lastSeen, updatedAt, state, deletedAt, lastEventAt] = args;
            const existing = rows.get(machineId);
            if (existing) {
              const hasEventGuard = /julianday\(excluded\.last_event_at\)/i.test(sql);
              if (hasEventGuard) {
                if (existing.state === "deleted") {
                  return { success: true, meta: { changes: 0 } };
                }
                if (existing.last_event_at && lastEventAt && Date.parse(lastEventAt) < Date.parse(existing.last_event_at)) {
                  return { success: true, meta: { changes: 0 } };
                }
              }
              const isPermDeleted = existing.state === "deleted";
              existing.org_id = orgId;
              existing.name = name ?? existing.name;
              existing.state = isPermDeleted ? "deleted" : (state ?? existing.state ?? null);
              existing.deleted_at = isPermDeleted ? existing.deleted_at : (deletedAt ?? null);
              existing.last_started = lastStarted ?? existing.last_started ?? null;
              existing.last_seen = lastSeen;
              existing.updated_at = updatedAt;
              if (lastEventAt !== undefined) existing.last_event_at = lastEventAt;
            } else {
              rows.set(machineId, {
                machine_id: machineId,
                org_id: orgId,
                name,
                purpose: null,
                project: null,
                notes: null,
                first_seen: firstSeen,
                last_started: lastStarted,
                last_seen: lastSeen,
                updated_by: null,
                updated_at: updatedAt,
                state: state ?? null,
                deleted_at: deletedAt ?? null,
                last_event_at: lastEventAt ?? null,
              });
            }
            return { success: true, meta: { changes: 1 } };
          }
          if (/UPDATE machines\s+SET deleted_at = \?, updated_at = \?\s+WHERE org_id = \? AND deleted_at IS NULL/i.test(sql)) {
            const [deletedAt, updatedAt, orgId, ...keepIds] = args;
            const keep = new Set(keepIds);
            let changes = 0;
            for (const row of rows.values()) {
              if (row.org_id === orgId && row.deleted_at == null && !keep.has(row.machine_id)) {
                row.deleted_at = deletedAt;
                row.updated_at = updatedAt;
                changes += 1;
              }
            }
            return { success: true, meta: { changes } };
          }
          return { success: true, meta: { changes: 0 } };
        },
      });
      return {
        all: () => runWithArgs([]).all(),
        bind: (...args) => runWithArgs(args),
      };
    },
    async batch(stmts) {
      const results = [];
      for (const s of stmts) results.push(await s.run());
      return results;
    },
  };
  return db;
}

test("Phase 1: reconcileOrg marks ghosts, revives returned machines, API failure changes nothing", async () => {
  const db = makeStatefulMachineDb([
    { machine_id: "m_ghost", org_id: "org_1", name: "phone", state: "running", deleted_at: null, last_seen: "2026-12-05T00:00:00Z" },
    { machine_id: "m_revive", org_id: "org_1", name: "s555", state: "stopped", deleted_at: "2026-12-05T12:00:00Z", purpose: "Keep me", last_seen: "2026-12-05T12:00:00Z" },
    { machine_id: "m_other_org", org_id: "org_2", name: "fin-box", state: "running", deleted_at: null, last_seen: "2026-12-05T00:00:00Z" },
  ]);
  const accounts = { keys: { org_1: "ibk_1", org_2: "ibk_2" }, orgNames: { org_1: "S555", org_2: "FIN" }, whsecs: [], whsecByOrg: {} };
  const env = { DB: db };

  const origFetch = globalThis.fetch;
  try {
    // 1) API failure changes nothing
    globalThis.fetch = async () => new Response(JSON.stringify({ error: { code: "internal" } }), { status: 500 });
    const failRes = await reconcileOrg(env, "org_1", accounts);
    assert.equal(failRes.ok, false);
    assert.match(failRes.reason ?? "", /500/);
    assert.equal(db.rows.get("m_ghost").deleted_at, null);
    assert.equal(db.rows.get("m_revive").deleted_at, "2026-12-05T12:00:00Z");

    // 2) Network throw changes nothing
    globalThis.fetch = async () => { throw new Error("network down"); };
    const netFail = await reconcileOrg(env, "org_1", accounts);
    assert.equal(netFail.ok, false);
    assert.match(netFail.reason ?? "", /network down/);
    assert.equal(db.rows.get("m_ghost").deleted_at, null);

    // 3) Success: m_revive returned (revived, purpose kept, state updated), m_ghost marked deleted, org_2 untouched
    globalThis.fetch = async () => new Response(JSON.stringify({
      machines: [{ id: "m_revive", name: "s555", state: "stopped" }],
    }), { status: 200 });
    const okRes = await reconcileOrg(env, "org_1", accounts);
    assert.deepEqual(okRes, { ok: true, live: 1, removed: 1, machines: [{ id: "m_revive", name: "s555", state: "stopped" }] });
    assert.ok(db.rows.get("m_ghost").deleted_at);
    assert.equal(db.rows.get("m_revive").deleted_at, null);
    assert.equal(db.rows.get("m_revive").state, "stopped");
    assert.equal(db.rows.get("m_revive").purpose, "Keep me");
    assert.equal(db.rows.get("m_other_org").deleted_at, null);
    assert.equal(await liveMachineCount(env, "org_1"), 1);
    assert.equal(await liveMachineCount(env, "org_2"), 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 1: /machines refresh caps concurrency at 5 and replies 'N live machines, M removed'", async () => {
  /** @type {Record<string, string>} */
  const keys = {};
  /** @type {Record<string, string>} */
  const orgNames = {};
  const initial = [];
  for (let i = 1; i <= 7; i++) {
    const orgId = `org_${i}`;
    keys[orgId] = `ibk_${i}`;
    orgNames[orgId] = `A${i}`;
    initial.push({ machine_id: `m_ghost_${i}`, org_id: orgId, name: `ghost-${i}`, deleted_at: null });
  }
  const db = makeStatefulMachineDb(initial);
  const accounts = { keys, orgNames, whsecs: [], whsecByOrg: {} };

  let active = 0;
  let maxActive = 0;
  /** @type {any} */
  let slackReply = null;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith("https://api.instabox.sh/v1/machines")) {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await new Promise((r) => setTimeout(r, 10));
      active -= 1;
      const key = String(/** @type {any} */ (init?.headers)?.["X-API-Key"] ?? "");
      const idx = key.replace("ibk_", "");
      return new Response(JSON.stringify({ machines: [{ id: `m_live_${idx}`, name: `live-${idx}`, state: "running" }] }), { status: 200 });
    }
    if (String(url) === "https://hooks.slack.com/actions/resp") {
      slackReply = JSON.parse(String(init?.body ?? "{}"));
      return new Response("ok", { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
  try {
    await refreshMachines({ DB: db }, accounts, "https://hooks.slack.com/actions/resp");
    assert.ok(maxActive <= 5, `expected max concurrency <= 5, got ${maxActive}`);
    assert.equal(slackReply.text, "7 live machines, 7 removed");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 1: webhook sandbox.deleted and sandbox.created paths + background reconcile never blocks Slack post", async () => {
  const whsec = "whsec_" + Buffer.from(webcrypto.getRandomValues(new Uint8Array(24))).toString("base64");
  const db = makeStatefulMachineDb([
    { machine_id: "m_old", org_id: "org_test1", name: "phone", state: "running", purpose: "Old phone", deleted_at: null, last_seen: "2026-12-05T00:00:00Z" },
  ]);
  const env = {
    SLACK_URL: "https://hooks.slack.com/services/T000/B000/XXX",
    SLACK_SIGNING_SECRET: "slack_sec",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    INSTABOX_KEYS: JSON.stringify({ org_test1: "ibk_1" }),
    ORG_NAMES: JSON.stringify({ org_test1: "S555" }),
    WHSEC_LIST: whsec,
    DB: db,
  };
  resetAccountsCache();

  const origFetch = globalThis.fetch;
  const slackPosts = [];
  let apiCalls = 0;
  globalThis.fetch = async (url, init) => {
    if (String(url) === env.SLACK_URL) {
      slackPosts.push(JSON.parse(String(init?.body ?? "{}")));
      return new Response("ok", { status: 200 });
    }
    if (String(url).startsWith("https://api.instabox.sh/v1/machines")) {
      apiCalls += 1;
      // Fail on first call (sandbox.deleted) to prove Slack post still succeeds; succeed on second (sandbox.created)
      if (apiCalls === 1) return new Response("boom", { status: 500 });
      return new Response(JSON.stringify({ machines: [{ id: "m_new", name: "s555", state: "creating" }] }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  try {
    // 1) sandbox.deleted sets deleted_at + state and schedules reconcileOrg via waitUntil
    const delPromises = [];
    const delBody = JSON.stringify({
      id: "evt_del",
      type: "sandbox.deleted",
      orgId: "org_test1",
      createdAt: "2026-12-06T10:00:00Z",
      data: { state: "deleted", sandbox: { id: "m_old", name: "phone" } },
    });
    const delRes = await worker.fetch(
      new Request("https://worker.example/", { method: "POST", headers: await signInstabox(delBody, whsec), body: delBody }),
      env,
      { waitUntil: (p) => delPromises.push(p) }
    );
    assert.equal(delRes.status, 200);
    assert.equal(slackPosts.length, 1);
    assert.equal(slackPosts[0].blocks[0].default_collapsed, true);
    await Promise.all(delPromises);
    assert.equal(apiCalls, 1);
    assert.equal(db.rows.get("m_old").deleted_at, "2026-12-06T10:00:00Z");
    assert.equal(db.rows.get("m_old").state, "deleted");

    // 2) sandbox.created clears deleted_at, stores state, and reconciles org
    const createPromises = [];
    const createBody = JSON.stringify({
      id: "evt_cre",
      type: "sandbox.created",
      orgId: "org_test1",
      createdAt: "2026-12-06T10:05:00Z",
      data: { state: "creating", sandbox: { id: "m_new", name: "s555" } },
    });
    const createRes = await worker.fetch(
      new Request("https://worker.example/", { method: "POST", headers: await signInstabox(createBody, whsec), body: createBody }),
      env,
      { waitUntil: (p) => createPromises.push(p) }
    );
    assert.equal(createRes.status, 200);
    await Promise.all(createPromises);
    assert.equal(apiCalls, 2);
    assert.equal(db.rows.get("m_new").deleted_at, null);
    assert.equal(db.rows.get("m_new").state, "creating");
    assert.equal(await liveMachineCount(env, "org_test1"), 1);

    // 3) sandbox.started clears deleted_at (revives if previously marked) and stores state without calling reconcileOrg
    db.rows.get("m_new").deleted_at = "2026-12-06T10:06:00Z";
    const startPromises = [];
    const startBody = JSON.stringify({
      id: "evt_sta",
      type: "sandbox.started",
      orgId: "org_test1",
      createdAt: "2026-12-06T10:07:00Z",
      data: { state: "running", sandbox: { id: "m_new", name: "s555" } },
    });
    const startRes = await worker.fetch(
      new Request("https://worker.example/", { method: "POST", headers: await signInstabox(startBody, whsec), body: startBody }),
      env,
      { waitUntil: (p) => startPromises.push(p) }
    );
    assert.equal(startRes.status, 200);
    await Promise.all(startPromises);
    assert.equal(apiCalls, 2); // not incremented on sandbox.started
    assert.equal(db.rows.get("m_new").deleted_at, null);
    assert.equal(db.rows.get("m_new").state, "running");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 1: reads filter deleted_at IS NULL and /note modal prefills deleted org purpose without saving", async () => {
  const db = makeStatefulMachineDb([
    {
      machine_id: "m_del",
      org_id: "org_1",
      name: "phone",
      purpose: "Android testing lab",
      project: "mobile",
      deleted_at: "2026-12-05T00:00:00Z",
      last_seen: "2026-12-05T00:00:00Z",
    },
    {
      machine_id: "m_live_no_purpose",
      org_id: "org_1",
      name: "s555",
      purpose: "",
      project: null,
      deleted_at: null,
      last_seen: "2026-12-06T00:00:00Z",
    },
    {
      machine_id: "m_live_with_purpose",
      org_id: "org_2",
      name: "fin-box",
      purpose: "Billing DB",
      project: "fin",
      deleted_at: null,
      last_seen: "2026-12-06T01:00:00Z",
    },
  ]);

  const env = {
    DB: db,
    SLACK_SIGNING_SECRET: "slack_sec",
    SLACK_BOT_TOKEN: "xoxb-test",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
  };
  const accountsData = {
    keys: { org_1: "ibk_1", org_2: "ibk_2" },
    orgNames: { org_1: "S555", org_2: "FIN" },
    whsecs: [],
    whsecByOrg: {},
  };

  // Filters hide deleted rows across modal dropdown, /machines, and /note resolution
  const modalMachines = await listMachinesForModal(env);
  assert.deepEqual(modalMachines.map((r) => r.machine_id).sort(), ["m_live_no_purpose", "m_live_with_purpose"]);

  const machinesRes = await handleMachinesCommand(env, accountsData);
  const machinesText = JSON.stringify(machinesRes.blocks);
  assert.doesNotMatch(machinesText, /phone/);
  assert.match(machinesText, /s555/);

  // Submitting note for deleted machine is rejected
  const delSubmit = await (await handleNoteModalSubmission(env, {
    type: "view_submission",
    user: { id: "U1" },
    view: {
      callback_id: "ib_note_modal",
      private_metadata: JSON.stringify({ channel_id: "C1" }),
      state: {
        values: {
          ib_note_machine: { machine_id: { selected_option: { value: "m_del" } } },
          ib_note_project: { project: { value: "" } },
          ib_note_purpose: { purpose: { value: "Nope" } },
          ib_note_notes: { notes: { value: "" } },
        },
      },
    },
  })).json();
  assert.equal(delSubmit.response_action, "errors");
  assert.ok(delSubmit.errors.ib_note_machine);

  // Deleted org purpose prefill (and NOT saved in DB)
  const deletedPurposes = await listDeletedOrgPurposes(env);
  assert.deepEqual(deletedPurposes, { org_1: "Android testing lab" });

  const prefilled = buildNoteModal({
    channelId: "C1",
    machineId: "m_live_no_purpose",
    machines: modalMachines,
    orgNames: accountsData.orgNames,
    deletedPurposes,
  });
  assert.equal(prefilled.blocks[2].element.initial_value, "Android testing lab");
  assert.equal(db.rows.get("m_live_no_purpose").purpose, ""); // not saved

  // Machine that already has purpose keeps its own purpose
  const kept = buildNoteModal({
    channelId: "C1",
    machineId: "m_live_with_purpose",
    machines: modalMachines,
    orgNames: accountsData.orgNames,
    deletedPurposes: { org_2: "Old deleted purpose" },
  });
  assert.equal(kept.blocks[2].element.initial_value, "Billing DB");

  // Modal Slack limits check
  for (const m of [prefilled, kept, buildNoteSavedView({ account: "S555", machineName: "s555", project: null, purpose: "Android testing lab" })]) {
    assert.ok(m.title.text.length <= 24);
    if (m.submit) assert.ok(m.submit.text.length <= 24);
    if (m.close) assert.ok(m.close.text.length <= 24);
    assert.ok(m.blocks.length <= 100);
    if (m.private_metadata) assert.ok(m.private_metadata.length <= 3000);
  }

  // Dropdown selection triggers views.update with prefilled purpose
  const origFetch = globalThis.fetch;
  /** @type {any} */
  let updatedView = null;
  globalThis.fetch = async (url, init) => {
    if (String(url) === "https://slack.com/api/views.update") {
      updatedView = JSON.parse(String(init?.body ?? "{}"));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };
  try {
    resetAccountsCache();
    await handleNoteModalMachineSelect(
      { ...env, ORG_NAMES: JSON.stringify({ org_1: "S555" }), INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_1" }) },
      {
        type: "block_actions",
        user: { id: "U1" },
        view: { id: "V123", callback_id: "ib_note_modal", private_metadata: JSON.stringify({ channel_id: "C1" }) },
        actions: [{ action_id: "machine_id", selected_option: { value: "m_live_no_purpose" } }],
      }
    );
    assert.ok(updatedView);
    assert.equal(updatedView.view_id, "V123");
    assert.equal(updatedView.view.blocks[2].element.initial_value, "Android testing lab");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 1: migrations and schema.sql parse cleanly", async () => {
  const m1 = readFileSync("migrations/0001_baseline.sql", "utf8");
  const m2 = readFileSync("migrations/0002_lifecycle.sql", "utf8");
  const m3 = readFileSync("migrations/0003_last_event_at.sql", "utf8");
  const schema = readFileSync("schema.sql", "utf8");

  assert.match(m1, /CREATE TABLE IF NOT EXISTS accounts/i);
  assert.match(m1, /CREATE TABLE IF NOT EXISTS machines/i);
  assert.equal((m2.match(/ALTER TABLE machines ADD COLUMN/gi) ?? []).length, 2);
  assert.match(m2, /ALTER TABLE machines ADD COLUMN state TEXT;/i);
  assert.match(m2, /ALTER TABLE machines ADD COLUMN deleted_at TEXT;/i);
  assert.match(m2, /CREATE INDEX IF NOT EXISTS .* ON machines\(org_id, deleted_at\);/i);
  assert.match(m2, /CREATE TABLE IF NOT EXISTS actions_log/i);
  assert.match(m3, /ALTER TABLE machines ADD COLUMN last_event_at TEXT;/i);

  assert.match(schema, /state TEXT/i);
  assert.match(schema, /deleted_at TEXT/i);
  assert.match(schema, /last_event_at TEXT/i);
  assert.match(schema, /ON machines\(org_id, deleted_at\)/i);
  assert.match(schema, /CREATE TABLE IF NOT EXISTS actions_log/i);

  // Execute in real SQLite when node:sqlite is available (Node >= 22)
  /** @type {any} */
  let sqliteMod = null;
  try {
    // @ts-ignore optional built-in on Node >= 22
    sqliteMod = await import("node:sqlite");
  } catch {
    sqliteMod = null;
  }
  if (sqliteMod?.DatabaseSync) {
    const dbMig = new sqliteMod.DatabaseSync(":memory:");
    dbMig.exec(m1);
    dbMig.exec(m2);
    dbMig.exec(m3);
    const colsMig = dbMig.prepare("PRAGMA table_info(machines)").all().map((c) => c.name);
    assert.ok(colsMig.includes("state"));
    assert.ok(colsMig.includes("deleted_at"));
    assert.ok(colsMig.includes("last_event_at"));
    const logCols = dbMig.prepare("PRAGMA table_info(actions_log)").all().map((c) => c.name);
    assert.deepEqual(logCols, ["id", "ts", "user_id", "action", "org_id", "machine_id", "target", "ok", "detail"]);
    dbMig.close();

    const dbSchema = new sqliteMod.DatabaseSync(":memory:");
    dbSchema.exec(schema);
    const colsSchema = dbSchema.prepare("PRAGMA table_info(machines)").all().map((c) => c.name);
    assert.deepEqual(colsSchema.sort(), colsMig.sort());
    dbSchema.close();
  }
});

test("Phase 2: snapshot name validation, default name, usage formatting, and modal Slack limits", () => {
  const dt = new Date("2026-12-06T11:23:00Z");
  assert.equal(defaultSnapshotName("E27", dt), "E27-20261206-1123");
  assert.equal(validateSnapshotName(defaultSnapshotName("sn_box", dt)), null);
  assert.equal(validateSnapshotName(defaultSnapshotName("im_box", dt)), null);

  assert.equal(validateSnapshotName("valid.snap_1-a"), null);
  assert.equal(validateSnapshotName("a".repeat(128)), null);
  assert.ok(validateSnapshotName(""));
  assert.ok(validateSnapshotName("a".repeat(129)));
  assert.ok(validateSnapshotName("-starts-dash"));
  assert.ok(validateSnapshotName(".starts-dot"));
  assert.ok(validateSnapshotName("bad space"));
  assert.ok(validateSnapshotName("sn_reserved"));
  assert.ok(validateSnapshotName("im_reserved"));

  assert.deepEqual(formatSnapUsage({ snapshots: 3, limits: { maxSnapshots: 5, unlimited: [] } }), {
    used: 3, max: 5, unlimited: false, atLimit: false, text: "3/5 used",
  });
  assert.deepEqual(formatSnapUsage({ snapshots: 5, limits: { maxSnapshots: 5, unlimited: [] } }), {
    used: 5, max: 5, unlimited: false, atLimit: true, text: "5/5 used",
  });
  assert.deepEqual(formatSnapUsage({ snapshots: 9, limits: { maxSnapshots: 0, unlimited: ["maxSnapshots"] } }), {
    used: 9, max: 0, unlimited: true, atLimit: false, text: "9 used (unlimited)",
  });

  const manyAccounts = Array.from({ length: 120 }, (_, i) => ({ orgId: `org_${i}`, label: `ACC${i}` }));
  const m1 = buildSnapStep1Modal({ channelId: "C1", accounts: manyAccounts });
  assert.equal(m1.blocks[0].element.options.length, 100);

  const mSaveOk = buildSnapSaveModal({
    channelId: "C1",
    orgId: "org_1",
    account: "E27",
    machineId: "m_1",
    machineName: "box-1",
    machineState: "stopped",
    usage: { snapshots: 2, limits: { maxSnapshots: 5, unlimited: [] } },
    defaultName: "E27-20261206-1123",
  });
  assert.match(mSaveOk.blocks[0].text.text, /2\/5 used/);
  assert.equal(mSaveOk.submit?.text, "Save");
  assert.equal(mSaveOk.blocks[1].element.initial_value, "E27-20261206-1123");

  const mSaveBlocked = buildSnapSaveModal({
    channelId: "C1",
    orgId: "org_1",
    account: "E27",
    machineId: "m_1",
    machineName: "box-1",
    usage: { snapshots: 5, limits: { maxSnapshots: 5, unlimited: [] } },
  });
  assert.equal(mSaveBlocked.submit, undefined);
  assert.match(mSaveBlocked.blocks[1].text.text, /5\/5 used/);
  assert.match(mSaveBlocked.blocks[1].text.text, /Delete snapshot/);

  const manySnaps = Array.from({ length: 120 }, (_, i) => ({ id: `sn_${i}`, name: `snap-${i}`, status: i % 2 ? "ready" : "pending" }));
  const mDel = buildSnapDeleteModal({
    channelId: "C1",
    orgId: "org_1",
    account: "E27",
    snapshots: manySnaps,
    usage: { snapshots: 5, limits: { maxSnapshots: 5, unlimited: [] } },
  });
  assert.equal(mDel.blocks[1].element.options.length, 100);
  assert.match(mDel.blocks[1].element.options[0].text.text, /snap-0 \(pending\)/);

  const mDone = buildSnapResultView({ title: "Save snapshot", account: "E27", targetName: "snap-1", message: "Done" });
  for (const v of [m1, mSaveOk, mSaveBlocked, mDel, mDone]) {
    assert.ok(v.title.text.length <= 24);
    if (v.submit) assert.ok(v.submit.text.length <= 24);
    if (v.close) assert.ok(v.close.text.length <= 24);
    assert.ok(v.blocks.length <= 100);
    if (v.private_metadata) assert.ok(v.private_metadata.length <= 3000);
  }
});

test("Phase 2: /snap modal open, Step 1 Save/Delete routing, 5/5 limit block, Save 201/202 & Delete X-Confirm-Delete + actions_log", async () => {
  const signingSecret = "slack_sec";
  /** @type {any[]} */
  const actionLogs = [];
  const fakeDb = {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            run: async () => {
              if (/INSERT INTO actions_log/i.test(sql)) {
                actionLogs.push(args);
              }
              return { success: true };
            },
          };
        },
      };
    },
  };
  const env = {
    SLACK_SIGNING_SECRET: signingSecret,
    SLACK_BOT_TOKEN: "xoxb-test",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    ORG_NAMES: JSON.stringify({ org_1: "E27" }),
    INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_snap_1" }),
    DB: fakeDb,
  };
  resetAccountsCache();

  const origFetch = globalThis.fetch;
  try {
    // 1) /snap opens Modal 1
    /** @type {any} */
    let opened = null;
    globalThis.fetch = async (url, init) => {
      if (String(url) === "https://slack.com/api/views.open") {
        opened = JSON.parse(String(init?.body ?? "{}"));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const slashBody = new URLSearchParams({ command: "/snap", text: "", user_id: "U1", channel_id: "C1", trigger_id: "trig_snap" }).toString();
    const slashRes = await worker.fetch(
      new Request("https://worker.example/slack", { method: "POST", headers: await signSlack(slashBody, signingSecret), body: slashBody }),
      env,
      { waitUntil() {} }
    );
    assert.equal(slashRes.status, 200);
    assert.equal(await slashRes.text(), "");
    assert.equal(opened?.view?.callback_id, "ib_snap_step1");

    // 2) Step 1 authorization check
    const unauthStep1 = await (await handleSnapStep1Submission(env, {
      type: "view_submission",
      user: { id: "U99" },
      view: { callback_id: "ib_snap_step1", private_metadata: JSON.stringify({ channel_id: "C1" }), state: { values: {} } },
    })).json();
    assert.equal(unauthStep1.response_action, "errors");

    // 3) Step 1 Save at 5/5 snapshot limit -> blocked with Delete hint
    globalThis.fetch = async (url) => {
      if (String(url).includes("/v1/machines")) {
        return new Response(JSON.stringify({ machines: [{ id: "m_1", name: "e27-box", state: "stopped" }] }), { status: 200 });
      }
      if (String(url).includes("/v1/usage")) {
        return new Response(JSON.stringify({ snapshots: 5, limits: { maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const atLimitRes = await (await handleSnapStep1Submission(env, {
      type: "view_submission",
      user: { id: "U1" },
      view: {
        callback_id: "ib_snap_step1",
        private_metadata: JSON.stringify({ channel_id: "C1" }),
        state: {
          values: {
            ib_snap_account: { org_id: { selected_option: { value: "org_1" } } },
            ib_snap_action: { action: { selected_option: { value: "save" } } },
          },
        },
      },
    })).json();
    assert.equal(atLimitRes.response_action, "errors");
    assert.match(atLimitRes.errors.ib_snap_action, /5\/5 used/);
    assert.match(atLimitRes.errors.ib_snap_action, /Delete/);

    // 4) Step 1 Save when 2/5 used -> response_action update to Save modal
    globalThis.fetch = async (url) => {
      if (String(url).includes("/v1/machines")) {
        return new Response(JSON.stringify({ machines: [{ id: "m_1", name: "e27-box", state: "stopped" }] }), { status: 200 });
      }
      if (String(url).includes("/v1/usage")) {
        return new Response(JSON.stringify({ snapshots: 2, limits: { maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const saveStep2 = await (await handleSnapStep1Submission(env, {
      type: "view_submission",
      user: { id: "U1" },
      view: {
        callback_id: "ib_snap_step1",
        private_metadata: JSON.stringify({ channel_id: "C1" }),
        state: {
          values: {
            ib_snap_account: { org_id: { selected_option: { value: "org_1" } } },
            ib_snap_action: { action: { selected_option: { value: "save" } } },
          },
        },
      },
    })).json();
    assert.equal(saveStep2.response_action, "update");
    assert.equal(saveStep2.view.callback_id, "ib_snap_save");
    assert.match(saveStep2.view.blocks[0].text.text, /2\/5 used/);
    assert.match(saveStep2.view.blocks[1].element.initial_value, /^E27-\d{8}-\d{4}$/);

    // 5) Step 1 Delete -> response_action update to Delete modal
    globalThis.fetch = async (url) => {
      if (String(url).includes("/v1/snapshots")) {
        return new Response(JSON.stringify({ snapshots: [{ id: "sn_1", name: "old-snap", status: "ready", orgId: "org_1" }] }), { status: 200 });
      }
      if (String(url).includes("/v1/usage")) {
        return new Response(JSON.stringify({ snapshots: 2, limits: { maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const delStep2 = await (await handleSnapStep1Submission(env, {
      type: "view_submission",
      user: { id: "U1" },
      view: {
        callback_id: "ib_snap_step1",
        private_metadata: JSON.stringify({ channel_id: "C1" }),
        state: {
          values: {
            ib_snap_account: { org_id: { selected_option: { value: "org_1" } } },
            ib_snap_action: { action: { selected_option: { value: "delete" } } },
          },
        },
      },
    })).json();
    assert.equal(delStep2.response_action, "update");
    assert.equal(delStep2.view.callback_id, "ib_snap_delete");
    assert.equal(delStep2.view.blocks[1].element.options[0].text.text, "old-snap (ready)");

    // 6) Save submit validation + 201 done + 202 pending + quota_exceeded + 403 scope mapping
    const makeSaveSubmit = (name, viewId = "V_SAVE_1") => ({
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: viewId,
        callback_id: "ib_snap_save",
        private_metadata: JSON.stringify({ channel_id: "C1", org_id: "org_1", machine_id: "m_1", machine_name: "e27-box" }),
        state: {
          values: {
            ib_snap_name: { name: { value: name } },
            ib_snap_desc: { description: { value: "Checkpoint" } },
          },
        },
      },
    });

    const badName = await (await handleSnapSaveSubmission(env, makeSaveSubmit("sn_bad"))).json();
    assert.equal(badName.response_action, "errors");
    assert.match(badName.errors.ib_snap_name, /sn_ or im_/);

    /** @type {any} */
    let lastSaveReq = null;
    globalThis.fetch = async (url, init) => {
      lastSaveReq = { url: String(url), headers: init?.headers, body: JSON.parse(String(init?.body ?? "{}")) };
      return new Response(JSON.stringify({ id: "sn_new1", name: "e27-snap", status: "ready" }), { status: 201 });
    };
    const saved201 = await (await handleSnapSaveSubmission(env, makeSaveSubmit("e27-snap", "V_201"))).json();
    assert.equal(saved201.response_action, "update");
    assert.match(saved201.view.blocks[0].text.text, /201 done/);
    assert.equal(lastSaveReq.headers["Idempotency-Key"], "slack-snap-save-V_201");
    assert.equal(actionLogs.at(-1)[2], "snapshot.save");
    assert.equal(actionLogs.at(-1)[6], 1);

    globalThis.fetch = async () => new Response(JSON.stringify({ id: "sn_new2", name: "e27-snap-2", status: "pending" }), { status: 202 });
    const saved202 = await (await handleSnapSaveSubmission(env, makeSaveSubmit("e27-snap-2", "V_202"))).json();
    assert.equal(saved202.response_action, "update");
    assert.match(saved202.view.blocks[0].text.text, /202 pending/);

    globalThis.fetch = async () => new Response(JSON.stringify({ error: { code: "quota_exceeded" } }), { status: 429 });
    const quotaErr = await (await handleSnapSaveSubmission(env, makeSaveSubmit("e27-snap-3", "V_Q"))).json();
    assert.equal(quotaErr.response_action, "errors");
    assert.match(quotaErr.errors.ib_snap_name, /quota_exceeded/);
    assert.match(quotaErr.errors.ib_snap_name, /Delete snapshot/);

    globalThis.fetch = async () => new Response(JSON.stringify({ error: { code: "missing_scope" } }), { status: 403 });
    const save403 = await (await handleSnapSaveSubmission(env, makeSaveSubmit("e27-snap-4", "V_403"))).json();
    assert.equal(save403.response_action, "errors");
    assert.match(save403.errors.ib_snap_name, /images:write/);

    // 7) Delete submit: mismatch blocked, exact name sends X-Confirm-Delete + Idempotency-Key, 403 maps images:delete
    const makeDelSubmit = (confirmName, viewId = "V_DEL_1") => ({
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: viewId,
        callback_id: "ib_snap_delete",
        private_metadata: JSON.stringify({ channel_id: "C1", org_id: "org_1" }),
        state: {
          values: {
            ib_snap_pick: { snapshot_id: { selected_option: { value: "sn_1" } } },
            ib_snap_confirm: { confirm_name: { value: confirmName } },
          },
        },
      },
    });

    let deleteCalled = false;
    globalThis.fetch = async (url, init) => {
      if (init?.method === "GET") {
        return new Response(JSON.stringify({ id: "sn_1", name: "old-snap", status: "ready" }), { status: 200 });
      }
      deleteCalled = true;
      return new Response(null, { status: 204 });
    };
    const mismatch = await (await handleSnapDeleteSubmission(env, makeDelSubmit("wrong-name"))).json();
    assert.equal(mismatch.response_action, "errors");
    assert.equal(deleteCalled, false);

    /** @type {any} */
    let delReq = null;
    globalThis.fetch = async (url, init) => {
      if (init?.method === "GET") {
        return new Response(JSON.stringify({ id: "sn_1", name: "old-snap", status: "ready" }), { status: 200 });
      }
      delReq = { url: String(url), method: init?.method, headers: init?.headers };
      return new Response(null, { status: 204 });
    };
    const delOk = await (await handleSnapDeleteSubmission(env, makeDelSubmit("old-snap", "V_DEL_OK"))).json();
    assert.equal(delOk.response_action, "update");
    assert.equal(delReq.method, "DELETE");
    assert.equal(delReq.headers["X-Confirm-Delete"], "old-snap");
    assert.equal(delReq.headers["Idempotency-Key"], "slack-snap-del-V_DEL_OK");
    assert.equal(actionLogs.at(-1)[2], "snapshot.delete");
    assert.equal(actionLogs.at(-1)[6], 1);

    globalThis.fetch = async (url, init) => {
      if (init?.method === "GET") {
        return new Response(JSON.stringify({ id: "sn_1", name: "old-snap", status: "ready" }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: { code: "missing_scope" } }), { status: 403 });
    };
    const del403 = await (await handleSnapDeleteSubmission(env, makeDelSubmit("old-snap", "V_DEL_403"))).json();
    assert.equal(del403.response_action, "errors");
    assert.match(del403.errors.ib_snap_confirm, /images:delete/);
    assert.equal(actionLogs.at(-1)[6], 0);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 3: machine name validation, usage formatting, and /create modal Slack limits", () => {
  assert.equal(validateMachineName("a"), null);
  assert.equal(validateMachineName("dev-box-1"), null);
  assert.equal(validateMachineName("a".repeat(63)), null);
  assert.ok(validateMachineName(""));
  assert.ok(validateMachineName("DevBox"));
  assert.ok(validateMachineName("-bad"));
  assert.ok(validateMachineName("bad_name"));
  assert.ok(validateMachineName("a".repeat(64)));

  assert.deepEqual(formatMachineUsage({ machines: 0, limits: { maxMachines: 1, unlimited: [] } }), {
    used: 0, max: 1, unlimited: false, atLimit: false, text: "0/1 used",
  });
  assert.deepEqual(formatMachineUsage({ machines: 1, limits: { maxMachines: 1, unlimited: [] } }), {
    used: 1, max: 1, unlimited: false, atLimit: true, text: "1/1 used",
  });
  assert.deepEqual(formatMachineUsage({ machines: 2, limits: { maxMachines: 0, unlimited: ["maxMachines"] } }), {
    used: 2, max: 0, unlimited: true, atLimit: false, text: "2 used (unlimited)",
  });

  const emptyModal = buildCreateStep1Modal({ channelId: "C1", freeAccounts: [] });
  assert.equal(emptyModal.submit, undefined);

  const manyAccounts = Array.from({ length: 120 }, (_, i) => ({ orgId: `org_${i}`, label: `A${i}` }));
  const m1 = buildCreateStep1Modal({ channelId: "C1", accounts: manyAccounts, liveCounts: { org_0: 1 } });
  assert.equal(m1.blocks[1].element.options.length, 100);
  assert.equal(m1.blocks[1].element.options[0].text.text, "A0 (has machine)");
  assert.match(m1.blocks[0].text.text, /1 machine per account/i);

  const manySnaps = Array.from({ length: 120 }, (_, i) => ({ id: `sn_${i}`, name: `snap-${i}`, status: "ready" }));
  const m2 = buildCreateSnapshotModal({
    channelId: "C1",
    orgId: "org_1",
    account: "E27",
    name: "dev-1",
    snapshots: manySnaps,
    usage: { machines: 0, limits: { maxMachines: 1, unlimited: [] } },
  });
  assert.equal(m2.blocks[1].element.options.length, 100);
  assert.match(m2.blocks[0].text.text, /0\/1 used/);

  const mDone = buildCreateResultView({ account: "E27", machineName: "dev-1", machineId: "m_1", message: "Requested" });
  for (const v of [emptyModal, m1, m2, mDone]) {
    assert.ok(v.title.text.length <= 24);
    if (v.submit) assert.ok(v.submit.text.length <= 24);
    if (v.close) assert.ok(v.close.text.length <= 24);
    assert.ok(v.blocks.length <= 100);
    if (v.private_metadata) assert.ok(v.private_metadata.length <= 3000);
  }
});

test("Phase 3: /create account filtering, 1-per-account API guard, POST without size/disk, D1 upsert, snapshot path, timeout & errors", async () => {
  const signingSecret = "slack_sec";
  /** @type {Map<string, any>} */
  const machineRows = new Map([
    ["m_busy", { machine_id: "m_busy", org_id: "org_busy", name: "busy-box", deleted_at: null }],
    ["m_old_del", { machine_id: "m_old_del", org_id: "org_free", name: "old-box", deleted_at: "2026-12-05T00:00:00Z" }],
  ]);
  /** @type {any[]} */
  const actionLogs = [];

  const db = {
    prepare(sql) {
      const exec = (args = []) => ({
        all: async () => {
          if (/GROUP BY org_id/i.test(sql)) {
            /** @type {Record<string, number>} */
            const counts = {};
            for (const r of machineRows.values()) {
              if (r.deleted_at == null) counts[r.org_id] = (counts[r.org_id] ?? 0) + 1;
            }
            return { results: Object.entries(counts).map(([org_id, cnt]) => ({ org_id, cnt })) };
          }
          return { results: [] };
        },
        run: async () => {
          if (/INSERT INTO actions_log/i.test(sql)) {
            actionLogs.push(args);
          } else if (/INSERT INTO machines/i.test(sql)) {
            const [machine_id, org_id, name, first_seen, last_seen, updated_by, updated_at, state] = args;
            machineRows.set(machine_id, { machine_id, org_id, name, first_seen, last_seen, updated_by, updated_at, state, deleted_at: null });
          }
          return { success: true };
        },
      });
      return { all: () => exec([]).all(), bind: (...args) => exec(args) };
    },
  };

  const env = {
    SLACK_SIGNING_SECRET: signingSecret,
    SLACK_BOT_TOKEN: "xoxb-test",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    ORG_NAMES: JSON.stringify({ org_busy: "E27", org_free: "S555" }),
    INSTABOX_KEYS: JSON.stringify({ org_busy: "ibk_busy", org_free: "ibk_free" }),
    DB: db,
  };
  resetAccountsCache();

  const origFetch = globalThis.fetch;
  try {
    // 1) /create opens modal listing ALL accounts with keys, tagging org_busy as "has machine"
    /** @type {any} */
    let opened = null;
    globalThis.fetch = async (url, init) => {
      if (String(url) === "https://slack.com/api/views.open") {
        opened = JSON.parse(String(init?.body ?? "{}"));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const slashBody = new URLSearchParams({ command: "/create", text: "", user_id: "U1", channel_id: "C1", trigger_id: "trig_c" }).toString();
    const slashRes = await worker.fetch(
      new Request("https://worker.example/slack", { method: "POST", headers: await signSlack(slashBody, signingSecret), body: slashBody }),
      env,
      { waitUntil() {} }
    );
    assert.equal(slashRes.status, 200);
    assert.equal(opened?.view?.callback_id, "ib_create_step1");
    assert.deepEqual(opened.view.blocks[1].element.options.map((o) => o.value), ["org_busy", "org_free"]);
    assert.equal(opened.view.blocks[1].element.options[0].text.text, "E27 (has machine)");
    assert.equal(opened.view.blocks[1].element.options[1].text.text, "S555");

    // 2) Authorization check + invalid name check
    const unauth = await (await handleCreateStep1Submission(env, {
      type: "view_submission",
      user: { id: "U99" },
      view: { callback_id: "ib_create_step1", private_metadata: JSON.stringify({ channel_id: "C1" }), state: { values: {} } },
    })).json();
    assert.equal(unauth.response_action, "errors");

    const makeStep1 = (name, source = "template", viewId = "V_C1", orgId = "org_free") => ({
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: viewId,
        callback_id: "ib_create_step1",
        private_metadata: JSON.stringify({ channel_id: "C1" }),
        state: {
          values: {
            ib_create_account: { org_id: { selected_option: { value: orgId } } },
            ib_create_name: { name: { value: name } },
            ib_create_source: { source: { selected_option: { value: source } } },
          },
        },
      },
    });

    const badName = await (await handleCreateStep1Submission(env, makeStep1("Bad_Name"))).json();
    assert.equal(badName.response_action, "errors");
    assert.ok(badName.errors.ib_create_name);

    // 3) API authoritative guard refuses when API says machine already exists (even if D1 thought 0)
    let postAttempted = false;
    globalThis.fetch = async (url, init) => {
      if (init?.method === "POST") postAttempted = true;
      if (String(url).includes("/v1/machines")) {
        return new Response(JSON.stringify({ machines: [{ id: "m_existing", name: "x" }] }), { status: 200 });
      }
      if (String(url).includes("/v1/usage")) {
        return new Response(JSON.stringify({ machines: 1, limits: { maxMachines: 1, unlimited: [] } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const alreadyExists = await (await handleCreateStep1Submission(env, makeStep1("new-box", "template", "V_GUARD"))).json();
    assert.equal(alreadyExists.response_action, "errors");
    assert.match(alreadyExists.errors.ib_create_account, /already has a machine \(1\/1 used\)/);
    assert.equal(postAttempted, false);
    assert.equal(actionLogs.at(-1)[2], "machine.create");
    assert.equal(actionLogs.at(-1)[6], 0);

    // 4) Template default create success: Idempotency-Key slack-create-<viewId>, NO size/disk fields, upserts machines row
    /** @type {any} */
    let createReq = null;
    globalThis.fetch = async (url, init) => {
      if (String(url).includes("/v1/machines") && init?.method === "POST") {
        createReq = { headers: init?.headers, body: JSON.parse(String(init?.body ?? "{}")) };
        return new Response(JSON.stringify({ id: "op_1", machineId: "m_created1", type: "create", state: "queued" }), { status: 202 });
      }
      if (String(url).includes("/v1/machines")) {
        return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      }
      if (String(url).includes("/v1/usage")) {
        return new Response(JSON.stringify({ machines: 0, limits: { maxMachines: 1, unlimited: [] } }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const created = await (await handleCreateStep1Submission(env, makeStep1("new-box", "template", "V_CREATE_1"))).json();
    assert.equal(created.response_action, "update");
    assert.equal(createReq.headers["Idempotency-Key"], "slack-create-V_CREATE_1");
    assert.deepEqual(createReq.body, { name: "new-box" });
    assert.equal("vcpus" in createReq.body, false);
    assert.equal("memMiB" in createReq.body, false);
    assert.equal("persistentDiskGiB" in createReq.body, false);
    assert.equal(machineRows.get("m_created1")?.name, "new-box");
    assert.equal(machineRows.get("m_created1")?.deleted_at, null);
    assert.equal(actionLogs.at(-1)[6], 1);

    // 5) From snapshot -> Step 2 lists snapshots, then Step 2 submit creates with snapshotId & no size/disk
    globalThis.fetch = async (url) => {
      if (String(url).includes("/v1/machines")) return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      if (String(url).includes("/v1/usage")) return new Response(JSON.stringify({ machines: 0, limits: { maxMachines: 1, unlimited: [] } }), { status: 200 });
      if (String(url).includes("/v1/snapshots")) {
        return new Response(JSON.stringify({ snapshots: [{ id: "sn_ready1", name: "base-snap", status: "ready", orgId: "org_free" }] }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const step2Res = await (await handleCreateStep1Submission(env, makeStep1("snap-box", "snapshot", "V_SNAP_FLOW"))).json();
    assert.equal(step2Res.response_action, "update");
    assert.equal(step2Res.view.callback_id, "ib_create_snap");
    assert.match(step2Res.view.blocks[0].text.text, /0\/1 used/);
    assert.equal(step2Res.view.blocks[1].element.options[0].text.text, "base-snap (ready)");

    /** @type {any} */
    let snapCreateReq = null;
    globalThis.fetch = async (url, init) => {
      if (String(url).includes("/v1/machines") && init?.method === "POST") {
        snapCreateReq = { headers: init?.headers, body: JSON.parse(String(init?.body ?? "{}")) };
        return new Response(JSON.stringify({ id: "op_2", machineId: "m_created2", type: "create", state: "queued" }), { status: 202 });
      }
      if (String(url).includes("/v1/machines")) return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      if (String(url).includes("/v1/usage")) return new Response(JSON.stringify({ machines: 0, limits: { maxMachines: 1, unlimited: [] } }), { status: 200 });
      return new Response("not found", { status: 404 });
    };
    const snapCreated = await (await handleCreateSnapSubmission(env, {
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: "V_SNAP_FLOW",
        callback_id: "ib_create_snap",
        private_metadata: step2Res.view.private_metadata,
        state: { values: { ib_create_snapshot: { snapshot_id: { selected_option: { value: "sn_ready1" } } } } },
      },
    })).json();
    assert.equal(snapCreated.response_action, "update");
    assert.equal(snapCreateReq.headers["Idempotency-Key"], "slack-create-V_SNAP_FLOW");
    assert.deepEqual(snapCreateReq.body, { name: "snap-box", snapshotId: "sn_ready1" });
    assert.equal(machineRows.get("m_created2")?.name, "snap-box");

    // 6) Timeout on POST -> "requested, watch for the card" + 403 maps machines:write
    globalThis.fetch = async (url, init) => {
      if (init?.method === "POST") {
        const err = new Error("aborted");
        err.name = "AbortError";
        throw err;
      }
      if (String(url).includes("/v1/machines")) return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      if (String(url).includes("/v1/usage")) return new Response(JSON.stringify({ machines: 0, limits: { maxMachines: 1, unlimited: [] } }), { status: 200 });
      return new Response("not found", { status: 404 });
    };
    const timedOutRes = await (await handleCreateStep1Submission(env, makeStep1("slow-box", "template", "V_TO"))).json();
    assert.equal(timedOutRes.response_action, "update");
    assert.match(timedOutRes.view.blocks[0].text.text, /requested.*watch.*card/i);

    globalThis.fetch = async (url, init) => {
      if (init?.method === "POST") return new Response(JSON.stringify({ error: { code: "missing_scope" } }), { status: 403 });
      if (String(url).includes("/v1/machines")) return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      if (String(url).includes("/v1/usage")) return new Response(JSON.stringify({ machines: 0, limits: { maxMachines: 1, unlimited: [] } }), { status: 200 });
      return new Response("not found", { status: 404 });
    };
    const err403 = await (await handleCreateStep1Submission(env, makeStep1("perm-box", "template", "V_403"))).json();
    assert.equal(err403.response_action, "errors");
    assert.match(err403.errors.ib_create_account, /machines:write/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 5: validation, org resolution, redaction, 25-account multi_static_select picker, and modal limits", () => {
  // Label / API key / whsec validation
  assert.equal(validateAccountLabelSyntax("E27"), null);
  assert.equal(validateAccountLabelSyntax("Team Box_1-a"), null);
  assert.ok(validateAccountLabelSyntax(""));
  assert.ok(validateAccountLabelSyntax("bad!label"));
  assert.ok(validateAccountLabelSyntax("a".repeat(31)));

  assert.equal(validateApiKeyInput("ibk_abcDEF_123-xyz"), null);
  assert.ok(validateApiKeyInput(""));
  assert.ok(validateApiKeyInput("not_ibk_123"));
  assert.ok(validateApiKeyInput("ibk_has space"));
  assert.ok(validateApiKeyInput("ibk_" + "a".repeat(197)));

  assert.equal(validateWhsecInput(""), null);
  assert.equal(validateWhsecInput("whsec_abc123+/="), null);
  assert.ok(validateWhsecInput("bad_secret"));
  assert.ok(validateWhsecInput("whsec_has space"));

  // Org resolution: pinned orgId vs multiple orgs
  assert.deepEqual(
    resolveOrgCandidates({ orgId: "org_ws1", org: { id: "org_ws1", name: "WS", tier: "pro", kind: "workspace" } }, { orgs: [{ id: "org_p1" }, { id: "org_ws1", name: "WS" }] }, {}),
    [{ id: "org_ws1", name: "WS", tier: "pro", kind: "workspace" }]
  );
  assert.equal(
    resolveOrgCandidates({}, { orgs: [{ id: "org_p1", name: "Personal" }, { id: "org_w1", name: "Work" }] }, {}).length,
    2
  );

  // Redaction helper + safeLog / safeError
  assert.equal(
    redactSecrets("failed with ibk_secret_XYZ-123 and whsec_abc+/=123"),
    "failed with ibk_[REDACTED] and whsec_[REDACTED]"
  );
  const origLog = console.log;
  const origErr = console.error;
  /** @type {string[]} */
  const logged = [];
  console.log = (...args) => logged.push(args.join(" "));
  console.error = (...args) => logged.push(args.join(" "));
  try {
    safeLog("key ibk_my_real_token_99");
    safeError("sec whsec_my_real_whsec_99==");
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
  assert.ok(logged.every((line) => !line.includes("ibk_my_real_token_99") && !line.includes("whsec_my_real_whsec_99")));

  // 25-account picker (multi_static_select, sorted by sort_order, max 100)
  /** @type {Record<string, string>} */
  const keys25 = {};
  /** @type {Record<string, string>} */
  const names25 = {};
  /** @type {Record<string, number>} */
  const orders25 = {};
  for (let i = 0; i < 25; i++) {
    const orgId = `org_a${i}`;
    keys25[orgId] = `ibk_fake_${i}`;
    names25[orgId] = `ACCT_${String(25 - i).padStart(2, "0")}`;
    orders25[orgId] = (25 - i) * 10;
  }
  const picker25 = accountPicker({ keys: keys25, orgNames: names25, whsecs: [], whsecByOrg: {}, sortOrders: orders25 });
  assert.equal(picker25.block_id, "ib_menu");
  assert.equal(picker25.elements[0].action_id, "ib_pick");
  assert.equal(picker25.elements[0].type, "multi_static_select");
  assert.equal(picker25.elements[0].options.length, 25);
  assert.equal(picker25.elements[0].options[0].text.text, "ACCT_01"); // lowest sort_order (10) first
  assert.equal(picker25.elements[0].options[24].text.text, "ACCT_25");
  assert.deepEqual(
    pickedOrgs({ state: { values: { ib_menu: { ib_pick: { selected_options: [{ value: "org_a0" }, { value: "org_a24" }] } } } } }),
    ["org_a0", "org_a24"]
  );

  // 120-account picker caps at 100
  /** @type {Record<string, string>} */
  const keys120 = {};
  /** @type {Record<string, string>} */
  const names120 = {};
  for (let i = 0; i < 120; i++) {
    keys120[`org_m${i}`] = `ibk_fake_${i}`;
    names120[`org_m${i}`] = `M${i}`;
  }
  const picker120 = accountPicker({ keys: keys120, orgNames: names120, whsecs: [], whsecByOrg: {} });
  assert.equal(picker120.elements[0].options.length, 100);

  // Modal JSON limits for all /add views
  const addM = buildAddModal({ channelId: "C1" });
  assert.deepEqual(JSON.parse(addM.private_metadata), { channel_id: "C1" });
  assert.equal(addM.blocks[0].type, "context");
  assert.match(addM.blocks[0].elements[0].text, /The key is sent through Slack\. Use a scoped key\. It is not posted in the channel\./);
  assert.equal(addM.blocks[4].element.initial_options[0].value, "create");

  const manyOrgs = Array.from({ length: 120 }, (_, i) => ({ id: `org_${i}`, name: `Org ${i}`, tier: "free", kind: "personal" }));
  const pickM = buildAddPickOrgModal({
    channelId: "C1",
    label: "WORK",
    candidates: manyOrgs,
    keyEnc: "iv:ct",
    whsecEnc: null,
    createWebhook: true,
    usageSummary: "machines 0/1, snapshots 0/5",
  });
  assert.equal(pickM.blocks[1].element.options.length, 100);
  const confM = buildAddConfirmReplaceModal({
    channelId: "C1",
    orgId: "org_1",
    existingLabel: "E27",
    nextLabel: "E27",
    keyEnc: "iv:ct",
    whsecEnc: null,
    createWebhook: false,
    usageSummary: "machines 0/1, snapshots 0/5",
  });
  const workM = buildAddWorkingView({ label: "E27", orgId: "org_1", isRotation: false });
  const doneM = buildAddResultView({
    label: "E27",
    orgId: "org_1",
    isRotation: false,
    usageSummary: "machines 0/1, snapshots 0/5",
    webhookStatus: "created",
    testResult: "queued (202)",
    liveMachines: 1,
  });
  for (const v of [addM, pickM, confM, workM, doneM]) {
    assert.ok(v.title.text.length <= 24);
    if (v.submit) assert.ok(v.submit.text.length <= 24);
    if (v.close) assert.ok(v.close.text.length <= 24);
    assert.ok(v.blocks.length <= 100);
    if (v.private_metadata) assert.ok(v.private_metadata.length <= 3000);
  }
});

test("Phase 5: /add end-to-end (missing env, auth, 1 org, webhook create+test+reconcile, multi-org ciphertext, errors, rotation, label clash, redaction)", async () => {
  const signingSecret = "slack_sec";
  const encKey = makeTestKey();
  const existingKeyEnc = await encryptSecret("ibk_old_key_12345", encKey);
  const existingWhsecEnc = await encryptSecret("whsec_old_secret_12345==", encKey);

  /** @type {Map<string, any>} */
  const accountRows = new Map([
    ["org_existing", { org_id: "org_existing", label: "E27", sort_order: 10, enabled: 1, api_key_enc: existingKeyEnc, whsec_enc: existingWhsecEnc }],
  ]);
  /** @type {Map<string, any>} */
  const machineRows = new Map();
  /** @type {any[]} */
  const actionLogs = [];

  const db = {
    prepare(sql) {
      const exec = (args = []) => ({
        all: async () => {
          if (/SELECT COALESCE\(MAX\(sort_order\), 0\)/i.test(sql)) {
            let maxOrder = 0;
            for (const r of accountRows.values()) maxOrder = Math.max(maxOrder, Number(r.sort_order ?? 0));
            return { results: [{ max_order: maxOrder }] };
          }
          if (/FROM accounts/i.test(sql)) {
            return {
              results: [...accountRows.values()].sort((a, b) => a.sort_order - b.sort_order || a.label.localeCompare(b.label)),
            };
          }
          return { results: [] };
        },
        run: async () => {
          if (/INSERT INTO accounts/i.test(sql)) {
            const [org_id, label, sort_order, api_key_enc, whsec_enc, created_at, updated_at] = args;
            const prev = accountRows.get(org_id);
            accountRows.set(org_id, {
              org_id,
              label,
              sort_order: prev ? prev.sort_order : sort_order,
              enabled: 1,
              api_key_enc,
              whsec_enc: whsec_enc ?? prev?.whsec_enc ?? null,
              created_at: prev?.created_at ?? created_at,
              updated_at,
            });
          } else if (/UPDATE accounts SET whsec_enc = \?/i.test(sql)) {
            const [whsec_enc, updated_at, org_id] = args;
            const prev = accountRows.get(org_id);
            if (prev) {
              prev.whsec_enc = whsec_enc;
              prev.updated_at = updated_at;
            }
          } else if (/INSERT INTO actions_log/i.test(sql)) {
            actionLogs.push(args);
          } else if (/INSERT INTO machines/i.test(sql)) {
            const [machine_id, org_id, name, first_seen, last_started, last_seen, updated_at, state, deleted_at] = args;
            machineRows.set(machine_id, { machine_id, org_id, name, first_seen, last_started, last_seen, updated_at, state, deleted_at });
          }
          return { success: true, meta: { changes: 0 } };
        },
      });
      return { all: () => exec([]).all(), bind: (...args) => exec(args) };
    },
  };

  const baseEnv = {
    SLACK_SIGNING_SECRET: signingSecret,
    SLACK_BOT_TOKEN: "xoxb-test",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    ENCRYPTION_KEY: encKey,
    PUBLIC_URL: "https://relay.example.com",
    DB: db,
  };

  const makeSlash = async (params) => {
    const body = new URLSearchParams(params).toString();
    return new Request("https://relay.example.com/slack", { method: "POST", headers: await signSlack(body, signingSecret), body });
  };

  // 1) Missing ENCRYPTION_KEY or SLACK_BOT_TOKEN or unauthorized user
  resetAccountsCache();
  const unauthSlash = await (await worker.fetch(await makeSlash({ command: "/add", user_id: "U99", channel_id: "C1" }), baseEnv, { waitUntil() {} })).json();
  assert.match(unauthSlash.text, /not on the allowed list/i);

  const noEncSlash = await (await worker.fetch(await makeSlash({ command: "/add", user_id: "U1", channel_id: "C1" }), { ...baseEnv, ENCRYPTION_KEY: "" }, { waitUntil() {} })).json();
  assert.match(noEncSlash.text, /ENCRYPTION_KEY/i);

  const noBotSlash = await (await worker.fetch(await makeSlash({ command: "/add", user_id: "U1", channel_id: "C1" }), { ...baseEnv, SLACK_BOT_TOKEN: "" }, { waitUntil() {} })).json();
  assert.match(noBotSlash.text, /SLACK_BOT_TOKEN/i);

  const origFetch = globalThis.fetch;
  const origLog = console.log;
  const origErr = console.error;
  /** @type {string[]} */
  const allConsole = [];
  console.log = (...args) => allConsole.push(args.join(" "));
  console.error = (...args) => allConsole.push(args.join(" "));

  const testApiKey = "ibk_new_super_secret_key_777";
  const createdWhsec = "whsec_generated_secret_999==";

  try {
    // 2) /add opens ib_add_modal via views.open
    /** @type {any} */
    let opened = null;
    globalThis.fetch = async (url, init) => {
      if (String(url) === "https://slack.com/api/views.open") {
        opened = JSON.parse(String(init?.body ?? "{}"));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const openRes = await worker.fetch(await makeSlash({ command: "/add", user_id: "U1", channel_id: "C1", trigger_id: "trig_add" }), baseEnv, { waitUntil() {} });
    assert.equal(openRes.status, 200);
    assert.equal(opened?.view?.callback_id, "ib_add_modal");

    // Helper for ib_add_modal submit
    const makeAddSubmit = ({ userId = "U1", channelId = "C1", label = "FIN", apiKey = testApiKey, whsec = "", create = true, viewId = "V_ADD_1" } = {}) => ({
      type: "view_submission",
      user: { id: userId },
      view: {
        id: viewId,
        callback_id: "ib_add_modal",
        private_metadata: JSON.stringify({ channel_id: channelId }),
        state: {
          values: {
            ib_add_label: { label: { value: label } },
            ib_add_key: { api_key: { value: apiKey } },
            ib_add_whsec: { whsec: { value: whsec } },
            ib_add_create_wh: { create_webhook: { selected_options: create ? [{ value: "create" }] : [] } },
          },
        },
      },
    });

    // 3) Unauthorized + 401/403/429/timeout error mapping
    const unauthSub = await (await handleAddModalSubmission(baseEnv, makeAddSubmit({ userId: "U99" }))).json();
    assert.equal(unauthSub.response_action, "errors");

    globalThis.fetch = async () => new Response(JSON.stringify({ error: { code: "invalid_key" } }), { status: 401 });
    const err401 = await (await handleAddModalSubmission(baseEnv, makeAddSubmit())).json();
    assert.equal(err401.response_action, "errors");
    assert.match(err401.errors.ib_add_key, /rejected/i);

    globalThis.fetch = async (url) => {
      if (String(url).includes("/v1/usage")) return new Response(JSON.stringify({ error: { code: "missing_scope" } }), { status: 403 });
      return new Response(JSON.stringify({ orgId: "org_new1", orgs: [{ id: "org_new1" }] }), { status: 200 });
    };
    const err403 = await (await handleAddModalSubmission(baseEnv, makeAddSubmit())).json();
    assert.equal(err403.response_action, "errors");
    assert.match(err403.errors.ib_add_key, /machines:read or images:read/);

    globalThis.fetch = async () => new Response(JSON.stringify({ error: { code: "rate_limited" } }), { status: 429, headers: { "retry-after": "15" } });
    const err429 = await (await handleAddModalSubmission(baseEnv, makeAddSubmit())).json();
    assert.equal(err429.response_action, "errors");
    assert.match(err429.errors.ib_add_key, /rate-limited/i);

    globalThis.fetch = async () => { const e = new Error("aborted"); e.name = "AbortError"; throw e; };
    const errTo = await (await handleAddModalSubmission(baseEnv, makeAddSubmit())).json();
    assert.equal(errTo.response_action, "errors");
    assert.match(errTo.errors.ib_add_key, /timed out/i);

    // 4) Label clash with different org refused
    globalThis.fetch = async (url) => {
      if (String(url).includes("/v1/me")) return new Response(JSON.stringify({ orgId: "org_brandnew" }), { status: 200 });
      if (String(url).includes("/v1/orgs")) return new Response(JSON.stringify({ orgs: [{ id: "org_brandnew", name: "New" }] }), { status: 200 });
      return new Response(JSON.stringify({ machines: 0, snapshots: 0, limits: { maxMachines: 1, maxSnapshots: 5, unlimited: [] } }), { status: 200 });
    };
    const clashRes = await (await handleAddModalSubmission(baseEnv, makeAddSubmit({ label: "e27" }))).json();
    assert.equal(clashRes.response_action, "errors");
    assert.match(clashRes.errors.ib_add_label, /already used/i);

    // 5) One org success: saves encrypted key, clears cache, Working view, waitUntil creates webhook + tests + reconciles + views.update final view + actions_log
    /** @type {any[]} */
    const apiCalls = [];
    /** @type {any} */
    let updatedModal = null;
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      if (u.includes("/v1/me")) return new Response(JSON.stringify({ orgId: "org_new1", webhooksEnabled: true }), { status: 200 });
      if (u.includes("/v1/orgs/org_new1/webhooks/wh_1/test")) {
        apiCalls.push({ kind: "webhook_test", url: u });
        return new Response(JSON.stringify({ id: "deliv_1" }), { status: 202 });
      }
      if (u.includes("/v1/orgs/org_new1/webhooks") && init?.method === "POST") {
        apiCalls.push({ kind: "webhook_create", url: u, body: JSON.parse(String(init?.body ?? "{}")) });
        return new Response(JSON.stringify({ id: "wh_1", secret: createdWhsec }), { status: 201 });
      }
      if (u.includes("/v1/orgs")) return new Response(JSON.stringify({ orgs: [{ id: "org_new1", name: "Fin", tier: "free", kind: "personal" }] }), { status: 200 });
      if (u.includes("/v1/usage")) return new Response(JSON.stringify({ machines: 0, snapshots: 1, limits: { maxMachines: 1, maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      if (u.includes("/v1/machines")) {
        apiCalls.push({ kind: "reconcile", url: u });
        return new Response(JSON.stringify({ machines: [{ id: "m_fin1", name: "fin-box", state: "running" }] }), { status: 200 });
      }
      if (u === "https://slack.com/api/views.update") {
        updatedModal = JSON.parse(String(init?.body ?? "{}"));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };

    const bgPromises = [];
    const okRes = await (await handleAddModalSubmission(baseEnv, makeAddSubmit({ label: "FIN", viewId: "V_FIN_1" }), "https://relay.example.com", { waitUntil: (p) => bgPromises.push(p) })).json();
    assert.equal(okRes.response_action, "update");
    assert.equal(okRes.view.callback_id, "ib_add_working");

    // Cache cleared immediately: loadAccounts sees FIN right away
    const immediateAccounts = await loadAccounts(baseEnv);
    assert.equal(immediateAccounts.keys.org_new1, testApiKey);
    assert.equal(immediateAccounts.orgNames.org_new1, "FIN");

    await Promise.all(bgPromises);

    // Verify webhook created with worker URL + events, secret encrypted in D1, test & reconcile called
    const whCreate = apiCalls.find((c) => c.kind === "webhook_create");
    assert.ok(whCreate);
    assert.equal(whCreate.body.url, "https://relay.example.com/");
    assert.ok(whCreate.body.events.includes("sandbox.created") && whCreate.body.events.includes("snapshot.deleted"));
    assert.ok(apiCalls.some((c) => c.kind === "webhook_test"));
    assert.ok(apiCalls.some((c) => c.kind === "reconcile"));

    const savedRow = accountRows.get("org_new1");
    assert.ok(savedRow);
    assert.equal(savedRow.sort_order, 20);
    assert.notEqual(savedRow.api_key_enc, testApiKey);
    assert.notEqual(savedRow.whsec_enc, createdWhsec);
    assert.equal(await decryptSecret(savedRow.whsec_enc, encKey), createdWhsec);
    assert.equal(machineRows.get("m_fin1")?.name, "fin-box");

    // Final modal view via views.update has no secrets and includes required fields
    assert.ok(updatedModal);
    assert.equal(updatedModal.view_id, "V_FIN_1");
    const finalText = JSON.stringify(updatedModal.view);
    assert.match(finalText, /FIN/);
    assert.match(finalText, /org_new1/);
    assert.match(finalText, /machines 0\/1, snapshots 1\/5/);
    assert.match(finalText, /created/);
    assert.match(finalText, /queued \(202\)/);
    assert.match(finalText, /live in under a minute/i);
    assert.ok(!finalText.includes(testApiKey));
    assert.ok(!finalText.includes(createdWhsec));

    // actions_log has account.add and NO secrets
    const lastLog = actionLogs.at(-1);
    assert.equal(lastLog[2], "account.add");
    assert.equal(lastLog[3], "org_new1");
    assert.equal(lastLog[5], "FIN");
    assert.equal(lastLog[6], 1);
    assert.ok(!JSON.stringify(lastLog).includes(testApiKey));
    assert.ok(!JSON.stringify(lastLog).includes(createdWhsec));

    // 6) Multiple ambiguous orgs -> ciphertext in private_metadata (no plaintext key!) -> pick org saves account
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("/v1/me")) return new Response(JSON.stringify({}), { status: 200 });
      if (u.includes("/v1/orgs/")) return new Response(JSON.stringify({ id: "wh_2", secret: createdWhsec }), { status: 201 });
      if (u.includes("/v1/orgs")) return new Response(JSON.stringify({ orgs: [{ id: "org_p2", name: "Pers" }, { id: "org_w2", name: "Work" }] }), { status: 200 });
      if (u.includes("/v1/usage")) return new Response(JSON.stringify({ machines: 0, snapshots: 0, limits: { maxMachines: 1, maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      if (u.includes("/v1/machines")) return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    const multiRes = await (await handleAddModalSubmission(baseEnv, makeAddSubmit({ label: "WORK2", viewId: "V_MULTI" }))).json();
    assert.equal(multiRes.response_action, "update");
    assert.equal(multiRes.view.callback_id, "ib_add_pick_org");
    assert.ok(!multiRes.view.private_metadata.includes(testApiKey));

    const pickRes = await (await handleAddPickOrgSubmission(baseEnv, {
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: "V_MULTI",
        callback_id: "ib_add_pick_org",
        private_metadata: multiRes.view.private_metadata,
        state: { values: { ib_add_org: { org_id: { selected_option: { value: "org_w2" } } } } },
      },
    }, "https://relay.example.com")).json();
    assert.equal(pickRes.response_action, "update");
    assert.equal(pickRes.view.callback_id, "ib_add_working");
    assert.equal(accountRows.get("org_w2")?.label, "WORK2");

    // 7) Existing org confirm + rotation (keeps old whsec when none pasted & create=false)
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.includes("/v1/me")) return new Response(JSON.stringify({ orgId: "org_existing" }), { status: 200 });
      if (u.includes("/v1/orgs")) return new Response(JSON.stringify({ orgs: [{ id: "org_existing", name: "E27" }] }), { status: 200 });
      if (u.includes("/v1/usage")) return new Response(JSON.stringify({ machines: 1, snapshots: 2, limits: { maxMachines: 1, maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      return new Response("not found", { status: 404 });
    };
    const rotKey = "ibk_rotated_key_888";
    const confirmPrompt = await (await handleAddModalSubmission(baseEnv, makeAddSubmit({ label: "E27", apiKey: rotKey, create: false, viewId: "V_ROT" }))).json();
    assert.equal(confirmPrompt.response_action, "update");
    assert.equal(confirmPrompt.view.callback_id, "ib_add_confirm");
    assert.match(confirmPrompt.view.blocks[0].text.text, /org_existing.*already added as \*E27\*/);
    assert.ok(!confirmPrompt.view.private_metadata.includes(rotKey));

    globalThis.fetch = async (url) => {
      if (String(url).includes("/v1/machines")) return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      if (String(url).includes("/v1/usage")) return new Response(JSON.stringify({ machines: 1, snapshots: 2, limits: { maxMachines: 1, maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    const rotDone = await (await handleAddConfirmReplaceSubmission(baseEnv, {
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: "V_ROT",
        callback_id: "ib_add_confirm",
        private_metadata: confirmPrompt.view.private_metadata,
        state: { values: { ib_add_label: { label: { value: "E27" } } } },
      },
    }, "https://relay.example.com")).json();
    assert.equal(rotDone.response_action, "update");
    assert.equal(rotDone.view.callback_id, "ib_add_working");
    assert.equal(await decryptSecret(accountRows.get("org_existing").api_key_enc, encKey), rotKey);
    assert.equal(accountRows.get("org_existing").whsec_enc, existingWhsecEnc); // kept old whsec!
    assert.equal(actionLogs.at(-1)[2], "account.rotate");

    // 8) Webhook create 403 failure: account stays saved, manual steps shown
    /** @type {any} */
    let finalFailModal = null;
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      if (u.includes("/v1/me")) return new Response(JSON.stringify({ orgId: "org_whfail" }), { status: 200 });
      if (u.includes("/v1/orgs/org_whfail/webhooks")) return new Response(JSON.stringify({ error: { code: "missing_scope" } }), { status: 403 });
      if (u.includes("/v1/orgs")) return new Response(JSON.stringify({ orgs: [{ id: "org_whfail" }] }), { status: 200 });
      if (u.includes("/v1/usage")) return new Response(JSON.stringify({ machines: 0, snapshots: 0, limits: { maxMachines: 1, maxSnapshots: 5, unlimited: [] } }), { status: 200 });
      if (u.includes("/v1/machines")) return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      if (u === "https://slack.com/api/views.update") {
        finalFailModal = JSON.parse(String(init?.body ?? "{}"));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("ok", { status: 200 });
    };
    const whFailKey = "ibk_wh_fail_key_555";
    await handleAddModalSubmission(baseEnv, makeAddSubmit({ label: "WHFAIL", apiKey: whFailKey, create: true, viewId: "V_WHFAIL" }), "https://relay.example.com");
    assert.ok(accountRows.has("org_whfail"));
    assert.ok(finalFailModal);
    const failText = JSON.stringify(finalFailModal.view);
    assert.match(failText, /manual needed/i);
    assert.match(failText, /machines:write/);

    // Verify no secret ever hit console.log / console.error
    const allLogsJoined = allConsole.join("\n");
    assert.ok(!allLogsJoined.includes(testApiKey));
    assert.ok(!allLogsJoined.includes(createdWhsec));
    assert.ok(!allLogsJoined.includes(rotKey));
    assert.ok(!allLogsJoined.includes(whFailKey));
  } finally {
    globalThis.fetch = origFetch;
    console.log = origLog;
    console.error = origErr;
  }
});

test("P1-P5: permanent delete (no revive), DB.batch + per-account refresh errors, all-account /machines, WHSEC_LIST fallback, hourly cron", async () => {
  // P1: sandbox.deleted is final (state='deleted' cannot be revived by reconcileOrg or subsequent webhook)
  const dbP1 = makeStatefulMachineDb([
    { machine_id: "m_perm_del", org_id: "org_1", name: "old-box", state: "deleted", deleted_at: "2026-12-07T00:00:00Z", last_seen: "2026-12-07T00:00:00Z" },
  ]);
  const accountsP1 = { keys: { org_1: "ibk_1" }, orgNames: { org_1: "E27" }, whsecs: [], whsecByOrg: {} };
  const origFetch = globalThis.fetch;
  let batchCalled = false;
  const origBatch = dbP1.batch;
  dbP1.batch = async (stmts) => { batchCalled = true; return origBatch(stmts); };

  try {
    globalThis.fetch = async () => new Response(JSON.stringify({
      machines: [{ id: "m_perm_del", name: "old-box", state: "running" }],
    }), { status: 200 });
    await reconcileOrg({ DB: dbP1 }, "org_1", accountsP1);
    assert.equal(batchCalled, true);
    assert.equal(dbP1.rows.get("m_perm_del").state, "deleted");
    assert.equal(dbP1.rows.get("m_perm_del").deleted_at, "2026-12-07T00:00:00Z");

    // Out-of-order sandbox.started webhook also cannot revive state='deleted'
    await upsertMachineOnWebhook({ DB: dbP1 }, {
      machineId: "m_perm_del",
      orgId: "org_1",
      name: "old-box",
      state: "running",
      isStarted: true,
      isDeleted: false,
      now: "2026-12-08T01:00:00Z",
    });
    assert.equal(dbP1.rows.get("m_perm_del").state, "deleted");
    assert.equal(dbP1.rows.get("m_perm_del").deleted_at, "2026-12-07T00:00:00Z");

    // P2: /machines refresh reports machine, "no machine", and error reason per account
    /** @type {any} */
    let refreshReply = null;
    globalThis.fetch = async (url, init) => {
      if (String(url) === "https://hooks.slack.com/actions/resp") {
        refreshReply = JSON.parse(String(init?.body ?? "{}"));
        return new Response("ok", { status: 200 });
      }
      const key = String(/** @type {any} */ (init?.headers)?.["X-API-Key"] ?? "");
      if (key === "ibk_1") return new Response(JSON.stringify({ machines: [{ id: "m_1", name: "box-1", state: "running" }] }), { status: 200 });
      if (key === "ibk_2") return new Response(JSON.stringify({ machines: [] }), { status: 200 });
      return new Response(JSON.stringify({ error: { code: "expired_key" } }), { status: 401 });
    };
    const accountsP2 = {
      keys: { org_1: "ibk_1", org_2: "ibk_2", org_3: "ibk_3" },
      orgNames: { org_1: "E27", org_2: "FIN", org_3: "VPN" },
      whsecs: [],
      whsecByOrg: {},
    };
    await refreshMachines({ DB: dbP1 }, accountsP2, "https://hooks.slack.com/actions/resp");
    assert.ok(refreshReply);
    const refreshText = JSON.stringify(refreshReply.blocks);
    assert.match(refreshText, /box-1.*running/);
    assert.match(refreshText, /FIN.*no machine/);
    assert.match(refreshText, /VPN.*401.*expired_key/);

    // P3: /machines shows one entry per account (25 accounts, no 20-row cap, <= 50 blocks)
    /** @type {Record<string, string>} */
    const keys25 = {};
    /** @type {Record<string, string>} */
    const names25 = {};
    const initial25 = [];
    for (let i = 0; i < 25; i++) {
      const orgId = `org_m${i}`;
      keys25[orgId] = `ibk_${i}`;
      names25[orgId] = `ACC${i}`;
      if (i < 22) {
        initial25.push({ machine_id: `m_x${i}`, org_id: orgId, name: `vm-${i}`, state: "running", deleted_at: null, last_seen: "2026-12-08T00:00:00Z" });
      }
    }
    const db25 = makeStatefulMachineDb(initial25);
    const machRes25 = await handleMachinesCommand({ DB: db25 }, { keys: keys25, orgNames: names25, whsecs: [], whsecByOrg: {} });
    assert.ok(machRes25.blocks.length <= 50);
    const machText25 = JSON.stringify(machRes25.blocks);
    assert.match(machText25, /Showing 25 accounts · 22 live machines/);
    assert.match(machText25, /ACC24.*no machine/);

    // P4: Webhook verify for known org tries D1 secret and then WHSEC_LIST
    const d1Whsec = "whsec_" + Buffer.from(webcrypto.getRandomValues(new Uint8Array(24))).toString("base64");
    const envWhsec = "whsec_" + Buffer.from(webcrypto.getRandomValues(new Uint8Array(24))).toString("base64");
    const encKey = makeTestKey();
    const d1WhsecEnc = await encryptSecret(d1Whsec, encKey);
    const accDb = {
      prepare(sql) {
        if (/FROM accounts/i.test(sql)) {
          return { all: async () => ({ results: [{ org_id: "org_known", label: "E27", sort_order: 10, enabled: 1, api_key_enc: null, whsec_enc: d1WhsecEnc }] }) };
        }
        return { bind: () => ({ all: async () => ({ results: [] }), run: async () => ({ success: true }) }) };
      },
    };
    resetAccountsCache();
    globalThis.fetch = async () => new Response("ok", { status: 200 });
    const whBody = JSON.stringify({ id: "evt_p4", type: "webhook.test", orgId: "org_known", data: {} });
    const envP4 = {
      SLACK_URL: "https://hooks.slack.com/services/T/B/X",
      ENCRYPTION_KEY: encKey,
      WHSEC_LIST: envWhsec,
      DB: accDb,
    };
    const p4Res = await worker.fetch(
      new Request("https://worker.example/", { method: "POST", headers: await signInstabox(whBody, envWhsec), body: whBody }),
      envP4,
      { waitUntil() {} }
    );
    assert.equal(p4Res.status, 200);

    // P5: scheduled() reconciles all accounts with max 5 parallel + wrangler.toml has cron & real database_id
    let active = 0;
    let maxActive = 0;
    const keys7 = {};
    for (let i = 0; i < 7; i++) keys7[`org_s${i}`] = `ibk_s${i}`;
    globalThis.fetch = async () => {
      active += 1;
      maxActive = Math.max(maxActive, active);
      await new Promise((r) => setTimeout(r, 10));
      active -= 1;
      return new Response(JSON.stringify({ machines: [] }), { status: 200 });
    };
    resetAccountsCache();
    const cronPromises = [];
    await worker.scheduled({}, { INSTABOX_KEYS: JSON.stringify(keys7), DB: dbP1 }, { waitUntil: (p) => cronPromises.push(p) });
    await Promise.all(cronPromises);
    assert.ok(maxActive <= 5 && maxActive >= 1, `expected concurrency 1..5, got ${maxActive}`);

    const wranglerToml = readFileSync("wrangler.toml", "utf8");
    assert.match(wranglerToml, /crons\s*=\s*\["0 \* \* \* \*"\]/);
    assert.match(wranglerToml, /database_id\s*=\s*"eea6099e-1af7-43c8-ba56-0313f15fb9da"/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("P6: /delete modal open, auth, name confirm, DELETE with X-Confirm-Delete & Idempotency-Key, 403 scope, 404, actions_log", async () => {
  const signingSecret = "slack_sec";
  const db = makeStatefulMachineDb([
    { machine_id: "m_del1", org_id: "org_1", name: "dev-box", state: "stopped", deleted_at: null, last_seen: "2026-12-08T00:00:00Z" },
  ]);
  /** @type {any[]} */
  const actionLogs = [];
  const origPrepare = db.prepare.bind(db);
  db.prepare = (sql) => {
    const basePrep = origPrepare(sql);
    return {
      all: () => basePrep.all(),
      bind: (...args) => {
        const bound = basePrep.bind(...args);
        return {
          all: () => bound.all(),
          run: async () => {
            if (/INSERT INTO actions_log/i.test(sql)) {
              actionLogs.push(args);
              return { success: true };
            }
            if (/UPDATE machines SET state = 'deleted', deleted_at = \?, updated_at = \? WHERE machine_id = \?/i.test(sql)) {
              const [deletedAt, updatedAt, machineId] = args;
              const row = db.rows.get(machineId);
              if (row) {
                row.state = "deleted";
                row.deleted_at = deletedAt;
                row.updated_at = updatedAt;
              }
              return { success: true, meta: { changes: row ? 1 : 0 } };
            }
            return bound.run();
          },
        };
      },
    };
  };

  const env = {
    SLACK_SIGNING_SECRET: signingSecret,
    SLACK_BOT_TOKEN: "xoxb-test",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    ORG_NAMES: JSON.stringify({ org_1: "E27" }),
    INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_del_1" }),
    DB: db,
  };
  resetAccountsCache();

  const mDel = buildDeleteModal({
    channelId: "C1",
    accounts: [{ orgId: "org_1", label: "E27" }],
    liveByOrg: { org_1: { machine_id: "m_del1", name: "dev-box", state: "stopped" } },
  });
  const mDone = buildDeleteResultView({ account: "E27", machineName: "dev-box", message: "Deleted" });
  for (const v of [mDel, mDone]) {
    assert.ok(v.title.text.length <= 24);
    if (v.submit) assert.ok(v.submit.text.length <= 24);
    if (v.close) assert.ok(v.close.text.length <= 24);
    assert.ok(v.blocks.length <= 100);
    if (v.private_metadata) assert.ok(v.private_metadata.length <= 3000);
  }

  const origFetch = globalThis.fetch;
  try {
    // 1) /delete opens modal
    /** @type {any} */
    let opened = null;
    globalThis.fetch = async (url, init) => {
      if (String(url) === "https://slack.com/api/views.open") {
        opened = JSON.parse(String(init?.body ?? "{}"));
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    };
    const slashBody = new URLSearchParams({ command: "/delete", user_id: "U1", channel_id: "C1", trigger_id: "trig_del" }).toString();
    const openRes = await worker.fetch(
      new Request("https://worker.example/slack", { method: "POST", headers: await signSlack(slashBody, signingSecret), body: slashBody }),
      env,
      { waitUntil() {} }
    );
    assert.equal(openRes.status, 200);
    assert.equal(opened?.view?.callback_id, "ib_delete_modal");

    const makeDelSubmit = (confirmName, userId = "U1", viewId = "V_DEL_M1") => ({
      type: "view_submission",
      user: { id: userId },
      view: {
        id: viewId,
        callback_id: "ib_delete_modal",
        private_metadata: JSON.stringify({ channel_id: "C1" }),
        state: {
          values: {
            ib_del_account: { org_id: { selected_option: { value: "org_1" } } },
            ib_del_confirm: { confirm_name: { value: confirmName } },
          },
        },
      },
    });

    // 2) Unauthorized user rejected
    const unauth = await (await handleDeleteModalSubmission(env, makeDelSubmit("dev-box", "U99"))).json();
    assert.equal(unauth.response_action, "errors");

    // 3) Name mismatch does not call DELETE
    let delCalled = false;
    globalThis.fetch = async (url, init) => {
      if (init?.method === "DELETE") delCalled = true;
      return new Response(JSON.stringify({ machines: [{ id: "m_del1", name: "dev-box", state: "stopped" }] }), { status: 200 });
    };
    const mismatch = await (await handleDeleteModalSubmission(env, makeDelSubmit("wrong-box"))).json();
    assert.equal(mismatch.response_action, "errors");
    assert.equal(delCalled, false);

    // 4) 403 maps to machines:delete
    globalThis.fetch = async (url, init) => {
      if (init?.method === "DELETE") return new Response(JSON.stringify({ error: { code: "missing_scope" } }), { status: 403 });
      return new Response(JSON.stringify({ machines: [{ id: "m_del1", name: "dev-box", state: "stopped" }] }), { status: 200 });
    };
    const err403 = await (await handleDeleteModalSubmission(env, makeDelSubmit("dev-box", "U1", "V_403"))).json();
    assert.equal(err403.response_action, "errors");
    assert.match(err403.errors.ib_del_confirm, /machines:delete/);
    assert.equal(actionLogs.at(-1)[2], "machine.delete");
    assert.equal(actionLogs.at(-1)[6], 0);

    // 5) Success: DELETE with X-Confirm-Delete and Idempotency-Key, updates D1 state='deleted', logs actions_log
    /** @type {any} */
    let delReq = null;
    globalThis.fetch = async (url, init) => {
      if (init?.method === "DELETE") {
        delReq = { url: String(url), headers: init?.headers };
        return new Response(JSON.stringify({ id: "op_del1", type: "delete", state: "queued" }), { status: 202 });
      }
      return new Response(JSON.stringify({ machines: [{ id: "m_del1", name: "dev-box", state: "stopped" }] }), { status: 200 });
    };
    const delOk = await (await handleDeleteModalSubmission(env, makeDelSubmit("dev-box", "U1", "V_DEL_OK"))).json();
    assert.equal(delOk.response_action, "update");
    assert.equal(delReq.headers["X-Confirm-Delete"], "dev-box");
    assert.equal(delReq.headers["Idempotency-Key"], "slack-delete-V_DEL_OK");
    assert.equal(db.rows.get("m_del1").state, "deleted");
    assert.ok(db.rows.get("m_del1").deleted_at);
    assert.equal(actionLogs.at(-1)[2], "machine.delete");
    assert.equal(actionLogs.at(-1)[6], 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Webhook D1 sync: late event, duplicate event, delete then stopped, machine made outside Slack, DB failure", async () => {
  const whsec = "whsec_" + Buffer.from(webcrypto.getRandomValues(new Uint8Array(24))).toString("base64");
  const db = makeStatefulMachineDb();
  const env = {
    SLACK_URL: "https://hooks.slack.com/services/T000/B000/XXX",
    SLACK_SIGNING_SECRET: "slack_sec",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    INSTABOX_KEYS: JSON.stringify({ org_test1: "ibk_1" }),
    ORG_NAMES: JSON.stringify({ org_test1: "E27" }),
    WHSEC_LIST: whsec,
    DB: db,
  };
  resetAccountsCache();

  const origFetch = globalThis.fetch;
  /** @type {any[]} */
  const slackCards = [];
  globalThis.fetch = async (url, init) => {
    if (String(url) === env.SLACK_URL) {
      slackCards.push(JSON.parse(String(init?.body ?? "{}")));
      return new Response("ok", { status: 200 });
    }
    if (String(url).includes("/v1/machines")) {
      return new Response(JSON.stringify({ machines: [] }), { status: 200 });
    }
    return new Response("ok", { status: 200 });
  };

  const postEvent = async (ev) => {
    const body = JSON.stringify(ev);
    const promises = [];
    const res = await worker.fetch(
      new Request("https://worker.example/", { method: "POST", headers: await signInstabox(body, whsec), body }),
      env,
      { waitUntil: (p) => promises.push(p) }
    );
    await Promise.all(promises);
    return res;
  };

  try {
    // 1) Machine made outside Slack (CLI/UI) -> inserted, footer shows db: updated
    const r1 = await postEvent({
      id: "evt_cli_1",
      type: "sandbox.started",
      orgId: "org_test1",
      createdAt: "2026-12-08T05:00:00Z",
      data: { state: "running", sandbox: { id: "m_cli1", name: "cli-box" } },
    });
    assert.equal(r1.status, 200);
    assert.equal(db.rows.get("m_cli1")?.name, "cli-box");
    assert.equal(db.rows.get("m_cli1")?.state, "running");
    assert.equal(db.rows.get("m_cli1")?.last_event_at, "2026-12-08T05:00:00Z");
    assert.match(JSON.stringify(slackCards.at(-1)), /db\s*: updated/);

    // 2) Duplicate event (same timestamp & state) -> footer shows db: matched
    await postEvent({
      id: "evt_cli_1_dup",
      type: "sandbox.started",
      orgId: "org_test1",
      createdAt: "2026-12-08T05:00:00Z",
      data: { state: "running", sandbox: { id: "m_cli1", name: "cli-box" } },
    });
    assert.match(JSON.stringify(slackCards.at(-1)), /db\s*: matched/);

    // 3) Late event (older createdAt) -> ignored, state stays running, footer shows db: old event ignored
    await postEvent({
      id: "evt_cli_late",
      type: "sandbox.stopped",
      orgId: "org_test1",
      createdAt: "2026-12-08T04:55:00Z",
      data: { state: "stopped", sandbox: { id: "m_cli1", name: "cli-box" } },
    });
    assert.equal(db.rows.get("m_cli1")?.state, "running");
    assert.equal(db.rows.get("m_cli1")?.last_event_at, "2026-12-08T05:00:00Z");
    assert.match(JSON.stringify(slackCards.at(-1)), /db\s*: old event ignored/);

    // 4) Delete then stopped -> row kept with state='deleted', deleted_at=eventTime; late stopped ignored
    await postEvent({
      id: "evt_cli_del",
      type: "sandbox.deleted",
      orgId: "org_test1",
      createdAt: "2026-12-08T05:05:00Z",
      data: { state: "deleted", sandbox: { id: "m_cli1", name: "cli-box" } },
    });
    assert.ok(db.rows.has("m_cli1"));
    assert.equal(db.rows.get("m_cli1")?.state, "deleted");
    assert.equal(db.rows.get("m_cli1")?.deleted_at, "2026-12-08T05:05:00Z");
    assert.match(JSON.stringify(slackCards.at(-1)), /db\s*: updated/);

    await postEvent({
      id: "evt_cli_after_del",
      type: "sandbox.stopped",
      orgId: "org_test1",
      createdAt: "2026-12-08T05:06:00Z",
      data: { state: "stopped", sandbox: { id: "m_cli1", name: "cli-box" } },
    });
    assert.equal(db.rows.get("m_cli1")?.state, "deleted");
    assert.equal(db.rows.get("m_cli1")?.deleted_at, "2026-12-08T05:05:00Z");
    assert.match(JSON.stringify(slackCards.at(-1)), /db\s*: old event ignored/);

    // 5) DB failure -> footer shows db: FAILED, Slack card still posts (200)
    const failEnv = { ...env, DB: makeFakeDb({ fail: true }) };
    const failBody = JSON.stringify({
      id: "evt_dbfail",
      type: "sandbox.started",
      orgId: "org_test1",
      createdAt: "2026-12-08T05:10:00Z",
      data: { state: "running", sandbox: { id: "m_dbfail", name: "fail-box" } },
    });
    resetAccountsCache();
    const failRes = await worker.fetch(
      new Request("https://worker.example/", { method: "POST", headers: await signInstabox(failBody, whsec), body: failBody }),
      failEnv,
      { waitUntil() {} }
    );
    assert.equal(failRes.status, 200);
    assert.match(JSON.stringify(slackCards.at(-1)), /db\s*: FAILED/);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Step 2: Slack UI container cards, open panels, multi-card split, response_url classic fallback, ephemeral privacy", async () => {
  const db = makeStatefulMachineDb();
  const env = {
    PUBLIC_URL: "https://relay.example",
    SLACK_SIGNING_SECRET: "slack_sec",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_1" }),
    ORG_NAMES: JSON.stringify({ org_1: "E27" }),
    DB: db,
  };
  resetAccountsCache();

  // 1) resultViews splits 12 items into 3 cards, each <= 10 child blocks
  const many = Array.from({ length: 12 }, (_, i) => ({ type: "section", text: { type: "mrkdwn", text: `item ${i}` } }));
  const split = resultViews("List", "12 items", "info", many, "only visible to you");
  assert.equal(split.length, 3);
  for (const v of split) {
    const c = renderContainer(v, "https://relay.example/icon/info.png").blocks[0];
    assert.equal(c.type, "container");
    assert.equal(c.default_collapsed, true);
    assert.ok(c.child_blocks.length <= 10);
  }

  // 2) Command modal has account multi-select with "All accounts" and Slack limits
  const sshModal = buildCommandModal({
    command: "/ssh",
    channelId: "C1",
    accounts: [{ orgId: "org_1", label: "E27" }],
    liveByOrg: { org_1: { name: "e27", state: "suspended" } },
  });
  assert.equal(sshModal.type, "modal");
  assert.ok(sshModal.title.text.length <= 24);
  const accBlock = sshModal.blocks.find((b) => b.block_id === "ib_cmd_accounts");
  assert.equal(accBlock.element.options[0].text.text, "All accounts");
  assert.equal(accBlock.element.options[1].text.text, "E27 · e27 (suspended)");

  // 3) Unauthorized slash command returns ephemeral container card
  const deniedBody = new URLSearchParams({ command: "/menu", user_id: "U99", channel_id: "C1" }).toString();
  const deniedRes = await worker.fetch(
    new Request("https://relay.example/slack", { method: "POST", headers: await signSlack(deniedBody, "slack_sec"), body: deniedBody }),
    env,
    { waitUntil() {} }
  );
  const deniedJson = await deniedRes.json();
  assert.equal(deniedJson.response_type, "ephemeral");
  assert.equal(deniedJson.blocks[0].type, "container");
  assert.equal(deniedJson.blocks[0].default_collapsed, false);
  assert.equal(deniedJson.blocks[0].icon.image_url, "https://relay.example/icon/error.png");

  // 4) /menu slash command returns open container card (default_collapsed: false)
  const menuBody = new URLSearchParams({ command: "/menu", user_id: "U1", channel_id: "C1" }).toString();
  const menuRes = await worker.fetch(
    new Request("https://relay.example/slack", { method: "POST", headers: await signSlack(menuBody, "slack_sec"), body: menuBody }),
    env,
    { waitUntil() {} }
  );
  const menuJson = await menuRes.json();
  assert.equal(menuJson.response_type, "ephemeral");
  assert.equal(menuJson.blocks[0].type, "container");
  assert.equal(menuJson.blocks[0].default_collapsed, false);

  // 5) Slash command with response_url posts container and falls back to classic on HTTP 400
  const origFetch = globalThis.fetch;
  /** @type {any[]} */
  const posted = [];
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    posted.push({ url: String(url), body });
    if (body.blocks?.[0]?.type === "container") return new Response("invalid_blocks", { status: 400 });
    return new Response("ok", { status: 200 });
  };
  try {
    const respUrl = "https://hooks.slack.com/commands/T1/123/abc";
    const machBody = new URLSearchParams({ command: "/machines", user_id: "U1", channel_id: "C1", response_url: respUrl }).toString();
    const promises = [];
    const machRes = await worker.fetch(
      new Request("https://relay.example/slack", { method: "POST", headers: await signSlack(machBody, "slack_sec"), body: machBody }),
      env,
      { waitUntil: (p) => promises.push(p) }
    );
    assert.equal(machRes.status, 200);
    await Promise.all(promises);
    assert.equal(posted.length, 2);
    assert.equal(posted[0].body.response_type, "ephemeral");
    assert.equal(posted[0].body.blocks[0].type, "container");
    assert.equal(posted[1].body.response_type, "ephemeral");
    assert.notEqual(posted[1].body.blocks[0].type, "container");
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("command-modals: submit validation, auth, stop confirm, and SSH modal-only privacy", async () => {
  const env = {
    PUBLIC_URL: "https://relay.example",
    SLACK_SIGNING_SECRET: "slack_sec",
    SLACK_BOT_TOKEN: "xoxb-test",
    SLACK_URL: "https://hooks.slack.com/services/T1/B1/X1",
    SLACK_ALLOWED_USERS: "U1",
    SLACK_ALLOWED_CHANNEL: "C1",
    INSTABOX_KEYS: JSON.stringify({ org_1: "ibk_1" }),
    ORG_NAMES: JSON.stringify({ org_1: "E27" }),
  };
  resetAccountsCache();

  const submitPayload = async (payloadObj) => {
    const body = new URLSearchParams({ payload: JSON.stringify(payloadObj) }).toString();
    /** @type {Promise<any>[]} */
    const bg = [];
    const res = await worker.fetch(
      new Request("https://relay.example/slack", { method: "POST", headers: await signSlack(body, "slack_sec"), body }),
      env,
      { waitUntil(p) { bg.push(p); } }
    );
    return { res, bg };
  };

  // 1) Nothing selected -> response_action: errors
  {
    const { res } = await submitPayload({
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: "V1",
        callback_id: "ib_cmd_modal",
        private_metadata: JSON.stringify({ channelId: "C1", command: "/start" }),
        state: { values: { ib_cmd_accounts: { ib_cmd_accounts_pick: { selected_options: [] } } } },
      },
    });
    const data = await res.json();
    assert.equal(data.response_action, "errors");
    assert.match(data.errors.ib_cmd_accounts, /Select at least one account/);
  }

  // 2) Unauthorized user -> response_action: errors
  {
    const { res } = await submitPayload({
      type: "view_submission",
      user: { id: "U99" },
      view: {
        id: "V1",
        callback_id: "ib_cmd_modal",
        private_metadata: JSON.stringify({ channelId: "C1", command: "/start" }),
        state: { values: { ib_cmd_accounts: { ib_cmd_accounts_pick: { selected_options: [{ value: "org_1" }] } } } },
      },
    });
    const data = await res.json();
    assert.equal(data.response_action, "errors");
    assert.ok(data.errors.ib_cmd_accounts);
  }

  // 3) /stop -> second confirm view
  {
    const { res } = await submitPayload({
      type: "view_submission",
      user: { id: "U1" },
      view: {
        id: "V1",
        callback_id: "ib_cmd_modal",
        private_metadata: JSON.stringify({ channelId: "C1", command: "/stop" }),
        state: { values: { ib_cmd_accounts: { ib_cmd_accounts_pick: { selected_options: [{ value: "org_1" }] } } } },
      },
    });
    const data = await res.json();
    assert.equal(data.response_action, "update");
    assert.equal(data.view.callback_id, "ib_cmd_stop_confirm");
    assert.equal(data.view.title.text, "Confirm Stop");
  }

  // 4) /ssh submit -> Working... immediately, views.update with SSH command, NEVER posted to SLACK_URL
  {
    const origFetch = globalThis.fetch;
    /** @type {{ url: string, body: any }[]} */
    const calls = [];
    globalThis.fetch = async (url, init) => {
      const u = String(url);
      const b = init?.body ? JSON.parse(String(init.body)) : null;
      calls.push({ url: u, body: b });
      if (u.includes("slack.com/api/views.update")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (!u.includes("slack.com")) {
        return new Response(
          JSON.stringify({
            machines: [{ id: "m_1", name: "e27", state: "running" }],
            data: [{ id: "sbx_1", name: "e27", state: "running" }],
            items: [{ id: "sbx_1", name: "e27", state: "running" }],
            sandboxes: [{ id: "sbx_1", name: "e27", state: "running" }],
            command: "ssh root@1.2.3.4 -p 2222",
            expiresAt: "2026-12-08T11:00:00Z",
          }),
          { status: 200 }
        );
      }
      return new Response("unexpected", { status: 500 });
    };
    try {
      const { res, bg } = await submitPayload({
        type: "view_submission",
        user: { id: "U1" },
        view: {
          id: "V_SSH",
          callback_id: "ib_cmd_modal",
          private_metadata: JSON.stringify({ channelId: "C1", command: "/ssh" }),
          state: {
            values: {
              ib_cmd_accounts: { ib_cmd_accounts_pick: { selected_options: [{ value: "org_1" }] } },
              ib_cmd_ttl: { ib_cmd_ttl_pick: { selected_option: { value: "3600" } } },
            },
          },
        },
      });
      const data = await res.json();
      assert.equal(data.response_action, "update");
      assert.match(data.view.blocks[0].text.text, /Working\.\.\./);
      await Promise.all(bg);

      const slackWebhookCalls = calls.filter((c) => c.url.includes("hooks.slack.com"));
      assert.equal(slackWebhookCalls.length, 0);

      const viewUpdate = calls.find((c) => c.url.includes("views.update"));
      assert.ok(viewUpdate);
      assert.match(JSON.stringify(viewUpdate.body.view), /ssh root@1\.2\.3\.4 -p 2222/);
    } finally {
      globalThis.fetch = origFetch;
    }
  }
});
