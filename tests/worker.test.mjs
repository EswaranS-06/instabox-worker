// @ts-ignore node built-in
import test from "node:test";
// @ts-ignore node built-in
import assert from "node:assert/strict";
// @ts-ignore node built-in
import { webcrypto } from "node:crypto";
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
  separate,
  EVENT_CATALOG,
  upsertMachineOnWebhook,
  getNotes,
  parseNoteCommand,
  handleNoteCommand,
  handleMachinesCommand,
  buildNoteModal,
  buildNoteSavedView,
  openSlackModal,
  handleNoteModalSubmission,
  openNoteModalFromButton,
  refreshMachines,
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
    assert.equal(container.default_collapsed, true);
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
  assert.ok(Array.isArray(okRes.blocks) && okRes.blocks.length === 2);
  assert.match(okRes.blocks[1].fields[0].text, /E27/);
  assert.match(okRes.blocks[1].fields[2].text, /secondbrain/);
  assert.match(okRes.blocks[1].fields[3].text, /Postgres host/);
  assert.ok(upsertedArgs);
  assert.equal(upsertedArgs[3], "Postgres host");
  assert.equal(upsertedArgs[4], "secondbrain");

  const machinesRes = await handleMachinesCommand({ DB: fakeDb }, accountsData);
  // 20 rows -> 3 pages (8+8+4): 3 page headers + 20 machine sections + 1 context footer = 24 blocks
  assert.equal(machinesRes.blocks.length, 24);
  assert.ok(machinesRes.blocks.length <= 50);
  assert.match(machinesRes.blocks[0].text.text, /Page 1\/3/);
  assert.match(machinesRes.blocks[1].text.text, /_No purpose set - use \/note_/);
  assert.match(machinesRes.blocks[1].text.text, /No purpose/);
  assert.match(machinesRes.blocks[1].text.text, /Not started in 30 days/);
  assert.match(machinesRes.blocks[23].elements[0].text, /Showing 20 tracked machines · 3 pages/);
  for (const b of machinesRes.blocks) {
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
  const upserts = [];
  const fakeDb = {
    prepare() {
      return {
        bind(...args) {
          return {
            run: async () => {
              upserts.push(args);
              return { success: true };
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
    assert.equal(upserts.length, 3);
    assert.ok(slackReply);
    assert.equal(slackReply.response_type, "ephemeral");
    assert.equal(slackReply.text, "3 machines from 2 accounts");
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
      prepare() {
        return {
          all: async () => ({
            results: [{ machine_id: "m_1", org_id: "org_1", name: "box-1", project: "p1", purpose: "purp", notes: "n1" }],
          }),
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
