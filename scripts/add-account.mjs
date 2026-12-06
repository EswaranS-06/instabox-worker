import readline from "node:readline";
import { Writable } from "node:stream";
import { buildUpsertSql, encryptSecret, executeRemoteD1, importEncryptionKey } from "./_crypto.mjs";

/**
 * Prompts for input; hides characters when hidden is true.
 * @param {string} question
 * @param {boolean} [hidden]
 * @returns {Promise<string>}
 */
function prompt(question, hidden = false) {
  return new Promise((resolve) => {
    let muted = false;
    const mutableOut = new Writable({
      write(chunk, encoding, callback) {
        if (!muted) process.stdout.write(chunk, encoding);
        callback();
      },
    });
    const rl = readline.createInterface({
      input: process.stdin,
      output: mutableOut,
      terminal: true,
    });
    rl.question(question, (answer) => {
      rl.close();
      if (hidden) process.stdout.write("\n");
      resolve(answer.trim());
    });
    muted = hidden;
  });
}

async function main() {
  const key = await importEncryptionKey(process.env.ENCRYPTION_KEY);

  const orgId = (process.env.ORG_ID ?? (await prompt("Org ID (e.g. org_...): "))).trim();
  const label = (process.env.LABEL ?? (await prompt("Label (e.g. E27): "))).trim();
  const apiKey = (process.env.API_KEY ?? (await prompt("InstaBox API key (optional, hidden): ", true))).trim();
  const whsec = (process.env.WHSEC ?? (await prompt("Webhook secret whsec_... (optional, hidden): ", true))).trim();

  if (!orgId || !label) {
    console.error("Error: orgId and label are required.");
    process.exit(1);
  }

  const apiKeyEnc = apiKey ? await encryptSecret(apiKey, key) : null;
  const whsecEnc = whsec ? await encryptSecret(whsec, key) : null;

  const sql = buildUpsertSql({ orgId, label, apiKeyEnc, whsecEnc });
  executeRemoteD1(sql);
  console.log(`Upserted account ${orgId} (${label}) into D1.`);
}

main().catch((err) => {
  console.error("Failed:", err.message);
  process.exit(1);
});
