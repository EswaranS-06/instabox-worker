import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildUpsertSql, encryptSecret, executeRemoteD1, importEncryptionKey } from "./_crypto.mjs";

async function main() {
  const key = await importEncryptionKey(process.env.ENCRYPTION_KEY);

  const filePath = resolve(process.cwd(), "accounts.local.json");
  const raw = readFileSync(filePath, "utf8");
  const parsed = JSON.parse(raw);

  if (!Array.isArray(parsed?.orgs) || parsed.orgs.length === 0) {
    console.error("No orgs found in accounts.local.json.");
    process.exit(1);
  }

  for (const entry of parsed.orgs) {
    const orgId = String(entry.org ?? "").trim();
    const label = String(entry.label ?? "").trim();
    const apiKey = String(entry.apiKey ?? "").trim();
    const whsec = String(entry.whsec ?? "").trim();

    if (!orgId || !label) {
      console.error("Skipping entry with missing org or label.");
      continue;
    }

    const apiKeyEnc = apiKey ? await encryptSecret(apiKey, key) : null;
    const whsecEnc = whsec ? await encryptSecret(whsec, key) : null;

    const sql = buildUpsertSql({ orgId, label, apiKeyEnc, whsecEnc });
    executeRemoteD1(sql);
    console.log(`Migrated ${orgId} (${label})`);
  }
}

main().catch((err) => {
  console.error("Migration failed:", err.message);
  process.exit(1);
});
