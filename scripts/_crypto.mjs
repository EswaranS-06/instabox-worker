import { webcrypto } from "node:crypto";
import { execFileSync } from "node:child_process";

const subtle = webcrypto.subtle;

/**
 * Imports a base64-encoded 32-byte AES-GCM key.
 * @param {string | undefined} b64Key
 * @returns {Promise<CryptoKey>}
 */
export async function importEncryptionKey(b64Key) {
  if (!b64Key || !b64Key.trim()) {
    throw new Error("ENCRYPTION_KEY environment variable is required.");
  }
  const raw = Buffer.from(b64Key.trim(), "base64");
  if (raw.length !== 32) {
    throw new Error("ENCRYPTION_KEY must decode to exactly 32 bytes.");
  }
  return subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt"]);
}

/**
 * Encrypts a plaintext string as base64 "iv:ciphertext" using AES-256-GCM.
 * @param {string} plaintext
 * @param {CryptoKey} key
 * @returns {Promise<string>}
 */
export async function encryptSecret(plaintext, key) {
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  return `${Buffer.from(iv).toString("base64")}:${Buffer.from(ct).toString("base64")}`;
}

/** @param {string | null | undefined} val */
function sqlLiteral(val) {
  if (val === null || val === undefined || val === "") return "NULL";
  return `'${String(val).replace(/'/g, "''")}'`;
}

/**
 * Builds an upsert SQL statement for the accounts table.
 * @param {{ orgId: string, label: string, apiKeyEnc: string | null, whsecEnc: string | null, now?: string }} row
 * @returns {string}
 */
export function buildUpsertSql({ orgId, label, apiKeyEnc, whsecEnc, now = new Date().toISOString() }) {
  return [
    "INSERT INTO accounts (org_id, label, enabled, api_key_enc, whsec_enc, created_at, updated_at)",
    `VALUES (${sqlLiteral(orgId)}, ${sqlLiteral(label)}, 1, ${sqlLiteral(apiKeyEnc)}, ${sqlLiteral(whsecEnc)}, ${sqlLiteral(now)}, ${sqlLiteral(now)})`,
    "ON CONFLICT(org_id) DO UPDATE SET",
    "  label = excluded.label,",
    "  enabled = 1,",
    "  api_key_enc = COALESCE(excluded.api_key_enc, accounts.api_key_enc),",
    "  whsec_enc = COALESCE(excluded.whsec_enc, accounts.whsec_enc),",
    "  updated_at = excluded.updated_at;",
  ].join(" ");
}

/**
 * Executes a SQL statement against the remote D1 database "DB" via wrangler.
 * Never writes secrets to disk.
 * @param {string} sql
 */
export function executeRemoteD1(sql) {
  execFileSync("npx", ["wrangler", "d1", "execute", "DB", "--remote", "--command", sql], {
    stdio: ["ignore", "inherit", "inherit"],
  });
}
