// AES-GCM secret encryption/decryption and webhook/Slack signature verification.

/** @param {string} b64 */
export const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

/** @param {Uint8Array} bytes */
function bytesToB64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

/**
 * Imports a 32-byte base64 AES-GCM key from env.ENCRYPTION_KEY.
 * @param {string} b64Key
 * @param {("encrypt" | "decrypt")[]} usages
 * @returns {Promise<CryptoKey>}
 */
export async function importAesKey(b64Key, usages) {
  const raw = b64ToBytes(String(b64Key).trim());
  if (raw.length !== 32) throw new Error("ENCRYPTION_KEY must decode to 32 bytes");
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, usages);
}

/**
 * Encrypts plaintext with AES-GCM and a random 12-byte IV ("iv:ciphertext" in base64).
 * @param {string} plaintext
 * @param {string | CryptoKey} keyOrB64
 * @returns {Promise<string>}
 */
export async function encryptSecret(plaintext, keyOrB64) {
  const key = typeof keyOrB64 === "string" ? await importAesKey(keyOrB64, ["encrypt"]) : keyOrB64;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  return `${bytesToB64(iv)}:${bytesToB64(new Uint8Array(ct))}`;
}

/**
 * Decrypts a value formatted as base64 "iv:ciphertext" using AES-GCM.
 * @param {string} encValue
 * @param {string | CryptoKey} keyOrB64
 * @returns {Promise<string>}
 */
export async function decryptSecret(encValue, keyOrB64) {
  const parts = String(encValue).split(":");
  if (parts.length !== 2) throw new Error("invalid encrypted secret format");
  const iv = b64ToBytes(parts[0]);
  if (iv.length !== 12) throw new Error("invalid IV length");
  const ct = b64ToBytes(parts[1]);
  const key = typeof keyOrB64 === "string" ? await importAesKey(keyOrB64, ["decrypt"]) : keyOrB64;
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new TextDecoder().decode(pt);
}

/** @param {ArrayBuffer} buf */
const toHex = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

/** constant-time string compare @param {string} a @param {string} b */
const safeEqual = (a, b) => {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
};

/**
 * InstaBox -> Worker: Standard Webhooks scheme (HMAC-SHA256, base64).
 * @param {string} body raw request body
 * @param {Headers} headers
 * @param {string[]} secrets list of whsec_... values; any one may match
 */
export async function isValidSignature(body, headers, secrets) {
  const id = headers.get("webhook-id");
  const timestamp = headers.get("webhook-timestamp");
  const signatures = headers.get("webhook-signature");
  if (!id || !timestamp || !signatures) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false; // 5 min window

  const given = signatures.split(" ").filter((s) => s.startsWith("v1,")).map((s) => s.slice(3));
  const signedContent = new TextEncoder().encode(`${id}.${timestamp}.${body}`);

  for (const secret of secrets) {
    try {
      const key = await crypto.subtle.importKey(
        "raw",
        b64ToBytes(secret.replace(/^whsec_/, "")),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
      );
      const mac = await crypto.subtle.sign("HMAC", key, signedContent);
      const expected = btoa(String.fromCharCode(...new Uint8Array(mac)));
      if (given.some((g) => safeEqual(g, expected))) return true;
    } catch {
      // malformed secret in WHSEC_LIST: skip it and try the next one
    }
  }
  return false;
}

/**
 * Slack -> Worker: "v0:<timestamp>:<raw body>" signed with the app's signing secret.
 * @param {string} rawBody @param {Headers} headers @param {string} signingSecret
 */
export async function isValidSlackSignature(rawBody, headers, signingSecret) {
  const timestamp = headers.get("x-slack-request-timestamp");
  const signature = headers.get("x-slack-signature");
  if (!timestamp || !signature) return false;
  if (Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false; // replay guard

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(signingSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`v0:${timestamp}:${rawBody}`));
  return safeEqual(signature, `v0=${toHex(mac)}`);
}
