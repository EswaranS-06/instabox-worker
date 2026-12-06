import { execFileSync } from "node:child_process";

const REQUIRED_SECRETS = [
  "SLACK_URL",
  "SLACK_SIGNING_SECRET",
  "SLACK_ALLOWED_USERS",
  "SLACK_ALLOWED_CHANNEL",
  "ENCRYPTION_KEY",
];

const OPTIONAL_SECRETS = ["SLACK_BOT_TOKEN"];

let raw;
try {
  raw = execFileSync("npx", ["wrangler", "secret", "list"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
} catch (err) {
  console.error("Failed to run wrangler secret list:", err.message);
  process.exit(1);
}

let list;
try {
  list = JSON.parse(raw);
} catch {
  console.error("Could not parse wrangler secret list output as JSON.");
  process.exit(1);
}

const present = new Set(Array.isArray(list) ? list.map((item) => item?.name).filter(Boolean) : []);
const missing = REQUIRED_SECRETS.filter((name) => !present.has(name));
const missingOptional = OPTIONAL_SECRETS.filter((name) => !present.has(name));

if (missing.length > 0) {
  console.error("Missing required secrets:", missing.join(", "));
  process.exit(1);
}

if (missingOptional.length > 0) {
  console.warn("Warning: optional secrets not set:", missingOptional.join(", "));
}

console.log("All required secrets present:", REQUIRED_SECRETS.join(", "));
