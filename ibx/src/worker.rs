use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, Result};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::platform::tokio_command;
use crate::redact::{redact, redact_with_extra};

pub const WORKER_CACHE_WAIT_SECS: u64 = 65;

/// Resolve the Worker base URL from `IBX_WORKER_URL` or `WORKER_URL` (empty if unset).
pub fn resolve_worker_url() -> String {
    for var in ["IBX_WORKER_URL", "WORKER_URL"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

/// Find the Worker repository root containing `scripts/add-account.mjs`.
pub fn resolve_worker_dir() -> PathBuf {
    for var in ["IBX_WORKER_DIR", "WORKER_DIR"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }

    let has_scripts = |p: &Path| p.join("scripts/add-account.mjs").is_file();

    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors() {
            if has_scripts(ancestor) {
                return ancestor.to_path_buf();
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if has_scripts(ancestor) {
                return ancestor.to_path_buf();
            }
        }
    }

    if let Some(repo_root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() {
        if has_scripts(repo_root) {
            return repo_root.to_path_buf();
        }
    }

    PathBuf::from(".")
}

/// Canonical `sandbox.*` and `snapshot.*` webhook events from `WebhookEventType`.
pub const ONBOARD_WEBHOOK_EVENTS: &[&str] = &[
    "sandbox.created",
    "sandbox.started",
    "sandbox.stopped",
    "sandbox.suspended",
    "sandbox.error",
    "sandbox.deleted",
    "snapshot.created",
    "snapshot.failed",
    "snapshot.deleted",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerHealth {
    pub ok: bool,
    pub missing: Vec<String>,
    pub optional_missing: Vec<String>,
    pub accounts: usize,
}

#[derive(Debug, Deserialize)]
struct RawWorkerHealth {
    ok: bool,
    #[serde(default)]
    missing: Vec<String>,
    #[serde(default, rename = "optionalMissing")]
    optional_missing: Vec<String>,
    #[serde(default)]
    accounts: usize,
}

pub struct WorkerSyncEnv {
    pub cloudflare_api_token: Zeroizing<String>,
    pub cloudflare_account_id: Zeroizing<String>,
    pub encryption_key: Zeroizing<String>,
}

/// Read required Worker D1 sync env vars (`CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, `ENCRYPTION_KEY`).
pub fn check_worker_sync_env() -> Result<WorkerSyncEnv> {
    let required = [
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_ACCOUNT_ID",
        "ENCRYPTION_KEY",
    ];
    let mut missing = Vec::new();
    let mut vals: Vec<Zeroizing<String>> = Vec::with_capacity(required.len());
    for name in required {
        match std::env::var(name) {
            Ok(v) if !v.trim().is_empty() => vals.push(Zeroizing::new(v.trim().to_string())),
            _ => {
                missing.push(name);
                vals.push(Zeroizing::new(String::new()));
            }
        }
    }
    if !missing.is_empty() {
        return Err(anyhow!(
            "Missing required environment variable(s): {}. Export them and try again.",
            missing.join(", ")
        ));
    }
    let mut it = vals.into_iter();
    Ok(WorkerSyncEnv {
        cloudflare_api_token: it.next().unwrap_or_default(),
        cloudflare_account_id: it.next().unwrap_or_default(),
        encryption_key: it.next().unwrap_or_default(),
    })
}

/// Uppercase label matching `scripts/add-account.mjs` convention.
pub fn worker_label(account_name: &str) -> String {
    account_name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Query `GET <worker_base_url>/health`.
pub async fn fetch_worker_health(worker_base_url: &str, client: &Client) -> Result<WorkerHealth> {
    let base = worker_base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(anyhow!(
            "Worker URL is not configured. Set IBX_WORKER_URL (e.g. https://<your-worker>.workers.dev)."
        ));
    }
    let url = format!("{base}/health");
    let resp = client
        .get(&url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| anyhow!("Failed calling {url}: {}", redact(&e.to_string())))?;

    let status = resp.status();
    let body = resp.text().await.map_err(|e| {
        anyhow!(
            "Failed reading /health response: {}",
            redact(&e.to_string())
        )
    })?;

    if !status.is_success() {
        return Err(anyhow!(
            "Worker /health returned HTTP {}: {}",
            status.as_u16(),
            redact(&body)
        ));
    }

    let raw: RawWorkerHealth = serde_json::from_str(&body)
        .map_err(|e| anyhow!("Invalid Worker /health JSON: {}", redact(&e.to_string())))?;
    Ok(WorkerHealth {
        ok: raw.ok,
        missing: raw.missing,
        optional_missing: raw.optional_missing,
        accounts: raw.accounts,
    })
}

pub struct CreatedWebhook {
    pub id: String,
    pub secret: Zeroizing<String>,
}

/// Create a webhook via `instabox webhooks create <url> --org <org_id> --event ... --json`.
/// Never prints or leaks the returned signing secret (`whsec_...`).
pub async fn create_worker_webhook(
    api_key: &str,
    org_id: &str,
    worker_base_url: &str,
    events: &[&str],
) -> Result<CreatedWebhook> {
    let base = worker_base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(anyhow!(
            "Worker URL is not configured. Set IBX_WORKER_URL (e.g. https://<your-worker>.workers.dev)."
        ));
    }
    let target_url = format!("{base}/");
    let mut args = vec![
        "webhooks".to_string(),
        "create".to_string(),
        target_url,
        "--org".to_string(),
        org_id.to_string(),
    ];
    for ev in events {
        args.push("--event".to_string());
        args.push((*ev).to_string());
    }
    args.push("--json".to_string());

    let output = tokio_command("instabox")
        .args(&args)
        .env("INSTABOX_API_KEY", api_key)
        .env("INSTABOX_NO_TELEMETRY", "1")
        .env("INSTABOX_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| {
            anyhow!(
                "Failed spawning `instabox webhooks create`: {}",
                redact_with_extra(&e.to_string(), &[api_key])
            )
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !output.status.success() {
        let msg = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(anyhow!(
            "instabox webhooks create failed: {}",
            redact_with_extra(msg, &[api_key])
        ));
    }

    let val: Value = serde_json::from_str(stdout.trim()).map_err(|e| {
        anyhow!(
            "Failed parsing `instabox webhooks create --json` output: {}",
            redact_with_extra(&e.to_string(), &[api_key])
        )
    })?;

    let wh_obj = val.get("webhook").unwrap_or(&val);
    let id = wh_obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("`instabox webhooks create --json` output missing webhook id"))?
        .to_string();

    let secret = wh_obj
        .get("secret")
        .or_else(|| wh_obj.get("signingSecret"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!("`instabox webhooks create --json` output missing signing secret")
        })?;

    Ok(CreatedWebhook {
        id,
        secret: Zeroizing::new(secret.to_string()),
    })
}

/// Trigger `instabox webhooks test <webhook_id> --org <org_id> --json`.
pub async fn test_worker_webhook(
    api_key: &str,
    org_id: &str,
    webhook_id: &str,
    extra_secrets: &[&str],
) -> Result<String> {
    let args = ["webhooks", "test", webhook_id, "--org", org_id, "--json"];
    let output = tokio_command("instabox")
        .args(args)
        .env("INSTABOX_API_KEY", api_key)
        .env("INSTABOX_NO_TELEMETRY", "1")
        .env("INSTABOX_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| {
            let mut secrets = vec![api_key];
            secrets.extend_from_slice(extra_secrets);
            anyhow!(
                "Failed spawning `instabox webhooks test`: {}",
                redact_with_extra(&e.to_string(), &secrets)
            )
        })?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut secrets = vec![api_key];
    secrets.extend_from_slice(extra_secrets);

    if !output.status.success() {
        let msg = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        return Err(anyhow!(
            "instabox webhooks test failed: {}",
            redact_with_extra(msg, &secrets)
        ));
    }

    Ok(redact_with_extra(stdout.trim(), &secrets))
}

/// Run `node scripts/add-account.mjs` inside `worker_dir` using subprocess list args (no shell).
/// Passes `WHSEC` empty (`""`) on key rotation so D1 retains the existing encrypted webhook secret.
pub async fn run_worker_add_account(
    worker_dir: &Path,
    org_id: &str,
    label: &str,
    api_key: &str,
    whsec: &str,
    env_vars: &WorkerSyncEnv,
) -> Result<Vec<String>> {
    if !worker_dir.exists() {
        return Err(anyhow!(
            "Worker directory '{}' does not exist",
            worker_dir.display()
        ));
    }
    let script = worker_dir.join("scripts/add-account.mjs");
    if !script.exists() {
        return Err(anyhow!("Worker script '{}' not found", script.display()));
    }

    let output = tokio_command("node")
        .args(["scripts/add-account.mjs"])
        .current_dir(worker_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("ORG_ID", org_id)
        .env("LABEL", label)
        .env("API_KEY", api_key)
        .env("WHSEC", whsec)
        .env("ENCRYPTION_KEY", env_vars.encryption_key.as_str())
        .env(
            "CLOUDFLARE_API_TOKEN",
            env_vars.cloudflare_api_token.as_str(),
        )
        .env(
            "CLOUDFLARE_ACCOUNT_ID",
            env_vars.cloudflare_account_id.as_str(),
        )
        .output()
        .await
        .map_err(|e| {
            anyhow!(
                "Failed spawning `node scripts/add-account.mjs`: {}",
                redact_with_extra(
                    &e.to_string(),
                    &[
                        api_key,
                        whsec,
                        env_vars.encryption_key.as_str(),
                        env_vars.cloudflare_api_token.as_str(),
                    ]
                )
            )
        })?;

    let secrets = [
        api_key,
        whsec,
        env_vars.encryption_key.as_str(),
        env_vars.cloudflare_api_token.as_str(),
    ];
    let stdout = redact_with_extra(&String::from_utf8_lossy(&output.stdout), &secrets);
    let stderr = redact_with_extra(&String::from_utf8_lossy(&output.stderr), &secrets);

    if !output.status.success() {
        let msg = if stderr.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        return Err(anyhow!("add-account.mjs failed: {msg}"));
    }

    let mut lines: Vec<String> = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    if lines.is_empty() {
        lines.push(format!("Upserted {org_id} ({label}) into Worker D1."));
    }
    Ok(lines)
}
