use std::time::Duration;

use anyhow::{anyhow, Result};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;

use crate::redact::redact_with_extra;
use crate::runner::PlanUsage;

pub const DEFAULT_API_BASE: &str = "https://api.instabox.sh";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgInfo {
    pub id: String,
    pub name: String,
    pub tier: String,
    pub kind: String, // "personal" | "workspace"
    pub personal: bool,
    pub role: Option<String>,
    pub pinned: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgLookupSource {
    V1Orgs,
    WhoamiFallback,
}

impl OrgLookupSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::V1Orgs => "GET /v1/orgs",
            Self::WhoamiFallback => "instabox whoami --json (fallback)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct OrgLookupResult {
    pub orgs: Vec<OrgInfo>,
    pub pinned_org_id: Option<String>,
    pub source: OrgLookupSource,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawOrgList {
    #[serde(default)]
    orgs: Vec<RawOrg>,
}

#[derive(Debug, Deserialize)]
struct RawOrg {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    tier: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    personal: bool,
    #[serde(default)]
    role: Option<String>,
}

pub fn build_http_client() -> Result<Client> {
    Client::builder()
        .use_rustls_tls()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| anyhow!("Failed to build HTTP client: {e}"))
}

fn parse_retry_after(header_val: Option<&str>, cap_secs: u64) -> Duration {
    let parsed = header_val
        .and_then(|s| s.trim().parse::<f64>().ok())
        .unwrap_or(1.0)
        .clamp(0.0, cap_secs as f64);
    Duration::from_secs_f64(parsed)
}

/// Fetch `/v1/orgs` using `X-API-Key`, retrying once on 429 or 5xx. Never logs or leaks the key.
pub async fn fetch_orgs_http(
    base_url: &str,
    api_key: &str,
    client: &Client,
    max_retry_wait_secs: u64,
) -> Result<Vec<OrgInfo>> {
    let url = format!("{}/v1/orgs", base_url.trim_end_matches('/'));
    for attempt in 0..2 {
        let resp = match client.get(&url).header("X-API-Key", api_key).send().await {
            Ok(r) => r,
            Err(e) => {
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                }
                return Err(anyhow!(redact_with_extra(
                    &format!("Network error calling /v1/orgs: {e}"),
                    &[api_key]
                )));
            }
        };

        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        if status.is_success() {
            let body_text = resp.text().await.map_err(|e| {
                anyhow!(redact_with_extra(
                    &format!("Failed reading /v1/orgs body: {e}"),
                    &[api_key]
                ))
            })?;
            let parsed: RawOrgList = serde_json::from_str(&body_text).map_err(|e| {
                anyhow!(redact_with_extra(
                    &format!("Invalid /v1/orgs JSON: {e}"),
                    &[api_key]
                ))
            })?;
            let orgs = parsed
                .orgs
                .into_iter()
                .map(|o| {
                    let kind = if !o.kind.is_empty() {
                        o.kind
                    } else if o.personal {
                        "personal".to_string()
                    } else {
                        "workspace".to_string()
                    };
                    OrgInfo {
                        id: o.id,
                        name: o.name,
                        tier: if o.tier.is_empty() {
                            "unknown".to_string()
                        } else {
                            o.tier
                        },
                        personal: o.personal || kind == "personal",
                        kind,
                        role: o.role,
                        pinned: false,
                    }
                })
                .collect();
            return Ok(orgs);
        }

        if attempt == 0 && (status.as_u16() == 429 || status.is_server_error()) {
            let wait = if status.as_u16() == 429 {
                parse_retry_after(retry_after.as_deref(), max_retry_wait_secs)
            } else {
                Duration::from_millis(150)
            };
            tokio::time::sleep(wait).await;
            continue;
        }

        let err_body = resp.text().await.unwrap_or_default();
        let msg = match status.as_u16() {
            401 => "API key rejected by /v1/orgs (401)".to_string(),
            403 => "API key rejected by /v1/orgs (403 permission/scope)".to_string(),
            429 => "Rate-limited by /v1/orgs (429)".to_string(),
            code => redact_with_extra(
                &format!("/v1/orgs returned HTTP {code}: {err_body}"),
                &[api_key],
            ),
        };
        return Err(anyhow!(msg));
    }
    Err(anyhow!("/v1/orgs failed"))
}

/// Fetch `/v1/me` using `X-API-Key` to read a pinned `orgId` (retrying once on 429 or 5xx).
pub async fn fetch_me_pinned_org_http(
    base_url: &str,
    api_key: &str,
    client: &Client,
    max_retry_wait_secs: u64,
) -> Result<Option<String>> {
    let url = format!("{}/v1/me", base_url.trim_end_matches('/'));
    for attempt in 0..2 {
        let resp = match client.get(&url).header("X-API-Key", api_key).send().await {
            Ok(r) => r,
            Err(e) => {
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                }
                return Err(anyhow!(redact_with_extra(
                    &format!("Network error calling /v1/me: {e}"),
                    &[api_key]
                )));
            }
        };

        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);

        if status.is_success() {
            let body_text = resp.text().await.map_err(|e| {
                anyhow!(redact_with_extra(
                    &format!("Failed reading /v1/me body: {e}"),
                    &[api_key]
                ))
            })?;
            let val: Value = serde_json::from_str(&body_text).map_err(|e| {
                anyhow!(redact_with_extra(
                    &format!("Invalid /v1/me JSON: {e}"),
                    &[api_key]
                ))
            })?;
            let pinned = val
                .get("orgId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    val.get("org")
                        .and_then(|o| o.get("id"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(ToString::to_string);
            return Ok(pinned);
        }

        if (status.as_u16() == 429 || status.is_server_error()) && attempt == 0 {
            let wait = if status.as_u16() == 429 {
                parse_retry_after(retry_after.as_deref(), max_retry_wait_secs)
            } else {
                Duration::from_millis(150)
            };
            tokio::time::sleep(wait).await;
            continue;
        }

        return Err(anyhow!("/v1/me returned HTTP {}", status.as_u16()));
    }
    Err(anyhow!("/v1/me failed"))
}

/// Extract org metadata from `instabox whoami --json` output.
pub fn org_from_whoami(whoami: &Value) -> Option<OrgInfo> {
    if let Some(org) = whoami.get("org").and_then(Value::as_object) {
        let id = org.get("id").and_then(Value::as_str)?.trim();
        if id.is_empty() {
            return None;
        }
        let kind = org
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("personal")
            .to_string();
        let personal = org
            .get("personal")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| kind == "personal");
        return Some(OrgInfo {
            id: id.to_string(),
            name: org
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("org")
                .to_string(),
            tier: org
                .get("tier")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
            kind,
            personal,
            role: org
                .get("role")
                .and_then(Value::as_str)
                .map(ToString::to_string),
            pinned: true,
        });
    }

    if let Some(org_id) = whoami.get("orgId").and_then(Value::as_str) {
        let id = org_id.trim();
        if !id.is_empty() {
            return Some(OrgInfo {
                id: id.to_string(),
                name: "workspace".to_string(),
                tier: "unknown".to_string(),
                kind: "workspace".to_string(),
                personal: false,
                role: None,
                pinned: true,
            });
        }
    }
    None
}

/// Resolve orgs via `GET /v1/orgs`, falling back to `instabox whoami --json` if rejected/empty.
pub async fn resolve_org_with_fallback(
    base_url: &str,
    api_key: &str,
    whoami: Option<&Value>,
    client: &Client,
    max_retry_wait_secs: u64,
) -> Result<OrgLookupResult> {
    let pinned_from_whoami = whoami
        .and_then(|w| {
            w.get("orgId").and_then(Value::as_str).or_else(|| {
                w.get("org")
                    .and_then(|o| o.get("id"))
                    .and_then(Value::as_str)
            })
        })
        .map(ToString::to_string);

    match fetch_orgs_http(base_url, api_key, client, max_retry_wait_secs).await {
        Ok(mut orgs) if !orgs.is_empty() => {
            let mut chosen_pinned = pinned_from_whoami.clone();
            if chosen_pinned.is_none() {
                if orgs.len() == 1 {
                    chosen_pinned = Some(orgs[0].id.clone());
                } else if let Some(p) = orgs.iter().find(|o| o.personal) {
                    chosen_pinned = Some(p.id.clone());
                }
            }
            for o in &mut orgs {
                if chosen_pinned.as_deref() == Some(o.id.as_str()) {
                    o.pinned = true;
                }
            }
            Ok(OrgLookupResult {
                orgs,
                pinned_org_id: chosen_pinned,
                source: OrgLookupSource::V1Orgs,
                fallback_reason: None,
            })
        }
        Ok(_) => {
            if let Some(w) = whoami.and_then(org_from_whoami) {
                let pid = w.id.clone();
                Ok(OrgLookupResult {
                    orgs: vec![w],
                    pinned_org_id: Some(pid),
                    source: OrgLookupSource::WhoamiFallback,
                    fallback_reason: Some("/v1/orgs returned empty list".to_string()),
                })
            } else {
                Err(anyhow!(
                    "/v1/orgs returned no orgs and whoami had no org metadata"
                ))
            }
        }
        Err(err) => {
            if let Some(w) = whoami.and_then(org_from_whoami) {
                let pid = w.id.clone();
                Ok(OrgLookupResult {
                    orgs: vec![w],
                    pinned_org_id: Some(pid),
                    source: OrgLookupSource::WhoamiFallback,
                    fallback_reason: Some(err.to_string()),
                })
            } else {
                Err(err)
            }
        }
    }
}

/// Ready-to-run Worker script command (never contains the API key).
pub fn worker_add_command(org_id: &str, account_name: &str) -> String {
    let label: String = account_name
        .trim()
        .to_uppercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(
        "ORG_ID={} LABEL={} node scripts/add-account.mjs",
        org_id.trim(),
        label
    )
}

pub fn format_account_add_card(
    org: &OrgInfo,
    usage: Option<&PlanUsage>,
    source: OrgLookupSource,
) -> String {
    let usage_txt = usage
        .map(PlanUsage::format_top_bar)
        .unwrap_or_else(|| "usage unavailable".to_string());
    format!(
        "Key OK · org {} ({}) · {} · {} [source: {}]",
        org.id,
        org.kind,
        org.tier,
        usage_txt,
        source.label()
    )
}
