use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{anyhow, Result};
use futures::stream::{self, StreamExt};
use reqwest::Client;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::orgs::{fetch_me_pinned_org_http, fetch_orgs_http};
use crate::redact::redact_with_extra;
use crate::vault::Vault;

const MAX_PARALLEL_VERIFIES: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRowStatus {
    Added,
    Replaced,
    Skipped,
    Failed,
}

impl ImportRowStatus {
    pub fn label(self, dry_run: bool) -> &'static str {
        match (self, dry_run) {
            (Self::Added, false) => "added",
            (Self::Added, true) => "would add",
            (Self::Replaced, false) => "replaced",
            (Self::Replaced, true) => "would replace",
            (Self::Skipped, _) => "skipped",
            (Self::Failed, _) => "failed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImportRowResult {
    pub name: String,
    pub org_id: Option<String>,
    pub status: ImportRowStatus,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct BulkImportReport {
    pub file_display: String,
    pub dry_run: bool,
    pub rows: Vec<ImportRowResult>,
}

impl BulkImportReport {
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let mut added = 0;
        let mut replaced = 0;
        let mut skipped = 0;
        let mut failed = 0;
        for r in &self.rows {
            match r.status {
                ImportRowStatus::Added => added += 1,
                ImportRowStatus::Replaced => replaced += 1,
                ImportRowStatus::Skipped => skipped += 1,
                ImportRowStatus::Failed => failed += 1,
            }
        }
        (added, replaced, skipped, failed)
    }

    pub fn format_lines(&self) -> Vec<String> {
        let name_w = self
            .rows
            .iter()
            .map(|r| r.name.len())
            .max()
            .unwrap_or(4)
            .max(4);
        let org_w = self
            .rows
            .iter()
            .map(|r| r.org_id.as_deref().unwrap_or("-").len())
            .max()
            .unwrap_or(6)
            .max(6);
        let st_w = self
            .rows
            .iter()
            .map(|r| r.status.label(self.dry_run).len())
            .max()
            .unwrap_or(6)
            .max(6);

        let mut lines = Vec::with_capacity(self.rows.len() + 5);
        lines.push(format!(
            "{:<name_w$}  {:<org_w$}  {:<st_w$}  REASON",
            "NAME", "ORG_ID", "STATUS"
        ));
        lines.push(format!(
            "{}  {}  {}  ------",
            "-".repeat(name_w),
            "-".repeat(org_w),
            "-".repeat(st_w)
        ));
        for r in &self.rows {
            let org = r.org_id.as_deref().unwrap_or("-");
            let st = r.status.label(self.dry_run);
            lines.push(format!(
                "{:<name_w$}  {:<org_w$}  {:<st_w$}  {}",
                r.name, org, st, r.reason
            ));
        }

        let (added, replaced, skipped, failed) = self.counts();
        let verb = if self.dry_run { "dry-run" } else { "import" };
        lines.push(format!(
            "Summary ({verb}): {added} added, {replaced} replaced, {skipped} skipped, {failed} failed"
        ));
        lines.push(format!(
            "Reminder: delete {} so plaintext API keys are not left on disk.",
            self.file_display
        ));
        lines
    }
}

/// Parse and validate an `accounts.json` file (`{"E02":"ibk_..."}`) before any API call.
/// Parse errors never echo file contents or API keys.
pub fn parse_import_file(path: &Path) -> Result<Vec<(String, Zeroizing<String>)>> {
    let raw = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| anyhow!("Failed reading {}: {}", path.display(), e))?,
    );

    let val: Value = serde_json::from_str(&raw).map_err(|_| {
        anyhow!("Invalid JSON in import file: expected an object {{\"NAME\":\"ibk_...\"}}")
    })?;

    let Some(obj) = val.as_object() else {
        return Err(anyhow!(
            "Import JSON must be an object mapping account names to API keys {{\"NAME\":\"ibk_...\"}}"
        ));
    };

    if obj.is_empty() {
        return Err(anyhow!("Import file contains no accounts"));
    }

    let mut seen_names: HashSet<String> = HashSet::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut entries: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(obj.len());

    for (raw_name, raw_val) in obj {
        let cleaned_name = Vault::validate_name(raw_name)?;
        let lower_name = cleaned_name.to_lowercase();
        if !seen_names.insert(lower_name) {
            return Err(anyhow!(
                "Duplicate account name (case-insensitive): {cleaned_name}"
            ));
        }

        let Some(raw_key) = raw_val.as_str() else {
            return Err(anyhow!(
                "API key for '{cleaned_name}' must be a JSON string starting with ibk_"
            ));
        };
        let key = Zeroizing::new(raw_key.trim().to_string());
        if !key.starts_with("ibk_") || key.len() <= 4 {
            return Err(anyhow!("API key for '{cleaned_name}' must start with ibk_"));
        }
        if key.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(anyhow!(
                "API key for '{cleaned_name}' must not contain spaces or control characters"
            ));
        }
        if !seen_keys.insert((*key).clone()) {
            return Err(anyhow!(
                "Duplicate API key found for account '{cleaned_name}'"
            ));
        }

        entries.push((cleaned_name, key));
    }

    Ok(entries)
}

/// Verify all entries (max 5 parallel, respecting 429) and atomically update the vault unless `dry_run`.
pub async fn run_bulk_import(
    vault: &mut Vault,
    path: &Path,
    api_base: &str,
    client: &Client,
    max_retry_wait_secs: u64,
    replace: bool,
    dry_run: bool,
) -> Result<BulkImportReport> {
    let entries = parse_import_file(path)?;
    let existing = vault.list()?;

    let existing_by_name: HashMap<String, Option<String>> = existing
        .iter()
        .map(|a| (a.name.to_lowercase(), a.org_id.clone()))
        .collect();
    let existing_by_org: HashMap<String, String> = existing
        .iter()
        .filter_map(|a| a.org_id.as_ref().map(|o| (o.clone(), a.name.clone())))
        .collect();

    let total = entries.len();
    type VerifiedImportItem = (
        usize,
        String,
        Zeroizing<String>,
        std::result::Result<String, String>,
    );
    let verified: Vec<VerifiedImportItem> =
        stream::iter(entries.into_iter().enumerate().map(|(idx, (name, key))| {
            let client = client.clone();
            let api_base = api_base.to_string();
            async move {
                let res = fetch_orgs_http(&api_base, &key, &client, max_retry_wait_secs).await;
                let mapped = match res {
                    Ok(orgs) => {
                        if orgs.len() == 1 {
                            Ok(orgs[0].id.clone())
                        } else {
                            let count = orgs.len();
                            match fetch_me_pinned_org_http(
                                &api_base,
                                &key,
                                &client,
                                max_retry_wait_secs,
                            )
                            .await
                            {
                                Ok(Some(pinned)) => Ok(pinned),
                                Ok(None) if count == 0 => {
                                    Err("no org returned for key".to_string())
                                }
                                Ok(None) => Err(format!(
                                    "key has {count} orgs and /v1/me has no pinned orgId (use 'account add')"
                                )),
                                Err(me_err) if count == 0 => {
                                    Err(redact_with_extra(&me_err.to_string(), &[key.as_str()]))
                                }
                                Err(me_err) => Err(format!(
                                    "key has {count} orgs and /v1/me lookup failed: {}",
                                    redact_with_extra(&me_err.to_string(), &[key.as_str()])
                                )),
                            }
                        }
                    }
                    Err(e) => Err(redact_with_extra(&e.to_string(), &[key.as_str()])),
                };
                (idx, name, key, mapped)
            }
        }))
        .buffer_unordered(MAX_PARALLEL_VERIFIES)
        .collect()
        .await;

    let mut ordered = verified;
    ordered.sort_by_key(|(idx, _, _, _)| *idx);

    let mut rows: Vec<ImportRowResult> = Vec::with_capacity(total);
    let mut to_write: Vec<(String, Zeroizing<String>, String)> = Vec::new();
    let mut batch_orgs: HashSet<String> = HashSet::new();

    for (_, name, key, org_res) in ordered {
        let org_id = match org_res {
            Ok(oid) => oid,
            Err(reason) => {
                rows.push(ImportRowResult {
                    name,
                    org_id: None,
                    status: ImportRowStatus::Failed,
                    reason,
                });
                continue;
            }
        };

        if !batch_orgs.insert(org_id.clone()) {
            rows.push(ImportRowResult {
                name,
                org_id: Some(org_id),
                status: ImportRowStatus::Skipped,
                reason: "duplicate org_id in import file".to_string(),
            });
            continue;
        }

        let name_exists = existing_by_name.contains_key(&name.to_lowercase());
        let org_owner = existing_by_org.get(&org_id);

        if name_exists || org_owner.is_some() {
            if !replace {
                let reason = if name_exists && org_owner.is_some() {
                    "name and org_id already exist (use --replace)".to_string()
                } else if name_exists {
                    "account name already exists (use --replace)".to_string()
                } else {
                    format!(
                        "org_id already in vault as '{}' (use --replace)",
                        org_owner.map(String::as_str).unwrap_or("existing")
                    )
                };
                rows.push(ImportRowResult {
                    name,
                    org_id: Some(org_id),
                    status: ImportRowStatus::Skipped,
                    reason,
                });
                continue;
            }
            if name_exists
                && org_owner.is_some_and(|owner| owner.to_lowercase() != name.to_lowercase())
            {
                rows.push(ImportRowResult {
                    name,
                    org_id: Some(org_id),
                    status: ImportRowStatus::Failed,
                    reason: format!(
                        "conflict: name exists and org_id belongs to '{}'",
                        org_owner.map(String::as_str).unwrap_or("")
                    ),
                });
                continue;
            }
            to_write.push((name.clone(), key, org_id.clone()));
            rows.push(ImportRowResult {
                name,
                org_id: Some(org_id),
                status: ImportRowStatus::Replaced,
                reason: "verified".to_string(),
            });
        } else {
            to_write.push((name.clone(), key, org_id.clone()));
            rows.push(ImportRowResult {
                name,
                org_id: Some(org_id),
                status: ImportRowStatus::Added,
                reason: "verified".to_string(),
            });
        }
    }

    if !dry_run && !to_write.is_empty() {
        vault.upsert_batch(&to_write, replace)?;
    }

    Ok(BulkImportReport {
        file_display: path.display().to_string(),
        dry_run,
        rows,
    })
}
