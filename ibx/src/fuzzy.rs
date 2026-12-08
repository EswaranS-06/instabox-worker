use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::catalog::{CatalogCommand, CommandCategory};
use crate::redact::redact;

const MAX_HISTORY: usize = 200;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HistoryStore {
    #[serde(default)]
    pub entries: Vec<String>,
    #[serde(default)]
    pub counts: BTreeMap<String, u32>,
    #[serde(default)]
    pub recency: BTreeMap<String, u64>,
    #[serde(default)]
    pub seq: u64,
}

impl HistoryStore {
    pub fn path(vault_dir: &Path) -> PathBuf {
        vault_dir.join("history.json")
    }

    pub fn load(vault_dir: &Path) -> Self {
        let p = Self::path(vault_dir);
        let Ok(raw) = fs::read_to_string(p) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn record_command(&mut self, vault_dir: &Path, cmd_id: &str, full_line: &str) {
        let scrubbed_line = redact(full_line.trim());
        if !scrubbed_line.is_empty()
            && self.entries.last().map(String::as_str) != Some(scrubbed_line.as_str())
        {
            self.entries.push(scrubbed_line);
            if self.entries.len() > MAX_HISTORY {
                let drop_n = self.entries.len() - MAX_HISTORY;
                self.entries.drain(0..drop_n);
            }
        }
        self.seq += 1;
        *self.counts.entry(cmd_id.to_string()).or_insert(0) += 1;
        self.recency.insert(cmd_id.to_string(), self.seq);
        let _ = self.save(vault_dir);
    }

    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        fs::create_dir_all(vault_dir)?;
        fs::set_permissions(vault_dir, Permissions::from_mode(0o700))?;
        let p = Self::path(vault_dir);
        let json = serde_json::to_string_pretty(self)? + "\n";
        let mut tmp = NamedTempFile::new_in(vault_dir)?;
        tmp.as_file()
            .set_permissions(Permissions::from_mode(0o600))?;
        tmp.write_all(json.as_bytes())?;
        tmp.as_file().flush()?;
        tmp.persist(&p).map_err(|e| anyhow!(e.error))?;
        fs::set_permissions(&p, Permissions::from_mode(0o600))?;
        Ok(())
    }

    pub fn boost(&self, cmd_id: &str) -> u32 {
        let count = self.counts.get(cmd_id).copied().unwrap_or(0);
        if count == 0 {
            return 0;
        }
        let rec = self.recency.get(cmd_id).copied().unwrap_or(0);
        let rec_bonus = if self.seq > 0 {
            let age = self.seq.saturating_sub(rec);
            200u32.saturating_sub((age.min(40) as u32) * 5)
        } else {
            0
        };
        count.min(30) * 20 + rec_bonus
    }
}

#[derive(Debug, Clone)]
pub struct ScoredCommand {
    pub index: usize,
    pub score: u32,
    pub matched_indices: Vec<u32>,
    pub recent: bool,
}

fn category_rank(c: CommandCategory) -> u8 {
    match c {
        CommandCategory::InstaBoxCli => 0,
        CommandCategory::Accounts => 1,
        CommandCategory::App => 2,
    }
}

/// Filter and rank commands using `nucleo-matcher` across name, aliases, and description.
pub fn filter_commands(
    query: &str,
    commands: &[CatalogCommand],
    history: &HistoryStore,
    matcher: &mut Matcher,
) -> Vec<ScoredCommand> {
    let q = query.trim();
    if q.is_empty() {
        let mut used = Vec::new();
        let mut rest = Vec::new();
        for (idx, cmd) in commands.iter().enumerate() {
            let count = history.counts.get(&cmd.id).copied().unwrap_or(0);
            if count > 0 {
                used.push(ScoredCommand {
                    index: idx,
                    score: history.boost(&cmd.id),
                    matched_indices: Vec::new(),
                    recent: true,
                });
            } else {
                rest.push((category_rank(cmd.category), idx));
            }
        }
        used.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| commands[a.index].id.cmp(&commands[b.index].id))
        });
        rest.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| commands[a.1].id.cmp(&commands[b.1].id))
        });
        let mut out = used;
        out.extend(rest.into_iter().map(|(_, idx)| ScoredCommand {
            index: idx,
            score: 0,
            matched_indices: Vec::new(),
            recent: false,
        }));
        return out;
    }

    let pattern = Pattern::parse(q, CaseMatching::Ignore, Normalization::Smart);
    let mut buf = Vec::new();
    let mut idx_buf = Vec::new();
    let mut results = Vec::new();

    for (idx, cmd) in commands.iter().enumerate() {
        idx_buf.clear();
        let mut best: Option<(u32, Vec<u32>)> = None;

        let hay = Utf32Str::new(&cmd.id, &mut buf);
        if let Some(s) = pattern.indices(hay, matcher, &mut idx_buf) {
            let prefix_bonus = if cmd.id.to_lowercase().starts_with(&q.to_lowercase()) {
                300
            } else {
                0
            };
            best = Some((s + 400 + prefix_bonus, idx_buf.clone()));
        }

        for alias in &cmd.aliases {
            let hay_a = Utf32Str::new(alias, &mut buf);
            if let Some(s) = pattern.score(hay_a, matcher) {
                let cand = s + 250;
                if best.as_ref().is_none_or(|(cur, _)| cand > *cur) {
                    best = Some((cand, best.as_ref().map(|b| b.1.clone()).unwrap_or_default()));
                }
            }
        }

        let hay_d = Utf32Str::new(&cmd.description, &mut buf);
        if let Some(s) = pattern.score(hay_d, matcher) {
            if best.as_ref().is_none_or(|(cur, _)| s > *cur) {
                best = Some((s, best.as_ref().map(|b| b.1.clone()).unwrap_or_default()));
            }
        }

        if let Some((score, matched_indices)) = best {
            let boost = history.boost(&cmd.id);
            results.push(ScoredCommand {
                index: idx,
                score: score.saturating_add(boost),
                matched_indices,
                recent: boost > 0,
            });
        }
    }

    results.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| commands[a.index].id.cmp(&commands[b.index].id))
    });
    results
}

pub fn make_matcher() -> Matcher {
    Matcher::new(Config::DEFAULT)
}

pub fn filter_strings(query: &str, items: &[String], matcher: &mut Matcher) -> Vec<(usize, u32)> {
    let q = query.trim();
    if q.is_empty() {
        return items.iter().enumerate().map(|(i, _)| (i, 0)).collect();
    }
    let pattern = Pattern::parse(q, CaseMatching::Ignore, Normalization::Smart);
    let mut buf = Vec::new();
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let hay = Utf32Str::new(item, &mut buf);
        if let Some(s) = pattern.score(hay, matcher) {
            out.push((i, s));
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| items[a.0].cmp(&items[b.0])));
    out
}
