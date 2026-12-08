use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use nucleo_matcher::Matcher;
use reqwest::Client;
use serde_json::Value;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::catalog::{
    builtin_commands, discover_catalog, fetch_cli_version, load_cached_catalog,
    save_cached_catalog, ArgKind, CachedCatalog, CatalogCommand, CommandCategory, FlagSpec,
};
use crate::fuzzy::{filter_commands, filter_strings, make_matcher, HistoryStore, ScoredCommand};
use crate::import::run_bulk_import;
use crate::orgs::{
    build_http_client, format_account_add_card, resolve_org_with_fallback, worker_add_command,
    OrgInfo, OrgLookupResult, DEFAULT_API_BASE,
};
use crate::redact::{redact, redact_with_extra};
use crate::runner::{
    fetch_machines_json, fetch_secrets_json, fetch_snapshots_json, fetch_templates_json,
    fetch_usage_json, fetch_webhooks_json, format_table, run_streaming_command,
    table_kind_for_path, verify_key_via_cli, PlanUsage, RunnerEvent,
};
use crate::vault::{AccountSummary, Vault};
use crate::worker::{
    check_worker_sync_env, create_worker_webhook, fetch_worker_health, resolve_worker_dir,
    resolve_worker_url, run_worker_add_account, test_worker_webhook, worker_label,
    ONBOARD_WEBHOOK_EVENTS, WORKER_CACHE_WAIT_SECS,
};

pub const MAX_OUTPUT_LINES: usize = 5000;
const SUGGESTION_CACHE_TTL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub enum AppEvent {
    Runner(RunnerEvent),
    CatalogReady(CachedCatalog),
    UsageReady {
        account_id: String,
        usage: Result<PlanUsage, String>,
    },
    MachinesReady {
        account_id: String,
        items: Vec<String>,
    },
    SnapshotsReady {
        account_id: String,
        items: Vec<String>,
    },
    WebhooksReady {
        account_id: String,
        items: Vec<String>,
    },
    TemplatesReady {
        account_id: String,
        items: Vec<String>,
    },
    SecretsReady {
        account_id: String,
        items: Vec<String>,
    },
    AddAccountResult {
        name: String,
        key: Zeroizing<String>,
        whoami_ok: Result<Value, String>,
        usage: Option<PlanUsage>,
        org_lookup: Result<OrgLookupResult, String>,
    },
    RotateCheckResult {
        account_id: String,
        new_key: Zeroizing<String>,
        whoami_ok: Result<Value, String>,
        org_lookup: Result<OrgLookupResult, String>,
    },
    OrgRefreshResult {
        account_id: String,
        org_lookup: Result<OrgLookupResult, String>,
    },
    TestKeyResult {
        account_id: String,
        result: Result<String, String>,
    },
    WorkerProgress(String),
    WorkerDone {
        summary: String,
        notice: Option<String>,
    },
    BulkImportDone {
        lines: Vec<String>,
        summary: String,
        notice: Option<String>,
        reload_vault: bool,
    },
    RunInteractive {
        args: Vec<String>,
        api_key: Option<Zeroizing<String>>,
        cmd_label: String,
    },
    Osc52Copy(String),
    Quit,
}

#[derive(Debug, Clone)]
pub struct ArgSession {
    pub command: CatalogCommand,
    pub collected_args: Vec<String>,
    pub step_index: usize,
    pub current_input: String,
    pub selected_suggestion: usize,
    pub active_flag: Option<FlagSpec>,
}

#[derive(Debug, Clone)]
pub struct HintInfo {
    pub slots: Vec<(String, bool, bool)>, // (text, is_current, is_required)
    pub slot_description: String,
    pub example: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ModalState {
    None,
    AccountSwitcher {
        selected: usize,
    },
    AddAccount {
        name: String,
        key: Zeroizing<String>,
        focus_field: usize,
        error: Option<String>,
        verifying: bool,
        failed_once: bool,
    },
    PickOrg {
        name: String,
        key: Zeroizing<String>,
        orgs: Vec<OrgInfo>,
        selected: usize,
        usage: Option<PlanUsage>,
        source: crate::orgs::OrgLookupSource,
    },
    RotateKey {
        account_idx: usize,
        new_key: Zeroizing<String>,
        focus_field: usize,
        error: Option<String>,
        verifying: bool,
    },
    ConfirmRotateOrgMismatch {
        account_id: String,
        account_name: String,
        old_org_id: String,
        new_org: OrgInfo,
        new_key: Zeroizing<String>,
    },
    RemoveAccount {
        account_idx: usize,
        confirm_text: String,
        focus_field: usize,
        error: Option<String>,
    },
    AccountOrg {
        account_idx: usize,
        status: Option<String>,
    },
    ImportAccounts {
        path: String,
        replace: bool,
        dry_run: bool,
        focus_field: usize,
        error: Option<String>,
        running: bool,
    },
    OnboardConfirmWebhook {
        account_id: String,
        account_name: String,
        org_id: String,
        typed: String,
        error: Option<String>,
    },
    ConfirmDestructive {
        cmd_label: String,
        args: Vec<String>,
        expected_target: String,
        typed: String,
        error: Option<String>,
        interactive: bool,
        requires_signin: bool,
    },
}

pub struct AppState {
    pub vault: Vault,
    pub accounts: Vec<AccountSummary>,
    pub active_account: Option<AccountSummary>,
    pub cli_version: String,
    pub commands: Vec<CatalogCommand>,
    pub history: HistoryStore,
    pub matcher: Matcher,

    pub api_base_url: String,
    pub worker_base_url: String,
    pub worker_dir: PathBuf,
    pub worker_cache_wait_secs: u64,
    pub http_client: Client,
    pub max_retry_wait_secs: u64,
    pub usage_by_account: BTreeMap<String, PlanUsage>,
    pub pending_onboard: bool,

    // Palette state
    pub input: String,
    pub filtered: Vec<ScoredCommand>,
    pub selected_cmd: usize,
    pub arg_session: Option<ArgSession>,
    pub last_palette_ms: f64,
    pub last_hint_ms: f64,
    pub show_help_panel: bool,

    // Output ring buffer (5000 lines)
    pub output: VecDeque<String>,
    pub scroll_from_bottom: usize,
    pub last_command_summary: String,

    // Live suggestions cache (10s TTL) + loading states
    pub cached_machines: Vec<String>,
    pub machines_fetched_at: Option<Instant>,
    pub loading_machines: bool,

    pub cached_snapshots: Vec<String>,
    pub snapshots_fetched_at: Option<Instant>,
    pub loading_snapshots: bool,

    pub cached_webhooks: Vec<String>,
    pub webhooks_fetched_at: Option<Instant>,
    pub loading_webhooks: bool,

    pub cached_templates: Vec<String>,
    pub templates_fetched_at: Option<Instant>,
    pub loading_templates: bool,

    pub cached_secrets: Vec<String>,
    pub secrets_fetched_at: Option<Instant>,
    pub loading_secrets: bool,

    pub plan_usage: Option<PlanUsage>,

    // Running command state
    pub running_label: Option<String>,
    pub cancel_tx: Option<oneshot::Sender<()>>,
    pub modal: ModalState,
    pub status_notice: Option<String>,
    pub should_quit: bool,

    pub tx: UnboundedSender<AppEvent>,
    pub rx: UnboundedReceiver<AppEvent>,
}

impl AppState {
    pub fn new(vault_dir: PathBuf) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut vault = Vault::new(vault_dir.clone());
        let _ = vault.load();
        let accounts = vault.list().unwrap_or_default();
        let active_account = vault.get_active().unwrap_or(None);

        let cached = load_cached_catalog(&vault_dir);
        let (cli_version, commands) = match cached {
            Some(c) => (c.cli_version, c.commands),
            None => ("discovering...".to_string(), builtin_commands()),
        };

        let history = HistoryStore::load(&vault_dir);
        let http_client = build_http_client().unwrap_or_else(|_| Client::new());

        let mut state = Self {
            vault,
            accounts,
            active_account,
            cli_version,
            commands,
            history,
            matcher: make_matcher(),
            api_base_url: DEFAULT_API_BASE.to_string(),
            worker_base_url: resolve_worker_url(),
            worker_dir: resolve_worker_dir(),
            worker_cache_wait_secs: WORKER_CACHE_WAIT_SECS,
            http_client,
            max_retry_wait_secs: 10,
            usage_by_account: BTreeMap::new(),
            pending_onboard: false,
            input: String::new(),
            filtered: Vec::new(),
            selected_cmd: 0,
            arg_session: None,
            last_palette_ms: 0.0,
            last_hint_ms: 0.0,
            show_help_panel: false,
            output: VecDeque::with_capacity(256),
            scroll_from_bottom: 0,
            last_command_summary: "ready".to_string(),
            cached_machines: Vec::new(),
            machines_fetched_at: None,
            loading_machines: false,
            cached_snapshots: Vec::new(),
            snapshots_fetched_at: None,
            loading_snapshots: false,
            cached_webhooks: Vec::new(),
            webhooks_fetched_at: None,
            loading_webhooks: false,
            cached_templates: Vec::new(),
            templates_fetched_at: None,
            loading_templates: false,
            cached_secrets: Vec::new(),
            secrets_fetched_at: None,
            loading_secrets: false,
            plan_usage: None,
            running_label: None,
            cancel_tx: None,
            modal: ModalState::None,
            status_notice: None,
            should_quit: false,
            tx,
            rx,
        };
        state.recompute_palette();
        state.push_output("ibx v2 ready — type to filter commands, Tab for args, F1/? for help.");
        state
    }

    pub fn push_output(&mut self, line: &str) {
        let cleaned = redact(line);
        for part in cleaned.lines() {
            if self.output.len() >= MAX_OUTPUT_LINES {
                self.output.pop_front();
            }
            self.output.push_back(part.to_string());
        }
        if cleaned.is_empty() {
            if self.output.len() >= MAX_OUTPUT_LINES {
                self.output.pop_front();
            }
            self.output.push_back(String::new());
        }
    }

    pub fn recompute_palette(&mut self) {
        let t0 = Instant::now();
        self.filtered = filter_commands(
            &self.input,
            &self.commands,
            &self.history,
            &mut self.matcher,
        );
        if self.selected_cmd >= self.filtered.len() {
            self.selected_cmd = 0;
        }
        self.last_palette_ms = t0.elapsed().as_secs_f64() * 1000.0;
    }

    pub fn highlighted_command(&self) -> Option<&CatalogCommand> {
        if let Some(ref sess) = self.arg_session {
            return Some(&sess.command);
        }
        self.filtered
            .get(self.selected_cmd)
            .map(|sc| &self.commands[sc.index])
    }

    pub fn current_hint(&mut self) -> Option<HintInfo> {
        let t0 = Instant::now();
        let cmd = self.highlighted_command()?.clone();
        let mut slots: Vec<(String, bool, bool)> = Vec::new();
        slots.push((cmd.id.clone(), false, false));

        let cur_idx = self.arg_session.as_ref().map(|s| s.step_index);
        for (idx, a) in cmd.args.iter().enumerate() {
            let label = if a.required {
                format!("*{}", a.name)
            } else {
                a.name.clone()
            };
            let is_cur = cur_idx == Some(idx) || (cur_idx.is_none() && idx == 0);
            slots.push((label, is_cur, a.required));
        }

        let flag_tail: Vec<String> = cmd
            .flags
            .iter()
            .filter(|f| f.name != "--output" && f.name != "--json")
            .take(2)
            .map(|f| format!("[{}]", f.name))
            .collect();
        for ft in flag_tail {
            slots.push((ft, false, false));
        }
        if cmd.supports_json {
            slots.push(("[--json]".to_string(), false, false));
        }

        let slot_description = if let Some(ref sess) = self.arg_session {
            if let Some(ref flag) = sess.active_flag {
                let kind_lbl = flag
                    .kind
                    .as_ref()
                    .map(|k| format!(" ({})", k.label()))
                    .unwrap_or_default();
                format!("{}{} - {}", flag.name, kind_lbl, flag.description)
            } else if let Some(arg) = cmd.args.get(sess.step_index) {
                format!(
                    "‹{}› ({}) - {}",
                    arg.name.trim_matches(|c| c == '<' || c == '>'),
                    arg.kind.label(),
                    arg.description
                )
            } else {
                "Optional flags (Tab inserts flag, Enter runs)".to_string()
            }
        } else if let Some(first_arg) = cmd.args.first() {
            format!(
                "‹{}› ({}) - {}",
                first_arg.name.trim_matches(|c| c == '<' || c == '>'),
                first_arg.kind.label(),
                first_arg.description
            )
        } else {
            cmd.description.clone()
        };

        let hint = HintInfo {
            slots,
            slot_description,
            example: cmd.examples.first().cloned(),
        };
        self.last_hint_ms = t0.elapsed().as_secs_f64() * 1000.0;
        Some(hint)
    }

    pub fn spawn_startup_tasks(&self) {
        let tx = self.tx.clone();
        let vault_dir = self.vault.dir().to_path_buf();
        let cached_ver = self.cli_version.clone();
        tokio::spawn(async move {
            let live_ver = fetch_cli_version().await.ok();
            let needs_discover = match (&live_ver, cached_ver.as_str()) {
                (Some(v), c) => v != c,
                (None, "discovering...") => true,
                _ => false,
            };
            if needs_discover {
                if let Ok(cat) = discover_catalog().await {
                    let _ = save_cached_catalog(&vault_dir, &cat);
                    let _ = tx.send(AppEvent::CatalogReady(cat));
                }
            }
        });
        // Avoid borrowing &mut self here: spawn initial usage + machines
        self.spawn_usage_and_machines();
    }

    pub fn spawn_catalog_refresh(&self) {
        let tx = self.tx.clone();
        let vault_dir = self.vault.dir().to_path_buf();
        tokio::spawn(async move {
            if let Ok(cat) = discover_catalog().await {
                let _ = save_cached_catalog(&vault_dir, &cat);
                let _ = tx.send(AppEvent::CatalogReady(cat));
            }
        });
    }

    fn active_key(&self) -> Option<(String, Zeroizing<String>)> {
        let active = self.active_account.as_ref()?;
        let mut vault_clone = Vault::new(self.vault.dir().to_path_buf());
        let key = vault_clone.get_key(&active.id).ok()?;
        Some((active.id.clone(), key))
    }

    pub fn spawn_usage_and_machines(&self) {
        let Some((acc_id, key)) = self.active_key() else {
            return;
        };
        let tx_u = self.tx.clone();
        let id_u = acc_id.clone();
        let key_u = key.clone();
        tokio::spawn(async move {
            let res = fetch_usage_json(&key_u)
                .await
                .map_err(|e| redact_with_extra(&e.to_string(), &[&key_u]));
            let _ = tx_u.send(AppEvent::UsageReady {
                account_id: id_u,
                usage: res,
            });
        });
        let tx_m = self.tx.clone();
        tokio::spawn(async move {
            let items = fetch_machines_json(&key)
                .await
                .map(|list| format_machine_items(&list))
                .unwrap_or_default();
            let _ = tx_m.send(AppEvent::MachinesReady {
                account_id: acc_id,
                items,
            });
        });
    }

    pub fn ensure_provider_loaded(&mut self, kind: &ArgKind, force: bool) {
        let Some((acc_id, key)) = self.active_key() else {
            return;
        };
        match kind {
            ArgKind::Machine => {
                let stale = force
                    || self
                        .machines_fetched_at
                        .is_none_or(|t| t.elapsed() > SUGGESTION_CACHE_TTL);
                if stale && !self.loading_machines {
                    self.loading_machines = true;
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        let items = fetch_machines_json(&key)
                            .await
                            .map(|list| format_machine_items(&list))
                            .unwrap_or_default();
                        let _ = tx.send(AppEvent::MachinesReady {
                            account_id: acc_id,
                            items,
                        });
                    });
                }
            }
            ArgKind::Snapshot => {
                let stale = force
                    || self
                        .snapshots_fetched_at
                        .is_none_or(|t| t.elapsed() > SUGGESTION_CACHE_TTL);
                if stale && !self.loading_snapshots {
                    self.loading_snapshots = true;
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        let items = fetch_snapshots_json(&key)
                            .await
                            .map(|list| format_snapshot_items(&list))
                            .unwrap_or_default();
                        let _ = tx.send(AppEvent::SnapshotsReady {
                            account_id: acc_id,
                            items,
                        });
                    });
                }
            }
            ArgKind::Webhook => {
                let stale = force
                    || self
                        .webhooks_fetched_at
                        .is_none_or(|t| t.elapsed() > SUGGESTION_CACHE_TTL);
                if stale && !self.loading_webhooks {
                    self.loading_webhooks = true;
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        let items = fetch_webhooks_json(&key)
                            .await
                            .map(|list| format_webhook_items(&list))
                            .unwrap_or_default();
                        let _ = tx.send(AppEvent::WebhooksReady {
                            account_id: acc_id,
                            items,
                        });
                    });
                }
            }
            ArgKind::Template => {
                let stale = force
                    || self
                        .templates_fetched_at
                        .is_none_or(|t| t.elapsed() > SUGGESTION_CACHE_TTL);
                if stale && !self.loading_templates {
                    self.loading_templates = true;
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        let items = fetch_templates_json(&key)
                            .await
                            .map(|list| format_template_items(&list))
                            .unwrap_or_default();
                        let _ = tx.send(AppEvent::TemplatesReady {
                            account_id: acc_id,
                            items,
                        });
                    });
                }
            }
            ArgKind::Secret => {
                let stale = force
                    || self
                        .secrets_fetched_at
                        .is_none_or(|t| t.elapsed() > SUGGESTION_CACHE_TTL);
                if stale && !self.loading_secrets {
                    self.loading_secrets = true;
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        let items = fetch_secrets_json(&key)
                            .await
                            .map(|list| format_secret_items(&list))
                            .unwrap_or_default();
                        let _ = tx.send(AppEvent::SecretsReady {
                            account_id: acc_id,
                            items,
                        });
                    });
                }
            }
            _ => {}
        }
    }

    pub fn reload_accounts(&mut self) {
        self.accounts = self.vault.list().unwrap_or_default();
        self.active_account = self.vault.get_active().unwrap_or(None);
    }

    pub fn switch_account(&mut self, account_id: &str) -> anyhow::Result<()> {
        let acc = self.vault.set_active(account_id)?;
        self.reload_accounts();
        self.plan_usage = self.usage_by_account.get(&acc.id).cloned();
        self.cached_machines.clear();
        self.machines_fetched_at = None;
        self.cached_snapshots.clear();
        self.snapshots_fetched_at = None;
        self.cached_webhooks.clear();
        self.webhooks_fetched_at = None;
        self.cached_secrets.clear();
        self.secrets_fetched_at = None;
        self.status_notice = Some(format!("Switched to {} ({})", acc.name, acc.masked_key));
        self.spawn_usage_and_machines();
        Ok(())
    }

    pub fn arg_suggestions(&mut self) -> Vec<String> {
        let Some(ref sess) = self.arg_session else {
            return Vec::new();
        };
        let sess_clone = sess.clone();
        let cur = sess_clone.current_input.trim().to_string();

        if cur.starts_with('-') && sess_clone.active_flag.is_none() {
            let items: Vec<String> = sess_clone
                .command
                .flags
                .iter()
                .map(format_flag_suggestion)
                .collect();
            let matched = filter_strings(&cur, &items, &mut self.matcher);
            return matched.into_iter().map(|(i, _)| items[i].clone()).collect();
        }

        let target_kind: Option<ArgKind> = if let Some(ref fl) = sess_clone.active_flag {
            fl.kind.clone()
        } else {
            sess_clone
                .command
                .args
                .get(sess_clone.step_index)
                .map(|a| a.kind.clone())
        };

        if let Some(ref kind) = target_kind {
            self.ensure_provider_loaded(kind, false);
            let items = self.suggestions_for_kind(kind, &cur);
            if items.len() == 1 && (items[0] == "loading..." || items[0].starts_with("no ")) {
                return items;
            }
            if !items.is_empty() {
                let matched = filter_strings(&cur, &items, &mut self.matcher);
                return matched.into_iter().map(|(i, _)| items[i].clone()).collect();
            }
        }

        // After positionals or when no positional suggestions apply, show flags.
        let items: Vec<String> = sess_clone
            .command
            .flags
            .iter()
            .map(format_flag_suggestion)
            .collect();
        let matched = filter_strings(&cur, &items, &mut self.matcher);
        matched.into_iter().map(|(i, _)| items[i].clone()).collect()
    }

    fn suggestions_for_kind(&self, kind: &ArgKind, cur: &str) -> Vec<String> {
        match kind {
            ArgKind::Machine => {
                if self.loading_machines && self.cached_machines.is_empty() {
                    vec!["loading...".to_string()]
                } else if self.machines_fetched_at.is_some() && self.cached_machines.is_empty() {
                    vec!["no machines yet".to_string()]
                } else {
                    self.cached_machines.clone()
                }
            }
            ArgKind::Snapshot => {
                if self.loading_snapshots && self.cached_snapshots.is_empty() {
                    vec!["loading...".to_string()]
                } else if self.snapshots_fetched_at.is_some() && self.cached_snapshots.is_empty() {
                    vec!["no snapshots yet".to_string()]
                } else {
                    self.cached_snapshots.clone()
                }
            }
            ArgKind::Webhook => {
                if self.loading_webhooks && self.cached_webhooks.is_empty() {
                    vec!["loading...".to_string()]
                } else if self.webhooks_fetched_at.is_some() && self.cached_webhooks.is_empty() {
                    vec!["no webhooks yet".to_string()]
                } else {
                    self.cached_webhooks.clone()
                }
            }
            ArgKind::Template => {
                if self.loading_templates && self.cached_templates.is_empty() {
                    vec!["loading...".to_string()]
                } else if self.templates_fetched_at.is_some() && self.cached_templates.is_empty() {
                    vec!["no templates".to_string()]
                } else {
                    self.cached_templates.clone()
                }
            }
            ArgKind::Secret => {
                if self.loading_secrets && self.cached_secrets.is_empty() {
                    vec!["loading...".to_string()]
                } else if self.secrets_fetched_at.is_some() && self.cached_secrets.is_empty() {
                    vec!["no secrets yet".to_string()]
                } else {
                    self.cached_secrets.clone()
                }
            }
            ArgKind::Org => {
                let mut list: Vec<String> = self
                    .accounts
                    .iter()
                    .filter_map(|a| a.org_id.as_ref().map(|oid| format!("{oid} ({})", a.name)))
                    .collect();
                if list.is_empty() {
                    list.push("no org_id stored yet (run account org)".to_string());
                }
                list
            }
            ArgKind::Enum(vals) => vals.clone(),
            ArgKind::Path => complete_filesystem_paths(cur),
            _ => Vec::new(),
        }
    }

    pub fn validate_slot_value(&self, kind: &ArgKind, value: &str) -> Result<(), String> {
        let v = value.trim();
        if v.is_empty() {
            return Err("Value cannot be empty".to_string());
        }
        match kind {
            ArgKind::Number => {
                if v.parse::<i64>().is_err() {
                    return Err(format!("'{v}' is not a valid integer number"));
                }
            }
            ArgKind::Port => {
                let ok = v.parse::<u16>().is_ok_and(|p| p >= 1);
                if !ok {
                    return Err(format!("'{v}' is not a valid port (1-65535)"));
                }
            }
            ArgKind::KeyValue => {
                let valid = v.split_once('=').is_some_and(|(k, _)| !k.trim().is_empty());
                if !valid {
                    return Err(format!("'{v}' must be KEY=VALUE"));
                }
            }
            ArgKind::Enum(choices) => {
                if !choices.iter().any(|c| c == v) {
                    return Err(format!("'{v}' must be one of: {}", choices.join(", ")));
                }
            }
            ArgKind::Machine
                if self.machines_fetched_at.is_some() && !self.cached_machines.is_empty() =>
            {
                let exists = self.cached_machines.iter().any(|entry| {
                    let name = extract_suggestion_token(entry);
                    name == v || entry.contains(&format!("({v})"))
                });
                if !exists {
                    return Err(format!("Unknown machine '{v}' (not in cached machines)"));
                }
            }
            ArgKind::Snapshot
                if self.snapshots_fetched_at.is_some() && !self.cached_snapshots.is_empty() =>
            {
                let exists = self
                    .cached_snapshots
                    .iter()
                    .any(|s| extract_suggestion_token(s) == v || s == v);
                if !exists {
                    return Err(format!("Unknown snapshot '{v}' (not in cached snapshots)"));
                }
            }
            ArgKind::Webhook
                if self.webhooks_fetched_at.is_some() && !self.cached_webhooks.is_empty() =>
            {
                let exists = self
                    .cached_webhooks
                    .iter()
                    .any(|w| extract_suggestion_token(w) == v);
                if !exists {
                    return Err(format!("Unknown webhook '{v}' (not in cached webhooks)"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn handle_app_event(&mut self, ev: AppEvent) -> Option<AppEvent> {
        match ev {
            AppEvent::Runner(re) => match re {
                RunnerEvent::OutputLine(line) => self.push_output(&line),
                RunnerEvent::Finished {
                    command_label,
                    exit_code,
                    duration_ms,
                } => {
                    self.running_label = None;
                    self.cancel_tx = None;
                    self.last_command_summary =
                        format!("{command_label} [exit {exit_code}, {duration_ms}ms]");
                    self.push_output(&format!("-- exit {exit_code} ({duration_ms}ms) --"));
                    if let Some(ref active) = self.active_account {
                        let _ = self.vault.mark_status(&active.id, exit_code == 0);
                        self.reload_accounts();
                    }
                    self.spawn_usage_and_machines();
                }
            },
            AppEvent::CatalogReady(cat) => {
                self.cli_version = cat.cli_version;
                self.commands = cat.commands;
                self.recompute_palette();
                self.status_notice = Some(format!(
                    "Discovered {} commands (instabox {})",
                    self.commands.len(),
                    self.cli_version
                ));
            }
            AppEvent::UsageReady { account_id, usage } => {
                if let Ok(u) = usage {
                    self.usage_by_account.insert(account_id.clone(), u.clone());
                    if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                        self.plan_usage = Some(u);
                        let _ = self.vault.mark_status(&account_id, true);
                        self.reload_accounts();
                    }
                } else if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    if let Err(err) = usage {
                        self.status_notice = Some(err);
                    }
                }
            }
            AppEvent::MachinesReady { account_id, items } => {
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    self.cached_machines = items;
                    self.machines_fetched_at = Some(Instant::now());
                    self.loading_machines = false;
                }
            }
            AppEvent::SnapshotsReady { account_id, items } => {
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    self.cached_snapshots = items;
                    self.snapshots_fetched_at = Some(Instant::now());
                    self.loading_snapshots = false;
                }
            }
            AppEvent::WebhooksReady { account_id, items } => {
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    self.cached_webhooks = items;
                    self.webhooks_fetched_at = Some(Instant::now());
                    self.loading_webhooks = false;
                }
            }
            AppEvent::TemplatesReady { account_id, items } => {
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    self.cached_templates = items;
                    self.templates_fetched_at = Some(Instant::now());
                    self.loading_templates = false;
                }
            }
            AppEvent::SecretsReady { account_id, items } => {
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    self.cached_secrets = items;
                    self.secrets_fetched_at = Some(Instant::now());
                    self.loading_secrets = false;
                }
            }
            AppEvent::AddAccountResult {
                name,
                key,
                whoami_ok,
                usage,
                org_lookup,
            } => {
                if let Err(err) = whoami_ok {
                    if let ModalState::AddAccount {
                        error,
                        verifying,
                        failed_once,
                        ..
                    } = &mut self.modal
                    {
                        *error = Some(err);
                        *verifying = false;
                        *failed_once = true;
                    }
                    return None;
                }

                match org_lookup {
                    Ok(lookup) if lookup.orgs.len() > 1 => {
                        let sel = lookup.orgs.iter().position(|o| o.pinned).unwrap_or(0);
                        self.modal = ModalState::PickOrg {
                            name,
                            key,
                            orgs: lookup.orgs,
                            selected: sel,
                            usage,
                            source: lookup.source,
                        };
                    }
                    Ok(lookup) => {
                        let org = lookup.orgs.into_iter().next().expect("non-empty");
                        self.finalize_add_account(
                            &name,
                            &key,
                            Some(&org),
                            usage,
                            lookup.source,
                            lookup.fallback_reason.as_deref(),
                        );
                    }
                    Err(org_err) => {
                        // Still save account if whoami succeeded, noting org lookup failed.
                        match self.vault.add(&name, &key, None, true, Some(true)) {
                            Ok(acc) => {
                                if let Some(u) = usage {
                                    self.usage_by_account.insert(acc.id.clone(), u.clone());
                                    self.plan_usage = Some(u);
                                }
                                self.reload_accounts();
                                self.modal = ModalState::None;
                                self.push_output(&format!(
                                    "Key OK · account {} ({}) saved (org lookup failed: {org_err})",
                                    acc.name, acc.masked_key
                                ));
                                self.spawn_usage_and_machines();
                            }
                            Err(e) => {
                                if let ModalState::AddAccount {
                                    error,
                                    verifying,
                                    failed_once,
                                    ..
                                } = &mut self.modal
                                {
                                    *error = Some(redact(&e.to_string()));
                                    *verifying = false;
                                    *failed_once = true;
                                }
                            }
                        }
                    }
                }
            }
            AppEvent::RotateCheckResult {
                account_id,
                new_key,
                whoami_ok,
                org_lookup,
            } => {
                if let Err(err) = whoami_ok {
                    if let ModalState::RotateKey {
                        error, verifying, ..
                    } = &mut self.modal
                    {
                        *error = Some(format!("Verification failed (old key kept): {err}"));
                        *verifying = false;
                    }
                    return None;
                }

                let new_org = org_lookup.ok().and_then(|l| {
                    l.orgs
                        .iter()
                        .find(|o| o.pinned)
                        .cloned()
                        .or_else(|| l.orgs.into_iter().next())
                });
                let existing = self.accounts.iter().find(|a| a.id == account_id).cloned();
                if let (Some(acc), Some(ref no)) = (&existing, &new_org) {
                    if let Some(ref old_oid) = acc.org_id {
                        if old_oid != &no.id {
                            self.modal = ModalState::ConfirmRotateOrgMismatch {
                                account_id,
                                account_name: acc.name.clone(),
                                old_org_id: old_oid.clone(),
                                new_org: no.clone(),
                                new_key,
                            };
                            return None;
                        }
                    }
                }

                match self.vault.rotate(&account_id, &new_key, Some(true)) {
                    Ok(mut acc) => {
                        if acc.org_id.is_none() {
                            if let Some(ref no) = new_org {
                                if let Ok(updated) = self.vault.set_org_id(&account_id, &no.id) {
                                    acc = updated;
                                }
                            }
                        }
                        self.reload_accounts();
                        self.modal = ModalState::None;
                        self.status_notice =
                            Some(format!("Rotated key for {} ({})", acc.name, acc.masked_key));
                    }
                    Err(e) => {
                        if let ModalState::RotateKey {
                            error, verifying, ..
                        } = &mut self.modal
                        {
                            *error = Some(redact(&e.to_string()));
                            *verifying = false;
                        }
                    }
                }
            }
            AppEvent::OrgRefreshResult {
                account_id,
                org_lookup,
            } => match org_lookup {
                Ok(lookup) => {
                    if let Some(org) = lookup
                        .orgs
                        .iter()
                        .find(|o| o.pinned)
                        .or_else(|| lookup.orgs.first())
                    {
                        if let Ok(acc) = self.vault.set_org_id(&account_id, &org.id) {
                            self.reload_accounts();
                            let cmd_str = worker_add_command(&org.id, &acc.name);
                            self.copy_text_osc52(&org.id);
                            self.push_output(&format!(
                                "Org refreshed for {}: {} ({}) [source: {}]",
                                acc.name,
                                org.id,
                                org.kind,
                                lookup.source.label()
                            ));
                            self.push_output(&format!("Worker add command: {cmd_str}"));
                            if let ModalState::AccountOrg { status, .. } = &mut self.modal {
                                *status = Some(format!(
                                    "Copied {} [source: {}]",
                                    org.id,
                                    lookup.source.label()
                                ));
                            }
                        }
                    }
                }
                Err(err) => {
                    if let ModalState::AccountOrg { status, .. } = &mut self.modal {
                        *status = Some(format!("Refresh failed: {err}"));
                    }
                }
            },
            AppEvent::TestKeyResult { account_id, result } => match result {
                Ok(msg) => {
                    let _ = self.vault.mark_status(&account_id, true);
                    self.reload_accounts();
                    self.push_output(&format!("account test OK: {msg}"));
                }
                Err(err) => {
                    let _ = self.vault.mark_status(&account_id, false);
                    self.reload_accounts();
                    self.push_output(&format!("account test FAIL: {err}"));
                }
            },
            AppEvent::WorkerProgress(line) => {
                self.push_output(&line);
            }
            AppEvent::WorkerDone { summary, notice } => {
                self.running_label = None;
                self.cancel_tx = None;
                self.last_command_summary = summary.clone();
                if let Some(n) = notice {
                    self.status_notice = Some(n);
                }
                self.push_output(&summary);
            }
            AppEvent::BulkImportDone {
                lines,
                summary,
                notice,
                reload_vault,
            } => {
                self.running_label = None;
                self.cancel_tx = None;
                self.modal = ModalState::None;
                if reload_vault {
                    let _ = self.vault.load();
                    self.reload_accounts();
                }
                for line in lines {
                    self.push_output(&line);
                }
                self.last_command_summary = summary;
                if let Some(n) = notice {
                    self.status_notice = Some(n);
                }
            }
            other @ (AppEvent::RunInteractive { .. } | AppEvent::Osc52Copy(_) | AppEvent::Quit) => {
                return Some(other);
            }
        }
        None
    }

    fn finalize_add_account(
        &mut self,
        name: &str,
        key: &Zeroizing<String>,
        org: Option<&OrgInfo>,
        usage: Option<PlanUsage>,
        source: crate::orgs::OrgLookupSource,
        fallback_reason: Option<&str>,
    ) {
        let org_id = org.map(|o| o.id.as_str());
        match self.vault.add(name, key, org_id, true, Some(true)) {
            Ok(acc) => {
                if let Some(ref u) = usage {
                    self.usage_by_account.insert(acc.id.clone(), u.clone());
                    self.plan_usage = Some(u.clone());
                }
                self.reload_accounts();
                self.modal = ModalState::None;
                if let Some(o) = org {
                    let card = format_account_add_card(o, usage.as_ref(), source);
                    self.push_output(&card);
                    if let Some(reason) = fallback_reason {
                        self.push_output(&format!("Org fallback reason: {reason}"));
                    }
                    let worker_cmd = worker_add_command(&o.id, &acc.name);
                    self.push_output(&format!("Worker add command: {worker_cmd}"));
                    self.copy_text_osc52(&o.id);
                    if self.pending_onboard {
                        self.pending_onboard = false;
                        self.modal = ModalState::OnboardConfirmWebhook {
                            account_id: acc.id.clone(),
                            account_name: acc.name.clone(),
                            org_id: o.id.clone(),
                            typed: String::new(),
                            error: None,
                        };
                        self.status_notice = Some(format!(
                            "Onboard [2/4]: type 'yes' to create webhook for {}",
                            o.id
                        ));
                    } else {
                        self.status_notice =
                            Some(format!("Added {} · org {} (copied)", acc.name, o.id));
                    }
                } else {
                    if self.pending_onboard {
                        self.pending_onboard = false;
                        self.push_output("Onboard stopped: no org_id resolved for this account.");
                    }
                    self.status_notice = Some(format!("Added {} ({})", acc.name, acc.masked_key));
                }
                self.spawn_usage_and_machines();
            }
            Err(e) => {
                self.modal = ModalState::AddAccount {
                    name: name.to_string(),
                    key: key.clone(),
                    focus_field: 0,
                    error: Some(redact(&e.to_string())),
                    verifying: false,
                    failed_once: true,
                };
            }
        }
    }

    fn copy_text_osc52(&mut self, text: &str) {
        let b64 = B64.encode(redact(text).as_bytes());
        let seq = format!("\x1b]52;c;{b64}\x07");
        let _ = self.tx.send(AppEvent::Osc52Copy(seq));
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('q') {
            self.should_quit = true;
            let _ = self.tx.send(AppEvent::Quit);
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if let Some(cancel) = self.cancel_tx.take() {
                let _ = cancel.send(());
            }
            return;
        }

        if !matches!(self.modal, ModalState::None) {
            self.handle_modal_key(key);
            return;
        }

        if (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('a'))
            || key.code == KeyCode::F(2)
        {
            let idx = self
                .active_account
                .as_ref()
                .and_then(|a| self.accounts.iter().position(|x| x.id == a.id))
                .unwrap_or(0);
            self.modal = ModalState::AccountSwitcher { selected: idx };
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('r') {
            self.spawn_usage_and_machines();
            self.status_notice = Some("Refreshing machines, snapshots, and usage...".to_string());
            return;
        }
        if key.code == KeyCode::PageUp {
            self.scroll_from_bottom = self
                .scroll_from_bottom
                .saturating_add(10)
                .min(self.output.len());
            return;
        }
        if key.code == KeyCode::PageDown {
            self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(10);
            return;
        }
        if key.code == KeyCode::F(1)
            || (key.code == KeyCode::Char('?')
                && self.input.is_empty()
                && self.arg_session.is_none())
        {
            self.show_help_panel = !self.show_help_panel;
            return;
        }
        if (key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('y'))
            || (key.code == KeyCode::Char('y')
                && self.input.is_empty()
                && self.arg_session.is_none())
        {
            self.copy_last_output_osc52();
            return;
        }

        if self.arg_session.is_some() {
            self.handle_arg_mode_key(key);
            return;
        }

        match key.code {
            KeyCode::Up => {
                if !self.filtered.is_empty() {
                    self.selected_cmd = if self.selected_cmd == 0 {
                        self.filtered.len() - 1
                    } else {
                        self.selected_cmd - 1
                    };
                }
            }
            KeyCode::Down => {
                if !self.filtered.is_empty() {
                    self.selected_cmd = (self.selected_cmd + 1) % self.filtered.len();
                }
            }
            KeyCode::Esc => {
                if self.show_help_panel {
                    self.show_help_panel = false;
                } else if !self.input.is_empty() {
                    self.input.clear();
                    self.recompute_palette();
                }
            }
            KeyCode::Tab => {
                if let Some(sc) = self.filtered.get(self.selected_cmd) {
                    let cmd = self.commands[sc.index].clone();
                    if cmd.args.is_empty() && cmd.flags.is_empty() {
                        self.input = cmd.id;
                        self.recompute_palette();
                    } else {
                        self.enter_arg_mode(cmd);
                    }
                }
            }
            KeyCode::Enter => {
                self.submit_palette();
            }
            KeyCode::Backspace => {
                self.input.pop();
                self.recompute_palette();
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.input.push(c);
                self.recompute_palette();
            }
            _ => {}
        }
    }

    fn copy_last_output_osc52(&mut self) {
        let joined: String = self
            .output
            .iter()
            .rev()
            .take(50)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        self.copy_text_osc52(&joined);
        self.status_notice = Some("Copied output to clipboard (OSC52)".to_string());
    }

    fn enter_arg_mode(&mut self, cmd: CatalogCommand) {
        if let Some(first) = cmd.args.first() {
            self.ensure_provider_loaded(&first.kind, false);
        }
        self.arg_session = Some(ArgSession {
            command: cmd,
            collected_args: Vec::new(),
            step_index: 0,
            current_input: String::new(),
            selected_suggestion: 0,
            active_flag: None,
        });
    }

    fn handle_arg_mode_key(&mut self, key: KeyEvent) {
        let suggestions = self.arg_suggestions();
        let Some(ref mut sess) = self.arg_session else {
            return;
        };

        match key.code {
            KeyCode::Esc => {
                if sess.active_flag.is_some() {
                    sess.active_flag = None;
                    sess.current_input.clear();
                } else {
                    self.arg_session = None;
                }
            }
            KeyCode::Up => {
                if !suggestions.is_empty() {
                    sess.selected_suggestion = if sess.selected_suggestion == 0 {
                        suggestions.len() - 1
                    } else {
                        sess.selected_suggestion - 1
                    };
                }
            }
            KeyCode::Down => {
                if !suggestions.is_empty() {
                    sess.selected_suggestion = (sess.selected_suggestion + 1) % suggestions.len();
                }
            }
            KeyCode::Tab => {
                if let Some(pick) = suggestions.get(sess.selected_suggestion) {
                    if pick == "loading..." || pick.starts_with("no ") {
                        return;
                    }
                    let clean = extract_suggestion_token(pick);
                    if clean.starts_with("--") {
                        if let Some(flag_spec) =
                            sess.command.flags.iter().find(|f| f.name == clean).cloned()
                        {
                            if flag_spec.takes_value {
                                sess.collected_args.push(flag_spec.name.clone());
                                sess.active_flag = Some(flag_spec);
                                sess.current_input.clear();
                                sess.selected_suggestion = 0;
                            } else {
                                sess.collected_args.push(flag_spec.name);
                                sess.current_input.clear();
                                sess.selected_suggestion = 0;
                            }
                            return;
                        }
                    }
                    sess.current_input = clean;
                }
            }
            KeyCode::Backspace => {
                if sess.current_input.is_empty() {
                    if sess.active_flag.take().is_some() {
                        sess.collected_args.pop();
                    } else if let Some(prev) = sess.collected_args.pop() {
                        sess.step_index = sess.step_index.saturating_sub(1);
                        sess.current_input = prev;
                    } else {
                        self.arg_session = None;
                    }
                } else {
                    sess.current_input.pop();
                    sess.selected_suggestion = 0;
                }
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                sess.current_input.push(c);
                sess.selected_suggestion = 0;
            }
            KeyCode::Enter => {
                let typed = sess.current_input.trim().to_string();

                // Completing a flag value?
                if let Some(flag) = sess.active_flag.clone() {
                    let chosen = if typed.is_empty() {
                        suggestions
                            .get(sess.selected_suggestion)
                            .filter(|s| *s != "loading..." && !s.starts_with("no "))
                            .map(|s| extract_suggestion_token(s))
                            .unwrap_or_default()
                    } else {
                        typed
                    };
                    if chosen.is_empty() {
                        self.status_notice = Some(format!("Enter value for {}", flag.name));
                        return;
                    }
                    if let Some(ref k) = flag.kind {
                        if let Err(msg) = self.validate_slot_value(k, &chosen) {
                            self.status_notice = Some(msg);
                            return;
                        }
                    }
                    if let Some(ref mut s_mut) = self.arg_session {
                        s_mut.collected_args.push(chosen);
                        s_mut.active_flag = None;
                        s_mut.current_input.clear();
                        s_mut.selected_suggestion = 0;
                    }
                    return;
                }

                let cur_arg = sess.command.args.get(sess.step_index).cloned();
                let picked = if typed.is_empty() {
                    if let Some(s) = suggestions.get(sess.selected_suggestion) {
                        let req = cur_arg.as_ref().is_some_and(|a| a.required);
                        if req && !s.starts_with("--") && s != "loading..." && !s.starts_with("no ")
                        {
                            extract_suggestion_token(s)
                        } else {
                            String::new()
                        }
                    } else {
                        String::new()
                    }
                } else {
                    typed
                };

                if !picked.is_empty() {
                    if picked.starts_with('-') {
                        let toks: Vec<String> =
                            picked.split_whitespace().map(ToString::to_string).collect();
                        if let Some(ref mut s_mut) = self.arg_session {
                            s_mut.collected_args.extend(toks);
                            s_mut.current_input.clear();
                            s_mut.selected_suggestion = 0;
                        }
                        return;
                    }

                    if let Some(ref arg) = cur_arg {
                        if let Err(msg) = self.validate_slot_value(&arg.kind, &picked) {
                            self.status_notice = Some(msg);
                            return;
                        }
                    }

                    let more_required = {
                        let s_mut = self.arg_session.as_mut().expect("session");
                        s_mut.collected_args.push(picked);
                        s_mut.step_index += 1;
                        s_mut.current_input.clear();
                        s_mut.selected_suggestion = 0;
                        s_mut
                            .command
                            .args
                            .get(s_mut.step_index)
                            .is_some_and(|a| a.required)
                    };
                    if more_required {
                        return;
                    }
                }

                let missing = self.arg_session.as_ref().and_then(|s| {
                    s.command
                        .args
                        .get(s.step_index)
                        .filter(|a| a.required)
                        .cloned()
                });
                if let Some(req_arg) = missing {
                    self.status_notice = Some(format!(
                        "Missing required {} ({}): {}",
                        req_arg.name,
                        req_arg.kind.label(),
                        req_arg.description
                    ));
                    return;
                }

                let session = self.arg_session.take().expect("session");
                let mut full_args = session.command.path.clone();
                full_args.extend(session.collected_args);
                self.input.clear();
                self.recompute_palette();
                self.launch_catalog_command(&session.command, full_args);
            }
            _ => {}
        }
    }

    pub fn submit_palette(&mut self) {
        let trimmed = self.input.trim().to_string();
        if trimmed == "account import" || trimmed.starts_with("account import ") {
            let rest = trimmed.strip_prefix("account import").unwrap_or("").trim();
            self.input.clear();
            self.recompute_palette();
            self.history
                .record_command(self.vault.dir(), "account import", &trimmed);
            if rest.is_empty() {
                self.open_import_modal();
            } else {
                match parse_import_cli_args(rest) {
                    Ok((path, replace, dry_run)) => self.start_bulk_import(path, replace, dry_run),
                    Err(e) => {
                        self.push_output(&format!("account import error: {e}"));
                        self.status_notice = Some(e);
                    }
                }
            }
            return;
        }
        if self.filtered.is_empty() {
            if trimmed.is_empty() {
                return;
            }
            let raw_args: Vec<String> = trimmed
                .split_whitespace()
                .map(ToString::to_string)
                .collect();
            let raw_cmd = CatalogCommand {
                id: raw_args.join(" "),
                path: raw_args.clone(),
                aliases: Vec::new(),
                synopsis: raw_args.join(" "),
                description: String::new(),
                examples: Vec::new(),
                raw_help: String::new(),
                category: CommandCategory::InstaBoxCli,
                keybinding: String::new(),
                args: Vec::new(),
                flags: Vec::new(),
                supports_json: false,
                supports_yes: false,
                interactive: crate::catalog::is_interactive_path(&raw_args),
                destructive: crate::catalog::is_destructive_path(&raw_args),
                requires_signin: crate::catalog::requires_signin_path(&raw_args),
            };
            self.input.clear();
            self.recompute_palette();
            self.launch_catalog_command(&raw_cmd, raw_args);
            return;
        }

        let cmd = self.commands[self.filtered[self.selected_cmd].index].clone();
        if cmd.category != CommandCategory::InstaBoxCli {
            self.input.clear();
            self.recompute_palette();
            self.run_builtin(&cmd.id);
            return;
        }

        if cmd.requires_signin {
            self.push_output(&format!(
                "'{}' needs dashboard sign-in, not available with an API key (blocked).",
                cmd.id
            ));
            self.status_notice =
                Some("needs dashboard sign-in, not available with an API key".to_string());
            return;
        }

        let has_required_args = cmd.args.iter().any(|a| a.required);
        if has_required_args {
            self.enter_arg_mode(cmd);
            return;
        }

        let full_args = cmd.path.clone();
        self.input.clear();
        self.recompute_palette();
        self.launch_catalog_command(&cmd, full_args);
    }

    fn run_builtin(&mut self, id: &str) {
        self.history.record_command(self.vault.dir(), id, id);
        match id {
            "quit" => {
                self.should_quit = true;
                let _ = self.tx.send(AppEvent::Quit);
            }
            "help" => {
                self.show_help_panel = !self.show_help_panel;
            }
            "refresh" => {
                self.spawn_usage_and_machines();
                self.status_notice = Some("Refreshing...".to_string());
            }
            "refresh-catalog" => {
                self.spawn_catalog_refresh();
                self.status_notice = Some("Rebuilding CLI catalog in background...".to_string());
            }
            "account switch" => {
                let idx = self
                    .active_account
                    .as_ref()
                    .and_then(|a| self.accounts.iter().position(|x| x.id == a.id))
                    .unwrap_or(0);
                self.modal = ModalState::AccountSwitcher { selected: idx };
            }
            "account add" => {
                self.pending_onboard = false;
                self.modal = ModalState::AddAccount {
                    name: String::new(),
                    key: Zeroizing::new(String::new()),
                    focus_field: 0,
                    error: None,
                    verifying: false,
                    failed_once: false,
                };
            }
            "account import" => {
                self.open_import_modal();
            }
            "account onboard" => {
                self.pending_onboard = true;
                self.modal = ModalState::AddAccount {
                    name: String::new(),
                    key: Zeroizing::new(String::new()),
                    focus_field: 0,
                    error: None,
                    verifying: false,
                    failed_once: false,
                };
            }
            "sync-to-worker" => {
                let Some(acc) = self.active_account.clone() else {
                    self.status_notice =
                        Some("No active account. Add or switch first.".to_string());
                    self.push_output("sync-to-worker stopped: no active account.");
                    return;
                };
                let Some(org_id) = acc.org_id.clone() else {
                    let msg = format!(
                        "sync-to-worker stopped: '{}' has no stored org_id in vault; run 'account org' first.",
                        acc.name
                    );
                    self.status_notice = Some(msg.clone());
                    self.push_output(&msg);
                    return;
                };
                let env_vars = match check_worker_sync_env() {
                    Ok(e) => e,
                    Err(err) => {
                        let msg = err.to_string();
                        self.status_notice = Some(msg.clone());
                        self.push_output(&format!("sync-to-worker stopped: {msg}"));
                        return;
                    }
                };
                let Ok(key) = self.vault.get_key(&acc.id) else {
                    self.status_notice = Some("Failed to decrypt active API key.".to_string());
                    return;
                };
                let label = worker_label(&acc.name);
                let worker_dir = self.worker_dir.clone();
                let worker_url = self.worker_base_url.clone();
                let http = self.http_client.clone();
                let tx = self.tx.clone();
                self.running_label = Some(format!("sync-to-worker {org_id} ({label})"));
                self.push_output(&format!(
                    "> sync-to-worker: org_id={org_id} (from vault) LABEL={label} WHSEC=(kept)"
                ));
                tokio::spawn(async move {
                    // Key rotation sync leaves WHSEC empty so D1 keeps the existing signing secret.
                    match run_worker_add_account(&worker_dir, &org_id, &label, &key, "", &env_vars)
                        .await
                    {
                        Ok(lines) => {
                            for line in lines {
                                let _ = tx.send(AppEvent::WorkerProgress(line));
                            }
                            let health_note = match fetch_worker_health(&worker_url, &http).await {
                                Ok(h) => {
                                    format!("Worker /health: ok={}, accounts={}", h.ok, h.accounts)
                                }
                                Err(e) => format!("Worker /health skipped: {e}"),
                            };
                            let _ = tx.send(AppEvent::WorkerDone {
                                summary: format!(
                                    "sync-to-worker OK: {org_id} ({label}) · {health_note}"
                                ),
                                notice: Some(format!("Synced {org_id} to Worker D1")),
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(AppEvent::WorkerDone {
                                summary: format!("sync-to-worker failed: {e}"),
                                notice: Some("sync-to-worker failed".to_string()),
                            });
                        }
                    }
                });
            }
            "worker-health" => {
                let worker_url = self.worker_base_url.clone();
                let http = self.http_client.clone();
                let tx = self.tx.clone();
                self.running_label = Some("worker-health".to_string());
                tokio::spawn(async move {
                    match fetch_worker_health(&worker_url, &http).await {
                        Ok(h) => {
                            let missing = if h.missing.is_empty() {
                                "none".to_string()
                            } else {
                                h.missing.join(", ")
                            };
                            let opt = if h.optional_missing.is_empty() {
                                "none".to_string()
                            } else {
                                h.optional_missing.join(", ")
                            };
                            let _ = tx.send(AppEvent::WorkerDone {
                                summary: format!(
                                    "Worker /health: ok={}, accounts={}, missing=[{}], optionalMissing=[{}]",
                                    h.ok, h.accounts, missing, opt
                                ),
                                notice: Some(format!(
                                    "Worker ok={} ({} accounts)",
                                    h.ok, h.accounts
                                )),
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(AppEvent::WorkerDone {
                                summary: format!("worker-health failed: {e}"),
                                notice: Some("worker-health failed".to_string()),
                            });
                        }
                    }
                });
            }
            "account rotate" => {
                if self.accounts.is_empty() {
                    self.status_notice = Some("No accounts to rotate.".to_string());
                } else {
                    self.modal = ModalState::RotateKey {
                        account_idx: 0,
                        new_key: Zeroizing::new(String::new()),
                        focus_field: 1,
                        error: None,
                        verifying: false,
                    };
                }
            }
            "account remove" => {
                if self.accounts.is_empty() {
                    self.status_notice = Some("No accounts to remove.".to_string());
                } else {
                    self.modal = ModalState::RemoveAccount {
                        account_idx: 0,
                        confirm_text: String::new(),
                        focus_field: 1,
                        error: None,
                    };
                }
            }
            "account org" => {
                if self.accounts.is_empty() {
                    self.status_notice = Some("No accounts configured.".to_string());
                } else {
                    let idx = self
                        .active_account
                        .as_ref()
                        .and_then(|a| self.accounts.iter().position(|x| x.id == a.id))
                        .unwrap_or(0);
                    let acc = self.accounts[idx].clone();
                    if let Some(ref oid) = acc.org_id {
                        self.copy_text_osc52(oid);
                        self.push_output(&format!(
                            "Account {} org_id: {} (copied via OSC52)",
                            acc.name, oid
                        ));
                        self.push_output(&format!(
                            "Worker add command: {}",
                            worker_add_command(oid, &acc.name)
                        ));
                    } else {
                        self.push_output(&format!(
                            "Account {} has no stored org_id yet; press R to refresh from API.",
                            acc.name
                        ));
                    }
                    self.modal = ModalState::AccountOrg {
                        account_idx: idx,
                        status: acc.org_id.as_ref().map(|o| format!("Copied {o}")),
                    };
                }
            }
            "account list" => {
                let rows: Vec<Vec<String>> = self
                    .accounts
                    .iter()
                    .map(|a| {
                        let usage_str = self
                            .usage_by_account
                            .get(&a.id)
                            .map(PlanUsage::format_top_bar)
                            .unwrap_or_else(|| "-".to_string());
                        let verified = match a.last_ok {
                            Some(true) => format!("OK ({})", a.last_used.as_deref().unwrap_or("-")),
                            Some(false) => {
                                format!("FAIL ({})", a.last_used.as_deref().unwrap_or("-"))
                            }
                            None => "unverified".to_string(),
                        };
                        vec![
                            a.name.clone(),
                            a.masked_key.clone(),
                            a.org_id.clone().unwrap_or_else(|| "-".to_string()),
                            usage_str,
                            verified,
                        ]
                    })
                    .collect();
                for line in format_table(
                    &[
                        "NAME",
                        "MASKED KEY",
                        "ORG ID",
                        "PLAN USAGE",
                        "LAST VERIFIED",
                    ],
                    &rows,
                ) {
                    self.push_output(&line);
                }
            }
            "account test" => {
                let Some(ref acc) = self.active_account else {
                    self.status_notice = Some("No active account.".to_string());
                    return;
                };
                let acc_id = acc.id.clone();
                let Ok(key) = self.vault.get_key(&acc_id) else {
                    self.status_notice = Some("Failed to decrypt active key.".to_string());
                    return;
                };
                let tx = self.tx.clone();
                tokio::spawn(async move {
                    let res = verify_key_via_cli(&key)
                        .await
                        .map(|v| {
                            format!(
                                "whoami OK ({})",
                                v.get("login").and_then(Value::as_str).unwrap_or("valid")
                            )
                        })
                        .map_err(|e| redact_with_extra(&e.to_string(), &[&key]));
                    let _ = tx.send(AppEvent::TestKeyResult {
                        account_id: acc_id,
                        result: res,
                    });
                });
            }
            _ => {}
        }
    }

    pub fn launch_catalog_command(&mut self, cmd: &CatalogCommand, mut args: Vec<String>) {
        if cmd.requires_signin {
            self.push_output(&format!(
                "'{}' needs dashboard sign-in, not available with an API key (blocked).",
                cmd.id
            ));
            self.status_notice =
                Some("needs dashboard sign-in, not available with an API key".to_string());
            return;
        }

        let cmd_label = format!("instabox {}", args.join(" "));
        if cmd.destructive
            && !args
                .iter()
                .any(|a| a == "--yes" || a == "-y" || a == "--force")
        {
            let expected = args
                .iter()
                .skip(cmd.path.len())
                .find(|a| !a.starts_with('-'))
                .cloned()
                .unwrap_or_else(|| "yes".to_string());
            if cmd.supports_yes {
                args.push("--yes".to_string());
            }
            self.modal = ModalState::ConfirmDestructive {
                cmd_label,
                args,
                expected_target: expected,
                typed: String::new(),
                error: None,
                interactive: cmd.interactive,
                requires_signin: cmd.requires_signin,
            };
            return;
        }

        self.dispatch_instabox_args(cmd, args);
    }

    fn dispatch_instabox_args(&mut self, cmd: &CatalogCommand, mut args: Vec<String>) {
        let Some(ref acc) = self.active_account else {
            self.status_notice = Some("No active account. Run account add first.".to_string());
            return;
        };
        let Ok(key) = self.vault.get_key(&acc.id) else {
            self.status_notice = Some("Failed to decrypt active API key.".to_string());
            return;
        };

        let table_kind = table_kind_for_path(&cmd.path);
        let has_json_flag = args
            .iter()
            .any(|a| a == "--json" || a == "-o" || a == "--output" || a == "--format");
        if cmd.supports_json && !cmd.interactive && !has_json_flag {
            args.push("--json".to_string());
        }

        let full_line = format!("instabox {}", args.join(" "));
        self.history
            .record_command(self.vault.dir(), &cmd.id, &full_line);
        self.push_output(&format!("> {full_line}"));
        self.scroll_from_bottom = 0;

        if cmd.interactive {
            let _ = self.tx.send(AppEvent::RunInteractive {
                args,
                api_key: Some(key),
                cmd_label: full_line,
            });
            return;
        }

        if let Some(prev_cancel) = self.cancel_tx.take() {
            let _ = prev_cancel.send(());
        }
        let (cancel_tx, cancel_rx) = oneshot::channel();
        self.cancel_tx = Some(cancel_tx);
        self.running_label = Some(full_line);

        let tx_run = self.tx.clone();
        tokio::spawn(async move {
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            let handle = tokio::spawn(run_streaming_command(
                args,
                Some(key),
                table_kind,
                ev_tx,
                cancel_rx,
            ));
            while let Some(ev) = ev_rx.recv().await {
                let _ = tx_run.send(AppEvent::Runner(ev));
            }
            let _ = handle.await;
        });
    }

    fn handle_modal_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Esc {
            self.pending_onboard = false;
            self.modal = ModalState::None;
            return;
        }

        match &mut self.modal {
            ModalState::None => {}
            ModalState::AccountSwitcher { selected } => match key.code {
                KeyCode::Up if !self.accounts.is_empty() => {
                    *selected = if *selected == 0 {
                        self.accounts.len() - 1
                    } else {
                        *selected - 1
                    };
                }
                KeyCode::Down if !self.accounts.is_empty() => {
                    *selected = (*selected + 1) % self.accounts.len();
                }
                KeyCode::Enter => {
                    if let Some(acc) = self.accounts.get(*selected).cloned() {
                        let _ = self.switch_account(&acc.id);
                    }
                    self.modal = ModalState::None;
                }
                _ => {}
            },
            ModalState::AddAccount {
                name,
                key: api_key,
                focus_field,
                error,
                verifying,
                failed_once,
            } => {
                if *verifying {
                    return;
                }
                match key.code {
                    KeyCode::Tab => *focus_field = (*focus_field + 1) % 2,
                    KeyCode::F(5) if *failed_once => {
                        let n = name.clone();
                        let k = api_key.clone();
                        match self.vault.add(&n, &k, None, true, Some(false)) {
                            Ok(acc) => {
                                self.reload_accounts();
                                self.modal = ModalState::None;
                                self.status_notice = Some(format!(
                                    "Saved {} ({}) unverified",
                                    acc.name, acc.masked_key
                                ));
                            }
                            Err(e) => *error = Some(redact(&e.to_string())),
                        }
                    }
                    KeyCode::Backspace => {
                        if *focus_field == 0 {
                            name.pop();
                        } else {
                            api_key.pop();
                        }
                    }
                    KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                        if *focus_field == 0 {
                            name.push(c);
                        } else {
                            api_key.push(c);
                        }
                    }
                    KeyCode::Enter => {
                        if let Err(e) = Vault::validate_name(name) {
                            *error = Some(e.to_string());
                            return;
                        }
                        if api_key.trim().is_empty() {
                            *error = Some("API key cannot be empty".to_string());
                            return;
                        }
                        *verifying = true;
                        *error =
                            Some("Verifying key, fetching usage & org_id in parallel...".into());
                        let n = name.clone();
                        let k = api_key.clone();
                        let base = self.api_base_url.clone();
                        let http = self.http_client.clone();
                        let max_wait = self.max_retry_wait_secs;
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            let (w_res, u_res) =
                                tokio::join!(verify_key_via_cli(&k), fetch_usage_json(&k));
                            let w_mapped =
                                w_res.map_err(|e| redact_with_extra(&e.to_string(), &[&k]));
                            let whoami_ref = w_mapped.as_ref().ok();
                            let org_res =
                                resolve_org_with_fallback(&base, &k, whoami_ref, &http, max_wait)
                                    .await
                                    .map_err(|e| redact_with_extra(&e.to_string(), &[&k]));
                            let _ = tx.send(AppEvent::AddAccountResult {
                                name: n,
                                key: k,
                                whoami_ok: w_mapped,
                                usage: u_res.ok(),
                                org_lookup: org_res,
                            });
                        });
                    }
                    _ => {}
                }
            }
            ModalState::PickOrg {
                name,
                key: api_key,
                orgs,
                selected,
                usage,
                source,
            } => match key.code {
                KeyCode::Up if !orgs.is_empty() => {
                    *selected = if *selected == 0 {
                        orgs.len() - 1
                    } else {
                        *selected - 1
                    };
                }
                KeyCode::Down if !orgs.is_empty() => {
                    *selected = (*selected + 1) % orgs.len();
                }
                KeyCode::Enter => {
                    if let Some(org) = orgs.get(*selected).cloned() {
                        let n = name.clone();
                        let k = api_key.clone();
                        let u = usage.clone();
                        let src = *source;
                        self.finalize_add_account(&n, &k, Some(&org), u, src, None);
                    }
                }
                _ => {}
            },
            ModalState::RotateKey {
                account_idx,
                new_key,
                focus_field,
                error,
                verifying,
            } => {
                if *verifying || self.accounts.is_empty() {
                    return;
                }
                match key.code {
                    KeyCode::Tab => *focus_field = (*focus_field + 1) % 2,
                    KeyCode::Up if *focus_field == 0 => {
                        *account_idx = if *account_idx == 0 {
                            self.accounts.len() - 1
                        } else {
                            *account_idx - 1
                        };
                    }
                    KeyCode::Down if *focus_field == 0 => {
                        *account_idx = (*account_idx + 1) % self.accounts.len();
                    }
                    KeyCode::Backspace if *focus_field == 1 => {
                        new_key.pop();
                    }
                    KeyCode::Char(c)
                        if *focus_field == 1 && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        new_key.push(c);
                    }
                    KeyCode::Enter => {
                        if new_key.trim().is_empty() {
                            *error = Some("New API key cannot be empty".to_string());
                            return;
                        }
                        let acc_id = self.accounts[*account_idx].id.clone();
                        *verifying = true;
                        *error = Some("Verifying new key & checking org_id match...".to_string());
                        let k = new_key.clone();
                        let base = self.api_base_url.clone();
                        let http = self.http_client.clone();
                        let max_wait = self.max_retry_wait_secs;
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            let w_res = verify_key_via_cli(&k)
                                .await
                                .map_err(|e| redact_with_extra(&e.to_string(), &[&k]));
                            let whoami_ref = w_res.as_ref().ok();
                            let org_res =
                                resolve_org_with_fallback(&base, &k, whoami_ref, &http, max_wait)
                                    .await
                                    .map_err(|e| redact_with_extra(&e.to_string(), &[&k]));
                            let _ = tx.send(AppEvent::RotateCheckResult {
                                account_id: acc_id,
                                new_key: k,
                                whoami_ok: w_res,
                                org_lookup: org_res,
                            });
                        });
                    }
                    _ => {}
                }
            }
            ModalState::ConfirmRotateOrgMismatch {
                account_id,
                account_name,
                new_org,
                new_key,
                ..
            } => {
                if key.code == KeyCode::Enter {
                    let aid = account_id.clone();
                    let aname = account_name.clone();
                    let nk = new_key.clone();
                    let noid = new_org.id.clone();
                    if let Ok(acc) = self.vault.rotate(&aid, &nk, Some(true)) {
                        let _ = self.vault.set_org_id(&aid, &noid);
                        self.reload_accounts();
                        self.modal = ModalState::None;
                        self.status_notice = Some(format!(
                            "Rotated {} ({}) -> org {}",
                            aname, acc.masked_key, noid
                        ));
                    }
                }
            }
            ModalState::RemoveAccount {
                account_idx,
                confirm_text,
                focus_field,
                error,
            } => {
                if self.accounts.is_empty() {
                    self.modal = ModalState::None;
                    return;
                }
                match key.code {
                    KeyCode::Tab => *focus_field = (*focus_field + 1) % 2,
                    KeyCode::Up if *focus_field == 0 => {
                        *account_idx = if *account_idx == 0 {
                            self.accounts.len() - 1
                        } else {
                            *account_idx - 1
                        };
                    }
                    KeyCode::Down if *focus_field == 0 => {
                        *account_idx = (*account_idx + 1) % self.accounts.len();
                    }
                    KeyCode::Backspace if *focus_field == 1 => {
                        confirm_text.pop();
                    }
                    KeyCode::Char(c)
                        if *focus_field == 1 && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        confirm_text.push(c);
                    }
                    KeyCode::Enter => {
                        let acc = self.accounts[*account_idx].clone();
                        if confirm_text != &acc.name {
                            *error = Some(format!("Type '{}' exactly to confirm", acc.name));
                            return;
                        }
                        if let Err(e) = self.vault.remove(&acc.id) {
                            *error = Some(redact(&e.to_string()));
                            return;
                        }
                        self.reload_accounts();
                        self.modal = ModalState::None;
                        self.status_notice = Some(format!("Removed account '{}'", acc.name));
                        self.spawn_usage_and_machines();
                    }
                    _ => {}
                }
            }
            ModalState::AccountOrg {
                account_idx,
                status,
            } => {
                if self.accounts.is_empty() {
                    self.modal = ModalState::None;
                    return;
                }
                match key.code {
                    KeyCode::Up => {
                        *account_idx = if *account_idx == 0 {
                            self.accounts.len() - 1
                        } else {
                            *account_idx - 1
                        };
                    }
                    KeyCode::Down => {
                        *account_idx = (*account_idx + 1) % self.accounts.len();
                    }
                    KeyCode::Enter | KeyCode::Char('c') => {
                        let acc = self.accounts[*account_idx].clone();
                        if let Some(ref oid) = acc.org_id {
                            let oid_c = oid.clone();
                            let wcmd = worker_add_command(oid, &acc.name);
                            *status = Some(format!("Copied {oid_c}"));
                            self.copy_text_osc52(&oid_c);
                            self.push_output(&format!("Worker add command: {wcmd}"));
                        } else {
                            *status = Some("No stored org_id (press R to refresh)".to_string());
                        }
                    }
                    KeyCode::Char('r') | KeyCode::Char('R') => {
                        let acc = self.accounts[*account_idx].clone();
                        let Ok(key_val) = self.vault.get_key(&acc.id) else {
                            *status = Some("Failed to decrypt key".to_string());
                            return;
                        };
                        *status = Some("Refreshing org_id from API...".to_string());
                        let base = self.api_base_url.clone();
                        let http = self.http_client.clone();
                        let max_wait = self.max_retry_wait_secs;
                        let tx = self.tx.clone();
                        let aid = acc.id.clone();
                        tokio::spawn(async move {
                            let w_res = verify_key_via_cli(&key_val).await.ok();
                            let org_res = resolve_org_with_fallback(
                                &base,
                                &key_val,
                                w_res.as_ref(),
                                &http,
                                max_wait,
                            )
                            .await
                            .map_err(|e| redact_with_extra(&e.to_string(), &[&key_val]));
                            let _ = tx.send(AppEvent::OrgRefreshResult {
                                account_id: aid,
                                org_lookup: org_res,
                            });
                        });
                    }
                    _ => {}
                }
            }
            ModalState::ImportAccounts {
                path,
                replace,
                dry_run,
                focus_field,
                error,
                running,
            } => {
                if *running {
                    if key.code == KeyCode::Esc {
                        self.modal = ModalState::None;
                    }
                    return;
                }
                match key.code {
                    KeyCode::Esc => {
                        self.modal = ModalState::None;
                        self.status_notice = Some("Cancelled".to_string());
                    }
                    KeyCode::Tab | KeyCode::Down => {
                        *focus_field = (*focus_field + 1) % 3;
                    }
                    KeyCode::BackTab | KeyCode::Up => {
                        *focus_field = if *focus_field == 0 {
                            2
                        } else {
                            *focus_field - 1
                        };
                    }
                    KeyCode::Char(' ') if *focus_field == 1 => {
                        *replace = !*replace;
                    }
                    KeyCode::Char(' ') if *focus_field == 2 => {
                        *dry_run = !*dry_run;
                    }
                    KeyCode::Backspace if *focus_field == 0 => {
                        path.pop();
                        *error = None;
                    }
                    KeyCode::Char(c)
                        if *focus_field == 0 && !key.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        path.push(c);
                        *error = None;
                    }
                    KeyCode::Enter => {
                        let cleaned = path.trim().trim_matches('"').trim_matches('\'').to_string();
                        if cleaned.is_empty() {
                            *error = Some("JSON file path is required.".to_string());
                            return;
                        }
                        let rep = *replace;
                        let dry = *dry_run;
                        *running = true;
                        *error = None;
                        self.start_bulk_import(cleaned, rep, dry);
                    }
                    _ => {}
                }
            }
            ModalState::OnboardConfirmWebhook {
                account_id,
                account_name,
                org_id,
                typed,
                error,
            } => match key.code {
                KeyCode::Backspace => {
                    typed.pop();
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    typed.push(c);
                }
                KeyCode::Enter => {
                    if typed.trim() != "yes" {
                        *error = Some("Type 'yes' exactly to confirm".to_string());
                        return;
                    }
                    let acc_id = account_id.clone();
                    let acc_name = account_name.clone();
                    let oid = org_id.clone();
                    let Ok(api_key) = self.vault.get_key(&acc_id) else {
                        *error = Some("Failed to decrypt saved API key.".to_string());
                        return;
                    };

                    self.modal = ModalState::None;
                    self.pending_onboard = false;
                    let label = worker_label(&acc_name);
                    let worker_url = self.worker_base_url.clone();
                    if worker_url.trim().is_empty() {
                        self.pending_onboard = false;
                        self.status_notice = Some(
                            "Set IBX_WORKER_URL (e.g. https://<your-worker>.workers.dev) before running account onboard."
                                .to_string(),
                        );
                        return;
                    }
                    let worker_dir = self.worker_dir.clone();
                    let wait_secs = self.worker_cache_wait_secs;
                    let http = self.http_client.clone();
                    let tx = self.tx.clone();

                    if let Some(prev_cancel) = self.cancel_tx.take() {
                        let _ = prev_cancel.send(());
                    }
                    let (cancel_tx, mut cancel_rx) = oneshot::channel();
                    self.cancel_tx = Some(cancel_tx);
                    self.running_label = Some(format!("account onboard {oid}"));
                    self.push_output(&format!(
                        "> account onboard: org_id={oid} LABEL={label} url={worker_url}/"
                    ));

                    tokio::spawn(async move {
                        let before_count = match fetch_worker_health(&worker_url, &http).await {
                            Ok(h) => {
                                let _ = tx.send(AppEvent::WorkerProgress(format!(
                                    "Onboard [2/4] Worker /health before sync: ok={}, accounts={}",
                                    h.ok, h.accounts
                                )));
                                Some(h.accounts)
                            }
                            Err(e) => {
                                let _ = tx.send(AppEvent::WorkerProgress(format!(
                                    "Onboard [2/4] Baseline Worker /health unavailable ({e}); continuing"
                                )));
                                None
                            }
                        };

                        let created = match create_worker_webhook(
                            &api_key,
                            &oid,
                            &worker_url,
                            ONBOARD_WEBHOOK_EVENTS,
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(e) => {
                                let _ = tx.send(AppEvent::WorkerDone {
                                    summary: format!("Onboard [2/4] stopped: {e}"),
                                    notice: Some("Onboard webhook create failed".to_string()),
                                });
                                return;
                            }
                        };

                        let _ = tx.send(AppEvent::WorkerProgress(format!(
                            "Onboard [2/4] Created webhook {} for {oid} (signing secret captured securely, never logged)",
                            created.id
                        )));

                        let sync_env = match check_worker_sync_env() {
                            Ok(env_vars) => env_vars,
                            Err(e) => {
                                let _ = tx.send(AppEvent::WorkerDone {
                                    summary: format!(
                                        "Onboard [3/4] stopped: {}",
                                        redact_with_extra(
                                            &e.to_string(),
                                            &[&api_key, &created.secret]
                                        )
                                    ),
                                    notice: Some("Onboard stopped: missing env var(s)".to_string()),
                                });
                                return;
                            }
                        };

                        let lines = match run_worker_add_account(
                            &worker_dir,
                            &oid,
                            &label,
                            &api_key,
                            &created.secret,
                            &sync_env,
                        )
                        .await
                        {
                            Ok(lines) => lines,
                            Err(e) => {
                                let msg = redact_with_extra(
                                    &e.to_string(),
                                    &[
                                        &api_key,
                                        &created.secret,
                                        &sync_env.encryption_key,
                                        &sync_env.cloudflare_api_token,
                                    ],
                                );
                                let _ = tx.send(AppEvent::WorkerDone {
                                    summary: format!("Onboard [3/4] stopped: {msg}"),
                                    notice: Some("Onboard Worker sync failed".to_string()),
                                });
                                return;
                            }
                        };

                        for line in lines {
                            let _ =
                                tx.send(AppEvent::WorkerProgress(format!("Onboard [3/4] {line}")));
                        }

                        if wait_secs > 0 {
                            let _ = tx.send(AppEvent::WorkerProgress(format!(
                                "Onboard [4/4] Waiting {wait_secs}s for Worker 60s account cache..."
                            )));
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_secs(wait_secs)) => {}
                                _ = &mut cancel_rx => {
                                    let _ = tx.send(AppEvent::WorkerDone {
                                        summary: "Onboard cancelled during Worker cache wait.".to_string(),
                                        notice: Some("Onboard cancelled".to_string()),
                                    });
                                    return;
                                }
                            }
                        }

                        match fetch_worker_health(&worker_url, &http).await {
                            Ok(after) => {
                                let _ = tx.send(AppEvent::WorkerProgress(format!(
                                    "Onboard [4/4] Worker /health after sync: ok={}, accounts={}",
                                    after.ok, after.accounts
                                )));
                                if let Some(before) = before_count {
                                    if after.accounts <= before {
                                        let _ = tx.send(AppEvent::WorkerDone {
                                            summary: format!(
                                                "Onboard [4/4] stopped: Worker account count did not increase (before={before}, after={})",
                                                after.accounts
                                            ),
                                            notice: Some("Worker count did not increase".to_string()),
                                        });
                                        return;
                                    }
                                }
                            }
                            Err(e) => {
                                let _ = tx.send(AppEvent::WorkerDone {
                                    summary: format!(
                                        "Onboard [4/4] Worker /health check failed: {e}"
                                    ),
                                    notice: Some("Worker /health check failed".to_string()),
                                });
                                return;
                            }
                        }

                        match test_worker_webhook(
                            &api_key,
                            &oid,
                            &created.id,
                            &[
                                &created.secret,
                                &sync_env.encryption_key,
                                &sync_env.cloudflare_api_token,
                            ],
                        )
                        .await
                        {
                            Ok(test_out) => {
                                let _ = tx.send(AppEvent::WorkerDone {
                                    summary: format!(
                                        "Onboard [4/4] complete: {oid} ({label}) webhook {} tested OK ({test_out})",
                                        created.id
                                    ),
                                    notice: Some(format!("Onboarded {acc_name} ({oid}) OK")),
                                });
                            }
                            Err(e) => {
                                let _ = tx.send(AppEvent::WorkerDone {
                                    summary: format!("Onboard [4/4] webhooks test failed: {e}"),
                                    notice: Some("Onboard webhooks test failed".to_string()),
                                });
                            }
                        }
                    });
                }
                _ => {}
            },
            ModalState::ConfirmDestructive {
                args,
                expected_target,
                typed,
                error,
                interactive,
                requires_signin,
                ..
            } => match key.code {
                KeyCode::Backspace => {
                    typed.pop();
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    typed.push(c);
                }
                KeyCode::Enter => {
                    let ok =
                        typed.trim() == expected_target || typed.trim().eq_ignore_ascii_case("yes");
                    if !ok {
                        *error = Some(format!("Type '{expected_target}' or 'yes' to confirm"));
                        return;
                    }
                    let final_args = args.clone();
                    let is_inter = *interactive;
                    let req_signin = *requires_signin;
                    self.modal = ModalState::None;
                    let synth_cmd = CatalogCommand {
                        id: final_args.first().cloned().unwrap_or_default(),
                        path: final_args
                            .iter()
                            .take_while(|s| !s.starts_with('-'))
                            .cloned()
                            .collect(),
                        aliases: Vec::new(),
                        synopsis: String::new(),
                        description: String::new(),
                        examples: Vec::new(),
                        raw_help: String::new(),
                        category: CommandCategory::InstaBoxCli,
                        keybinding: String::new(),
                        args: Vec::new(),
                        flags: Vec::new(),
                        supports_json: false,
                        supports_yes: true,
                        interactive: is_inter,
                        destructive: false,
                        requires_signin: req_signin,
                    };
                    self.dispatch_instabox_args(&synth_cmd, final_args);
                }
                _ => {}
            },
        }
    }

    fn open_import_modal(&mut self) {
        self.modal = ModalState::ImportAccounts {
            path: String::new(),
            replace: false,
            dry_run: false,
            focus_field: 0,
            error: None,
            running: false,
        };
    }

    fn start_bulk_import(&mut self, path: String, replace: bool, dry_run: bool) {
        let mut vault = self.vault.clone_handle();
        let api_base = self.api_base_url.clone();
        let client = self.http_client.clone();
        let max_retry = self.max_retry_wait_secs;
        let tx = self.tx.clone();
        self.running_label = Some(format!("account import {path}"));
        self.push_output(&format!(
            "> account import {}{}{}",
            path,
            if replace { " --replace" } else { "" },
            if dry_run { " --dry-run" } else { "" }
        ));
        tokio::spawn(async move {
            let p = PathBuf::from(&path);
            match run_bulk_import(
                &mut vault, &p, &api_base, &client, max_retry, replace, dry_run,
            )
            .await
            {
                Ok(report) => {
                    let (added, replaced, skipped, failed) = report.counts();
                    let lines = report.format_lines();
                    let summary = format!(
                        "account import{}: {added} added, {replaced} replaced, {skipped} skipped, {failed} failed",
                        if dry_run { " (dry-run)" } else { "" }
                    );
                    let _ = tx.send(AppEvent::BulkImportDone {
                        lines,
                        summary: summary.clone(),
                        notice: Some(summary),
                        reload_vault: !dry_run && (added + replaced > 0),
                    });
                }
                Err(e) => {
                    let msg = format!("account import failed: {e}");
                    let _ = tx.send(AppEvent::BulkImportDone {
                        lines: vec![msg.clone()],
                        summary: msg.clone(),
                        notice: Some(msg),
                        reload_vault: false,
                    });
                }
            }
        });
    }
}

fn parse_import_cli_args(raw: &str) -> std::result::Result<(String, bool, bool), String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in raw.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => quote = Some(ch),
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err("Unterminated quote in file path".to_string());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut path: Option<String> = None;
    let mut replace = false;
    let mut dry_run = false;
    for tok in tokens {
        match tok.as_str() {
            "--replace" => replace = true,
            "--dry-run" => dry_run = true,
            t if t.starts_with('-') => return Err(format!("Unknown flag: {t}")),
            _ if path.is_none() => path = Some(tok),
            _ => return Err(format!("Unexpected argument: {tok}")),
        }
    }
    let Some(p) = path else {
        return Err("Missing JSON file path".to_string());
    };
    Ok((p, replace, dry_run))
}

fn format_flag_suggestion(f: &FlagSpec) -> String {
    let type_tag = f
        .kind
        .as_ref()
        .map(|k| format!("[{}]", k.label()))
        .unwrap_or_else(|| "[flag]".to_string());
    let def_tag = f
        .default_value
        .as_ref()
        .map(|d| format!(" (default: {d})"))
        .unwrap_or_default();
    format!("{}  {}{}  — {}", f.name, type_tag, def_tag, f.description)
}

fn format_machine_items(list: &[Value]) -> Vec<String> {
    list.iter()
        .filter_map(|m| {
            let name = m.get("name").and_then(Value::as_str);
            let id = m.get("id").and_then(Value::as_str);
            match (name, id) {
                (Some(n), Some(i)) => Some(format!("{n} ({i})")),
                (Some(n), None) => Some(n.to_string()),
                (None, Some(i)) => Some(i.to_string()),
                _ => None,
            }
        })
        .collect()
}

fn format_snapshot_items(list: &[Value]) -> Vec<String> {
    list.iter()
        .filter_map(|s| {
            s.get("name")
                .and_then(Value::as_str)
                .or_else(|| s.get("id").and_then(Value::as_str))
                .map(ToString::to_string)
        })
        .collect()
}

fn format_webhook_items(list: &[Value]) -> Vec<String> {
    list.iter()
        .filter_map(|w| {
            let id = w.get("id").and_then(Value::as_str)?;
            let url = w.get("url").and_then(Value::as_str).unwrap_or("-");
            let state = if w.get("enabled").and_then(Value::as_bool).unwrap_or(true) {
                "enabled"
            } else {
                "disabled"
            };
            Some(format!("{id} · {url} · {state}"))
        })
        .collect()
}

fn format_template_items(list: &[Value]) -> Vec<String> {
    list.iter()
        .filter_map(|t| {
            let id = t.get("id").and_then(Value::as_str)?;
            let desc = t.get("description").and_then(Value::as_str).unwrap_or("");
            if desc.is_empty() {
                Some(id.to_string())
            } else {
                Some(format!("{id} · {desc}"))
            }
        })
        .collect()
}

fn format_secret_items(list: &[Value]) -> Vec<String> {
    list.iter()
        .filter_map(|s| {
            s.get("name")
                .and_then(Value::as_str)
                .map(ToString::to_string)
        })
        .collect()
}

fn complete_filesystem_paths(prefix: &str) -> Vec<String> {
    let raw = prefix.trim();
    let (dir_path, file_prefix) = if raw.is_empty() {
        (Path::new(".").to_path_buf(), String::new())
    } else {
        let p = Path::new(raw);
        if raw.ends_with('/') || raw.ends_with('\\') {
            (p.to_path_buf(), String::new())
        } else {
            (
                p.parent()
                    .filter(|par| !par.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf(),
                p.file_name()
                    .map(|f| f.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            )
        }
    };
    let Ok(rd) = std::fs::read_dir(&dir_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten().take(40) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !file_prefix.is_empty() && !name.starts_with(&file_prefix) {
            continue;
        }
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let full = if dir_path == Path::new(".") && !raw.starts_with("./") {
            name
        } else {
            dir_path.join(&name).to_string_lossy().into_owned()
        };
        out.push(if is_dir { format!("{full}/") } else { full });
    }
    out.sort();
    out
}

pub fn extract_suggestion_token(s: &str) -> String {
    if let Some((left, _)) = s.split_once("  — ") {
        return left.split_whitespace().next().unwrap_or(left).to_string();
    }
    if let Some((left, _)) = s.split_once(" · ") {
        return left.trim().to_string();
    }
    if let Some((name, _)) = s.rsplit_once(" (m_") {
        return name.trim().to_string();
    }
    s.trim().to_string()
}
