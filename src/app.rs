use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use nucleo_matcher::Matcher;
use serde_json::Value;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::catalog::{
    builtin_commands, discover_catalog, fetch_cli_version, load_cached_catalog,
    save_cached_catalog, ArgKind, CachedCatalog, CatalogCommand,
};
use crate::fuzzy::{filter_commands, filter_strings, make_matcher, HistoryStore, ScoredCommand};
use crate::redact::{redact, redact_with_extra};
use crate::runner::{
    fetch_machines_json, fetch_snapshots_json, fetch_usage_json, run_streaming_command,
    table_kind_for_path, verify_key_via_cli, PlanUsage, RunnerEvent,
};
use crate::vault::{AccountSummary, Vault};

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
    KeyVerifyResult {
        purpose: VerifyPurpose,
        result: Result<String, String>,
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
pub enum VerifyPurpose {
    AddAccount {
        name: String,
        key: Zeroizing<String>,
    },
    RotateKey {
        account_id: String,
        new_key: Zeroizing<String>,
    },
    TestActiveKey {
        account_id: String,
    },
}

#[derive(Debug, Clone)]
pub struct ArgSession {
    pub command: CatalogCommand,
    pub collected_args: Vec<String>,
    pub step_index: usize,
    pub current_input: String,
    pub selected_suggestion: usize,
}

#[derive(Debug, Clone)]
pub enum ModalState {
    None,
    Help,
    AccountSwitcher {
        selected: usize,
    },
    AddAccount {
        name: String,
        key: Zeroizing<String>,
        focus_field: usize, // 0=name, 1=key
        error: Option<String>,
        verifying: bool,
        failed_once: bool,
    },
    RotateKey {
        account_idx: usize,
        new_key: Zeroizing<String>,
        focus_field: usize, // 0=account, 1=key
        error: Option<String>,
        verifying: bool,
    },
    RemoveAccount {
        account_idx: usize,
        confirm_text: String,
        focus_field: usize, // 0=account, 1=confirm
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

    // Palette state
    pub input: String,
    pub filtered: Vec<ScoredCommand>,
    pub selected_cmd: usize,
    pub arg_session: Option<ArgSession>,
    pub last_palette_ms: f64,

    // Output ring buffer (5000 lines)
    pub output: VecDeque<String>,
    pub scroll_from_bottom: usize,
    pub last_command_summary: String,

    // Live suggestions cache (10s TTL)
    pub cached_machines: Vec<String>,
    pub machines_fetched_at: Option<Instant>,
    pub cached_snapshots: Vec<String>,
    pub snapshots_fetched_at: Option<Instant>,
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
        let mut state = Self {
            vault,
            accounts,
            active_account,
            cli_version,
            commands,
            history,
            matcher: make_matcher(),
            input: String::new(),
            filtered: Vec::new(),
            selected_cmd: 0,
            arg_session: None,
            last_palette_ms: 0.0,
            output: VecDeque::with_capacity(256),
            scroll_from_bottom: 0,
            last_command_summary: "ready".to_string(),
            cached_machines: Vec::new(),
            machines_fetched_at: None,
            cached_snapshots: Vec::new(),
            snapshots_fetched_at: None,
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
        state.push_output("ibx v2 ready — type to filter commands, Enter to run, ? for help.");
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
        self.spawn_background_metadata(true);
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

    pub fn spawn_background_metadata(&self, force: bool) {
        let Some(ref active) = self.active_account else {
            return;
        };
        let acc_id = active.id.clone();
        let mut vault_clone = Vault::new(self.vault.dir().to_path_buf());
        let Ok(key) = vault_clone.get_key(&acc_id) else {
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

        let machines_stale = force
            || self
                .machines_fetched_at
                .is_none_or(|t| t.elapsed() > SUGGESTION_CACHE_TTL);
        if machines_stale {
            let tx_m = self.tx.clone();
            let id_m = acc_id.clone();
            let key_m = key.clone();
            tokio::spawn(async move {
                if let Ok(list) = fetch_machines_json(&key_m).await {
                    let names: Vec<String> = list
                        .iter()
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
                        .collect();
                    let _ = tx_m.send(AppEvent::MachinesReady {
                        account_id: id_m,
                        items: names,
                    });
                }
            });
        }

        let snaps_stale = force
            || self
                .snapshots_fetched_at
                .is_none_or(|t| t.elapsed() > SUGGESTION_CACHE_TTL);
        if snaps_stale {
            let tx_s = self.tx.clone();
            let id_s = acc_id;
            let key_s = key;
            tokio::spawn(async move {
                if let Ok(list) = fetch_snapshots_json(&key_s).await {
                    let names: Vec<String> = list
                        .iter()
                        .filter_map(|s| {
                            s.get("name")
                                .and_then(Value::as_str)
                                .or_else(|| s.get("id").and_then(Value::as_str))
                                .map(ToString::to_string)
                        })
                        .collect();
                    let _ = tx_s.send(AppEvent::SnapshotsReady {
                        account_id: id_s,
                        items: names,
                    });
                }
            });
        }
    }

    pub fn reload_accounts(&mut self) {
        self.accounts = self.vault.list().unwrap_or_default();
        self.active_account = self.vault.get_active().unwrap_or(None);
    }

    pub fn switch_account(&mut self, account_id: &str) -> anyhow::Result<()> {
        let acc = self.vault.set_active(account_id)?;
        self.reload_accounts();
        self.plan_usage = None;
        self.cached_machines.clear();
        self.machines_fetched_at = None;
        self.cached_snapshots.clear();
        self.snapshots_fetched_at = None;
        self.status_notice = Some(format!("Switched to {} ({})", acc.name, acc.masked_key));
        self.spawn_background_metadata(true);
        Ok(())
    }

    pub fn arg_suggestions(&mut self) -> Vec<String> {
        let Some(ref session) = self.arg_session else {
            return Vec::new();
        };
        let cur = session.current_input.trim().to_string();
        let mut raw_items: Vec<String> = Vec::new();

        if cur.starts_with('-') {
            for f in &session.command.flags {
                let hint = if f.value_hint.is_empty() {
                    String::new()
                } else {
                    format!(" {}", f.value_hint)
                };
                raw_items.push(format!("{}{}  — {}", f.name, hint, f.description));
            }
        } else if let Some(arg) = session.command.args.get(session.step_index) {
            match &arg.kind {
                ArgKind::Machine => raw_items.extend(self.cached_machines.iter().cloned()),
                ArgKind::Snapshot => raw_items.extend(self.cached_snapshots.iter().cloned()),
                ArgKind::Enum(choices) => raw_items.extend(choices.iter().cloned()),
                ArgKind::Workspace | ArgKind::Text => {}
            }
            // Always also surface flags below positional suggestions.
            for f in &session.command.flags {
                raw_items.push(format!("{}  — {}", f.name, f.description));
            }
        } else {
            for f in &session.command.flags {
                raw_items.push(format!("{}  — {}", f.name, f.description));
            }
        }

        let matched = filter_strings(&cur, &raw_items, &mut self.matcher);
        matched
            .into_iter()
            .map(|(i, _)| raw_items[i].clone())
            .collect()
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
                    self.spawn_background_metadata(true);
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
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    match usage {
                        Ok(u) => {
                            self.plan_usage = Some(u);
                            let _ = self.vault.mark_status(&account_id, true);
                            self.reload_accounts();
                        }
                        Err(err) => {
                            self.status_notice = Some(err);
                        }
                    }
                }
            }
            AppEvent::MachinesReady { account_id, items } => {
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    self.cached_machines = items;
                    self.machines_fetched_at = Some(Instant::now());
                }
            }
            AppEvent::SnapshotsReady { account_id, items } => {
                if self.active_account.as_ref().map(|a| &a.id) == Some(&account_id) {
                    self.cached_snapshots = items;
                    self.snapshots_fetched_at = Some(Instant::now());
                }
            }
            AppEvent::KeyVerifyResult { purpose, result } => match purpose {
                VerifyPurpose::AddAccount { name, key } => match result {
                    Ok(msg) => match self.vault.add(&name, &key, None, true, Some(true)) {
                        Ok(acc) => {
                            self.reload_accounts();
                            self.modal = ModalState::None;
                            self.status_notice =
                                Some(format!("Added {} ({}): {}", acc.name, acc.masked_key, msg));
                            self.spawn_background_metadata(true);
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
                    },
                    Err(err) => {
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
                    }
                },
                VerifyPurpose::RotateKey {
                    account_id,
                    new_key,
                } => match result {
                    Ok(_) => match self.vault.rotate(&account_id, &new_key, Some(true)) {
                        Ok(acc) => {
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
                    },
                    Err(err) => {
                        if let ModalState::RotateKey {
                            error, verifying, ..
                        } = &mut self.modal
                        {
                            *error = Some(format!("Verification failed (old key kept): {err}"));
                            *verifying = false;
                        }
                    }
                },
                VerifyPurpose::TestActiveKey { account_id } => match result {
                    Ok(msg) => {
                        let _ = self.vault.mark_status(&account_id, true);
                        self.reload_accounts();
                        self.push_output(&format!("test-key OK: {msg}"));
                    }
                    Err(err) => {
                        let _ = self.vault.mark_status(&account_id, false);
                        self.reload_accounts();
                        self.push_output(&format!("test-key FAIL: {err}"));
                    }
                },
            },
            other @ (AppEvent::RunInteractive { .. } | AppEvent::Osc52Copy(_) | AppEvent::Quit) => {
                return Some(other);
            }
        }
        None
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        // Ctrl+Q quits unconditionally.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('q') {
            self.should_quit = true;
            let _ = self.tx.send(AppEvent::Quit);
            return;
        }

        // Ctrl+C cancels active streaming command.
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

        // Global shortcuts when no modal is open.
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
            self.spawn_background_metadata(true);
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
            self.modal = ModalState::Help;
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
                if !self.input.is_empty() {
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
        let b64 = B64.encode(redact(&joined).as_bytes());
        let seq = format!("\x1b]52;c;{b64}\x07");
        let _ = self.tx.send(AppEvent::Osc52Copy(seq));
        self.status_notice = Some("Copied output to clipboard (OSC52)".to_string());
    }

    fn enter_arg_mode(&mut self, cmd: CatalogCommand) {
        self.arg_session = Some(ArgSession {
            command: cmd,
            collected_args: Vec::new(),
            step_index: 0,
            current_input: String::new(),
            selected_suggestion: 0,
        });
        self.spawn_background_metadata(false);
    }

    fn handle_arg_mode_key(&mut self, key: KeyEvent) {
        let suggestions = self.arg_suggestions();
        let Some(ref mut sess) = self.arg_session else {
            return;
        };

        match key.code {
            KeyCode::Esc => {
                self.arg_session = None;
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
                    let clean = extract_suggestion_token(pick);
                    sess.current_input = clean;
                }
            }
            KeyCode::Backspace => {
                if sess.current_input.is_empty() {
                    if let Some(prev) = sess.collected_args.pop() {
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
                let picked = if typed.is_empty() {
                    if let Some(s) = suggestions.get(sess.selected_suggestion) {
                        // Only auto-pick positional suggestion if current step is a required arg.
                        let req = sess
                            .command
                            .args
                            .get(sess.step_index)
                            .is_some_and(|a| a.required);
                        if req && !s.starts_with("--") {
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
                        for tok in picked.split_whitespace() {
                            sess.collected_args.push(tok.to_string());
                        }
                    } else {
                        sess.collected_args.push(picked);
                        sess.step_index += 1;
                    }
                    sess.current_input.clear();
                    sess.selected_suggestion = 0;

                    // If we still have required positional args, continue stepping; otherwise if all required args filled and user wants, check if ready
                    let more_required = sess
                        .command
                        .args
                        .get(sess.step_index)
                        .is_some_and(|a| a.required);
                    if more_required {
                        return;
                    }
                }

                let missing_required = sess
                    .command
                    .args
                    .get(sess.step_index)
                    .is_some_and(|a| a.required);
                if missing_required {
                    self.status_notice = Some(format!(
                        "Required argument: {}",
                        sess.command.args[sess.step_index].name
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
                description: String::new(),
                category: crate::catalog::CommandCategory::InstaBoxCli,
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
        if cmd.category != crate::catalog::CommandCategory::InstaBoxCli {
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

        // If user typed flags/args after command name, pass them; else if command requires positional args, enter Argument Mode!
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
                self.modal = ModalState::Help;
            }
            "refresh" => {
                self.spawn_background_metadata(true);
                self.status_notice = Some("Refreshing...".to_string());
            }
            "refresh-catalog" => {
                self.spawn_catalog_refresh();
                self.status_notice = Some("Rebuilding CLI catalog in background...".to_string());
            }
            "switch-account" => {
                let idx = self
                    .active_account
                    .as_ref()
                    .and_then(|a| self.accounts.iter().position(|x| x.id == a.id))
                    .unwrap_or(0);
                self.modal = ModalState::AccountSwitcher { selected: idx };
            }
            "add-account" => {
                self.modal = ModalState::AddAccount {
                    name: String::new(),
                    key: Zeroizing::new(String::new()),
                    focus_field: 0,
                    error: None,
                    verifying: false,
                    failed_once: false,
                };
            }
            "rotate-key" => {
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
            "remove-account" => {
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
            "test-key" => {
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
                    let _ = tx.send(AppEvent::KeyVerifyResult {
                        purpose: VerifyPurpose::TestActiveKey { account_id: acc_id },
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
            self.status_notice = Some("No active account. Run add-account first.".to_string());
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
            self.modal = ModalState::None;
            return;
        }

        match &mut self.modal {
            ModalState::None => {}
            ModalState::Help => {
                if key.code == KeyCode::Enter || key.code == KeyCode::Char('?') {
                    self.modal = ModalState::None;
                }
            }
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
                    KeyCode::Tab => {
                        *focus_field = (*focus_field + 1) % 2;
                    }
                    KeyCode::F(5) if *failed_once => {
                        // Save anyway without verification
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
                        *error = Some("Verifying key via instabox whoami --json...".to_string());
                        let n = name.clone();
                        let k = api_key.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            let res = verify_key_via_cli(&k)
                                .await
                                .map(|v| {
                                    v.get("login")
                                        .and_then(Value::as_str)
                                        .unwrap_or("verified")
                                        .to_string()
                                })
                                .map_err(|e| redact_with_extra(&e.to_string(), &[&k]));
                            let _ = tx.send(AppEvent::KeyVerifyResult {
                                purpose: VerifyPurpose::AddAccount { name: n, key: k },
                                result: res,
                            });
                        });
                    }
                    _ => {}
                }
            }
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
                        *error = Some("Verifying new key before replacing old...".to_string());
                        let k = new_key.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            let res = verify_key_via_cli(&k)
                                .await
                                .map(|_| "ok".to_string())
                                .map_err(|e| redact_with_extra(&e.to_string(), &[&k]));
                            let _ = tx.send(AppEvent::KeyVerifyResult {
                                purpose: VerifyPurpose::RotateKey {
                                    account_id: acc_id,
                                    new_key: k,
                                },
                                result: res,
                            });
                        });
                    }
                    _ => {}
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
                        self.spawn_background_metadata(true);
                    }
                    _ => {}
                }
            }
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
                        description: String::new(),
                        category: crate::catalog::CommandCategory::InstaBoxCli,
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
}

fn extract_suggestion_token(s: &str) -> String {
    if let Some((left, _)) = s.split_once("  — ") {
        return left.split_whitespace().next().unwrap_or(left).to_string();
    }
    if let Some((name, _)) = s.rsplit_once(" (m_") {
        return name.trim().to_string();
    }
    s.trim().to_string()
}
