use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;

use anyhow::{anyhow, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use tokio::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommandCategory {
    InstaBoxCli,
    Accounts,
    App,
}

impl CommandCategory {
    pub fn label(self) -> &'static str {
        match self {
            Self::InstaBoxCli => "InstaBox CLI",
            Self::Accounts => "Accounts",
            Self::App => "App",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgKind {
    Machine,
    Snapshot,
    Workspace,
    Enum(Vec<String>),
    Text,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgSpec {
    pub name: String,
    pub required: bool,
    pub kind: ArgKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagSpec {
    pub name: String,
    pub value_hint: String,
    pub description: String,
    pub takes_value: bool,
    #[serde(default)]
    pub enum_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCommand {
    pub id: String,
    pub path: Vec<String>,
    pub aliases: Vec<String>,
    pub description: String,
    pub category: CommandCategory,
    pub keybinding: String,
    pub args: Vec<ArgSpec>,
    pub flags: Vec<FlagSpec>,
    pub supports_json: bool,
    pub supports_yes: bool,
    pub interactive: bool,
    pub destructive: bool,
    pub requires_signin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedCatalog {
    pub cli_version: String,
    pub commands: Vec<CatalogCommand>,
}

pub fn catalog_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("catalog.json")
}

pub fn load_cached_catalog(vault_dir: &Path) -> Option<CachedCatalog> {
    let path = catalog_path(vault_dir);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_cached_catalog(vault_dir: &Path, catalog: &CachedCatalog) -> Result<()> {
    fs::create_dir_all(vault_dir)?;
    fs::set_permissions(vault_dir, Permissions::from_mode(0o700))?;
    let path = catalog_path(vault_dir);
    let json = serde_json::to_string_pretty(catalog)? + "\n";
    let mut tmp = NamedTempFile::new_in(vault_dir)?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(0o600))?;
    tmp.write_all(json.as_bytes())?;
    tmp.as_file().flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path).map_err(|e| anyhow!(e.error))?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    Ok(())
}

/// Built-in non-InstaBox commands (Accounts + App).
pub fn builtin_commands() -> Vec<CatalogCommand> {
    let items: &[(&str, CommandCategory, &str, &str, &[&str])] = &[
        (
            "switch-account",
            CommandCategory::Accounts,
            "Open account switcher dropdown",
            "Ctrl+A / F2",
            &["switch", "acct"],
        ),
        (
            "add-account",
            CommandCategory::Accounts,
            "Add a new InstaBox account and verify key",
            "",
            &["add"],
        ),
        (
            "rotate-key",
            CommandCategory::Accounts,
            "Verify new key via whoami and replace old key",
            "",
            &["rotate"],
        ),
        (
            "remove-account",
            CommandCategory::Accounts,
            "Remove an account (requires typing exact name)",
            "",
            &["remove"],
        ),
        (
            "test-key",
            CommandCategory::Accounts,
            "Verify active account key via instabox whoami --json",
            "",
            &["ping"],
        ),
        (
            "refresh",
            CommandCategory::App,
            "Refresh machines, snapshots, and plan usage",
            "Ctrl+R",
            &["reload"],
        ),
        (
            "refresh-catalog",
            CommandCategory::App,
            "Re-discover commands and flags from instabox CLI",
            "",
            &["discover"],
        ),
        (
            "help",
            CommandCategory::App,
            "Show keybindings and command help",
            "?",
            &[],
        ),
        (
            "quit",
            CommandCategory::App,
            "Exit ibx",
            "Ctrl+Q",
            &["exit"],
        ),
    ];

    items
        .iter()
        .map(|(name, cat, desc, kb, aliases)| CatalogCommand {
            id: (*name).to_string(),
            path: vec![(*name).to_string()],
            aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
            description: (*desc).to_string(),
            category: *cat,
            keybinding: (*kb).to_string(),
            args: Vec::new(),
            flags: Vec::new(),
            supports_json: false,
            supports_yes: false,
            interactive: false,
            destructive: false,
            requires_signin: false,
        })
        .collect()
}

pub fn canonical_aliases(root: &str) -> (&'static str, &'static [&'static str]) {
    match root {
        "list" | "ls" => ("ls", &["list"]),
        "delete" | "rm" => ("rm", &["delete"]),
        "pause" | "suspend" => ("suspend", &["pause"]),
        "recover" | "restart" => ("restart", &["recover"]),
        "clone" | "fork" => ("fork", &["clone"]),
        "forward" | "port-forward" => ("port-forward", &["forward"]),
        "self-update" | "update" => ("update", &["self-update"]),
        "key" | "keys" => ("keys", &["key"]),
        "secret" | "secrets" => ("secrets", &["secret"]),
        "webhook" | "webhooks" => ("webhooks", &["webhook"]),
        "snapshots" | "image" | "images" | "snapshot" => {
            ("snapshot", &["snapshots", "image", "images"])
        }
        "org" | "orgs" | "ws" | "workspaces" | "workspace" => {
            ("workspace", &["org", "orgs", "ws", "workspaces"])
        }
        "ports" | "port" => ("port", &["ports"]),
        _ => ("", &[]),
    }
}

pub fn is_interactive_path(path: &[String]) -> bool {
    match path {
        [first] => matches!(
            first.as_str(),
            "ssh" | "mosh" | "port-forward" | "forward" | "login"
        ),
        [a, b] if a == "computer-use" && b == "mcp" => true,
        [a, b] if a == "mcp" && b == "start" => true,
        _ => false,
    }
}

pub fn is_destructive_path(path: &[String]) -> bool {
    path.iter().any(|seg| {
        let s = seg.to_lowercase();
        s == "rm"
            || s.contains("rm-")
            || s.contains("delete")
            || s.contains("revoke")
            || s.contains("destroy")
            || s.contains("purge")
            || s == "restore"
    })
}

pub fn requires_signin_path(path: &[String]) -> bool {
    match path {
        [first, ..]
            if matches!(
                first.as_str(),
                "keys" | "key" | "login" | "logout" | "claim" | "feedback"
            ) =>
        {
            true
        }
        [first, second, ..]
            if first == "vault"
                && matches!(
                    second.as_str(),
                    "set" | "set-file" | "import" | "rm" | "export"
                ) =>
        {
            true
        }
        [first, second, ..]
            if matches!(
                first.as_str(),
                "workspace" | "org" | "orgs" | "ws" | "workspaces"
            ) =>
        {
            !matches!(second.as_str(), "ls" | "get" | "members" | "use")
        }
        [first]
            if matches!(
                first.as_str(),
                "workspace" | "org" | "orgs" | "ws" | "workspaces"
            ) =>
        {
            false
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParsedHelp {
    pub usage_line: String,
    pub summary: String,
    pub subcommands: BTreeMap<String, String>,
    pub flags: Vec<FlagSpec>,
    pub args: Vec<ArgSpec>,
    pub supports_json: bool,
    pub supports_yes: bool,
}

fn flag_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^  (--?[A-Za-z0-9-]+)(?:\s+([A-Za-z0-9_<>|.,/-]+))?\s{2,}(.*)$")
            .expect("flag re")
    })
}

fn subcmd_line_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^  ([a-z][a-z0-9-]*(?:\s+[a-z][a-z0-9-]*)?)(?:\s+.*?)?\s{2,}(.+)$")
            .expect("sub re")
    })
}

fn pipe_enum_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([a-z0-9_-]+(?:\|[a-z0-9_-]+)+)\b").expect("enum re"))
}

fn infer_arg_kind(token: &str, hint_text: &str) -> ArgKind {
    let lower = token.to_lowercase();
    if lower.contains('|') {
        let choices: Vec<String> = token
            .trim_matches(|c| c == '<' || c == '>' || c == '[' || c == ']')
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !choices.is_empty() {
            return ArgKind::Enum(choices);
        }
    }
    if lower.contains("snapshot") {
        return ArgKind::Snapshot;
    }
    if lower.contains("ws") || lower.contains("org") {
        return ArgKind::Workspace;
    }
    if lower.contains("id-or-name") || lower.contains("sandbox") || lower.contains("machine") {
        if hint_text.to_lowercase().contains("snapshot")
            && !hint_text.to_lowercase().contains("sandbox")
        {
            return ArgKind::Snapshot;
        }
        return ArgKind::Machine;
    }
    ArgKind::Text
}

pub fn parse_args_from_usage(usage_line: &str, path_len: usize, full_text: &str) -> Vec<ArgSpec> {
    // Strip "Usage: instabox <cmd> ..." prefix.
    let stripped = usage_line
        .trim()
        .trim_start_matches("Usage:")
        .trim_start_matches("usage:")
        .trim();
    let mut parts = stripped.split_whitespace();
    if parts.next() == Some("instabox") {
        for _ in 0..path_len {
            let _ = parts.next();
        }
    }
    let rest: Vec<&str> = parts.collect();
    let mut args = Vec::new();
    let joined_rest = rest.join(" ");
    let mut idx = 0usize;
    while idx < rest.len() {
        let tok = rest[idx];
        if tok == "[flags]"
            || tok == "[global"
            || tok == "flags]"
            || tok == "--"
            || tok.starts_with("--")
            || tok == "<command>"
            || tok == "[args]"
        {
            idx += 1;
            continue;
        }
        if tok.starts_with('<') && tok.ends_with('>') {
            let kind = infer_arg_kind(tok, &joined_rest);
            args.push(ArgSpec {
                name: tok.to_string(),
                required: true,
                kind,
            });
        } else if tok.starts_with('[') && tok.ends_with(']') {
            let inner = tok.trim_start_matches('[').trim_end_matches(']');
            if !inner.starts_with('-') && !inner.is_empty() {
                let kind = infer_arg_kind(inner, &joined_rest);
                args.push(ArgSpec {
                    name: tok.to_string(),
                    required: false,
                    kind,
                });
            }
        } else if tok
            .chars()
            .all(|c| c.is_ascii_uppercase() || c == '-' || c == '_')
            && tok.len() >= 2
        {
            args.push(ArgSpec {
                name: tok.to_string(),
                required: true,
                kind: infer_arg_kind(tok, full_text),
            });
        }
        idx += 1;
    }
    args
}

/// Parse `instabox <cmd...> --help` output into structured metadata.
pub fn parse_help_text(text: &str, path: &[String]) -> ParsedHelp {
    let mut parsed = ParsedHelp::default();
    let mut section = "";

    for line in text.lines() {
        let trimmed = line.trim();
        if parsed.usage_line.is_empty()
            && (trimmed.starts_with("Usage:") || trimmed.starts_with("usage:"))
        {
            parsed.usage_line = trimmed.to_string();
            continue;
        }

        if matches!(
            trimmed,
            "Commands:" | "Flags:" | "Environment:" | "Examples:"
        ) {
            section = trimmed.trim_end_matches(':');
            continue;
        }

        if section.is_empty()
            && parsed.summary.is_empty()
            && !trimmed.is_empty()
            && !trimmed.starts_with("Usage:")
            && !trimmed.starts_with("usage:")
            && !trimmed.starts_with("instabox ")
        {
            parsed.summary = trimmed.to_string();
        }

        if section == "Commands" || (path.is_empty() && line.starts_with("  ")) {
            if let Some(caps) = subcmd_line_re().captures(line) {
                let raw_name = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
                let desc = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
                // Handle pipe-separated shorthand like "start|stop|suspend|resume|rm"
                if raw_name.contains('|') {
                    for part in raw_name.split('|') {
                        let p = part.trim();
                        if !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                        {
                            parsed
                                .subcommands
                                .entry(p.to_string())
                                .or_insert_with(|| desc.to_string());
                        }
                    }
                } else if !raw_name.starts_with('-') {
                    // Take first token or two-word subcommand (e.g. "snapshot save", "webhooks create")
                    let first = raw_name.split_whitespace().next().unwrap_or("");
                    if !first.is_empty() {
                        parsed
                            .subcommands
                            .entry(raw_name.to_string())
                            .or_insert_with(|| desc.to_string());
                    }
                }
            }
        }

        if section == "Flags" {
            if let Some(caps) = flag_line_re().captures(line) {
                let name = caps.get(1).map(|m| m.as_str()).unwrap_or("").to_string();
                let hint = caps.get(2).map(|m| m.as_str()).unwrap_or("").to_string();
                let desc = caps
                    .get(3)
                    .map(|m| m.as_str().trim())
                    .unwrap_or("")
                    .to_string();
                let takes_value = !hint.is_empty();
                let mut enums = Vec::new();
                if let Some(ec) = pipe_enum_re().captures(&desc) {
                    enums = ec
                        .get(1)
                        .map(|m| m.as_str().split('|').map(ToString::to_string).collect())
                        .unwrap_or_default();
                }
                if name == "--json" {
                    parsed.supports_json = true;
                }
                if name == "--yes" {
                    parsed.supports_yes = true;
                }
                parsed.flags.push(FlagSpec {
                    name,
                    value_hint: hint,
                    description: desc,
                    takes_value,
                    enum_values: enums,
                });
            }
        }
    }

    if !parsed.usage_line.is_empty() {
        parsed.args = parse_args_from_usage(&parsed.usage_line, path.len(), text);
    }
    if text.contains("json_unsupported") {
        parsed.supports_json = false;
    } else if text.contains("--json") && !parsed.supports_json {
        parsed.supports_json = true;
    }
    if text.contains("--yes") {
        parsed.supports_yes = true;
    }

    parsed
}

/// Extract command descriptions from `instabox --help` and `instabox <group> --help` compact lines.
pub fn parse_compact_subcommands(help_text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in help_text.lines() {
        if let Some(caps) = subcmd_line_re().captures(line) {
            let left = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let right = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            if left.starts_with('-') || left.is_empty() {
                continue;
            }
            for item in left.split('|') {
                let clean = item.trim();
                if !clean.is_empty() {
                    map.entry(clean.to_string())
                        .or_insert_with(|| right.to_string());
                }
            }
        }
    }
    map
}

fn build_env_cmd(args: &[&str]) -> Command {
    let mut cmd = Command::new("instabox");
    cmd.args(args)
        .env("INSTABOX_NO_TELEMETRY", "1")
        .env("INSTABOX_NO_UPDATE_CHECK", "1")
        .env("INSTABOX_QUIET", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

async fn run_complete(path: &[String], cur: &str) -> Vec<String> {
    let mut args = vec![
        "--quiet".to_string(),
        "__complete".to_string(),
        format!("--cur={cur}"),
        "--".to_string(),
    ];
    args.extend(path.iter().cloned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let Ok(out) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        build_env_cmd(&arg_refs).output(),
    )
    .await
    else {
        return Vec::new();
    };
    let Ok(out) = out else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect()
}

async fn run_help(path: &[String]) -> String {
    let mut args = vec!["--quiet".to_string()];
    args.extend(path.iter().cloned());
    args.push("--help".to_string());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let Ok(Ok(out)) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        build_env_cmd(&arg_refs).output(),
    )
    .await
    else {
        return String::new();
    };
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    if s.trim().is_empty() {
        s = String::from_utf8_lossy(&out.stderr).into_owned();
    }
    s
}

pub async fn fetch_cli_version() -> Result<String> {
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        build_env_cmd(&["--quiet", "--version"]).output(),
    )
    .await??;
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        return Err(anyhow!("instabox --version returned empty output"));
    }
    Ok(text.lines().next().unwrap_or(&text).trim().to_string())
}

/// Build a `CatalogCommand` from a command path, its help text, and `__complete` flags.
pub fn build_catalog_command(
    path: Vec<String>,
    aliases: Vec<String>,
    help_text: &str,
    complete_flags: &[String],
    fallback_desc: Option<&str>,
) -> CatalogCommand {
    let parsed = parse_help_text(help_text, &path);
    let mut flags = parsed.flags;
    let seen_flags: BTreeSet<String> = flags.iter().map(|f| f.name.clone()).collect();
    for cf in complete_flags {
        if cf.starts_with('-') && !seen_flags.contains(cf) {
            flags.push(FlagSpec {
                name: cf.clone(),
                value_hint: String::new(),
                description: String::new(),
                takes_value: false,
                enum_values: Vec::new(),
            });
        }
    }

    let interactive = is_interactive_path(&path);
    let supports_json =
        !interactive && (parsed.supports_json || flags.iter().any(|f| f.name == "--json"));
    let supports_yes = parsed.supports_yes || flags.iter().any(|f| f.name == "--yes");
    let destructive = is_destructive_path(&path);
    let requires_signin = requires_signin_path(&path);

    let mut desc = if !parsed.summary.is_empty() {
        parsed.summary
    } else if let Some(fb) = fallback_desc {
        fb.to_string()
    } else {
        format!("instabox {}", path.join(" "))
    };
    if requires_signin && !desc.contains("needs dashboard sign-in") {
        desc = format!("{desc} [needs dashboard sign-in, not available with an API key]");
    }

    CatalogCommand {
        id: path.join(" "),
        path,
        aliases,
        description: desc,
        category: CommandCategory::InstaBoxCli,
        keybinding: String::new(),
        args: parsed.args,
        flags,
        supports_json,
        supports_yes,
        interactive,
        destructive,
        requires_signin,
    }
}

/// Discover the full command catalog via hybrid `__complete` + recursive `--help`.
pub async fn discover_catalog() -> Result<CachedCatalog> {
    let cli_version = fetch_cli_version()
        .await
        .unwrap_or_else(|_| "unknown".to_string());
    let root_help = run_help(&[]).await;
    let root_complete = run_complete(&[], "").await;
    let root_descs = parse_compact_subcommands(&root_help);

    let mut canonical_roots: Vec<String> = Vec::new();
    let mut seen_roots: BTreeSet<String> = BTreeSet::new();
    let mut alias_map: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for token in root_complete.into_iter().chain(["help".to_string()]) {
        if token == "__complete" {
            continue;
        }
        let (canon, known_aliases) = canonical_aliases(&token);
        let target = if canon.is_empty() {
            token.clone()
        } else {
            canon.to_string()
        };
        if seen_roots.insert(target.clone()) {
            canonical_roots.push(target.clone());
        }
        if token != target {
            alias_map.entry(target.clone()).or_default().push(token);
        }
        for ka in known_aliases {
            if *ka != target {
                let list = alias_map.entry(target.clone()).or_default();
                if !list.iter().any(|x| x == ka) {
                    list.push((*ka).to_string());
                }
            }
        }
    }

    let mut discovered: Vec<CatalogCommand> = Vec::new();

    // Group queries concurrently in bounded batches.
    for root in canonical_roots {
        let r_path = vec![root.clone()];
        let (help_txt, sub_complete) = tokio::join!(run_help(&r_path), run_complete(&r_path, ""));
        let parsed = parse_help_text(&help_txt, &r_path);

        // Merge __complete subcommands with Commands: from --help (catches e.g. `snapshot import`).
        let mut sub_names: Vec<String> = Vec::new();
        let mut seen_subs: BTreeSet<String> = BTreeSet::new();
        for s in sub_complete {
            if seen_subs.insert(s.clone()) {
                sub_names.push(s);
            }
        }
        for key in parsed.subcommands.keys() {
            let first = key.split_whitespace().next().unwrap_or("");
            if !first.is_empty() && !first.starts_with('-') && seen_subs.insert(first.to_string()) {
                sub_names.push(first.to_string());
            }
        }

        // Only treat as a command group if subcommands exist (not e.g. root commands with no children).
        let is_group = !sub_names.is_empty()
            && matches!(
                root.as_str(),
                "keys"
                    | "gpu"
                    | "snapshot"
                    | "workspace"
                    | "secrets"
                    | "webhooks"
                    | "vault"
                    | "jobs"
                    | "agent"
                    | "port"
                    | "orca"
                    | "computer-use"
                    | "mcp"
                    | "feedback"
            );

        if is_group {
            if root == "feedback" {
                let flags = run_complete(&r_path, "-").await;
                let fb = root_descs.get(&root).map(String::as_str);
                discovered.push(build_catalog_command(
                    r_path.clone(),
                    Vec::new(),
                    &help_txt,
                    &flags,
                    fb,
                ));
            }
            for sub in sub_names {
                let sub_path = vec![root.clone(), sub.clone()];
                let (sub_help, sub_flags, sub2) = tokio::join!(
                    run_help(&sub_path),
                    run_complete(&sub_path, "-"),
                    run_complete(&sub_path, "")
                );

                // Special case: `gpu queue cancel`
                if root == "gpu" && sub == "queue" && sub2.iter().any(|s| s == "cancel") {
                    let cancel_path = vec![root.clone(), sub.clone(), "cancel".to_string()];
                    let (ch, cf) =
                        tokio::join!(run_help(&cancel_path), run_complete(&cancel_path, "-"));
                    discovered.push(build_catalog_command(
                        cancel_path,
                        Vec::new(),
                        &ch,
                        &cf,
                        Some("Cancel a GPU queue request"),
                    ));
                }

                let fb = parsed.subcommands.get(&sub).map(String::as_str);
                let sub_aliases: Vec<String> = alias_map
                    .get(&root)
                    .map(|list| list.iter().map(|a| format!("{a} {sub}")).collect())
                    .unwrap_or_default();
                discovered.push(build_catalog_command(
                    sub_path,
                    sub_aliases,
                    &sub_help,
                    &sub_flags,
                    fb,
                ));
            }
        } else {
            let flags = run_complete(&r_path, "-").await;
            let aliases = alias_map.get(&root).cloned().unwrap_or_default();
            let fb = root_descs.get(&root).map(String::as_str);
            discovered.push(build_catalog_command(
                r_path, aliases, &help_txt, &flags, fb,
            ));
        }
    }

    let mut all = builtin_commands();
    all.extend(discovered);
    Ok(CachedCatalog {
        cli_version,
        commands: all,
    })
}
