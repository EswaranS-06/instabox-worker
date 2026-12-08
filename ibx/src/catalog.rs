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

pub const CATALOG_SCHEMA_VERSION: u32 = 2;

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
    Webhook,
    Org,
    Template,
    Secret,
    Key,
    Port,
    Path,
    Duration,
    Number,
    KeyValue,
    Enum(Vec<String>),
    Text(String),
}

impl ArgKind {
    pub fn label(&self) -> String {
        match self {
            Self::Machine => "machine".to_string(),
            Self::Snapshot => "snapshot".to_string(),
            Self::Webhook => "webhook".to_string(),
            Self::Org => "org".to_string(),
            Self::Template => "template".to_string(),
            Self::Secret => "secret".to_string(),
            Self::Key => "key".to_string(),
            Self::Port => "port".to_string(),
            Self::Path => "path".to_string(),
            Self::Duration => "duration".to_string(),
            Self::Number => "number".to_string(),
            Self::KeyValue => "KEY=VALUE".to_string(),
            Self::Enum(vals) => format!("enum({})", vals.join("|")),
            Self::Text(raw) => {
                if raw.is_empty() {
                    "text".to_string()
                } else {
                    raw.clone()
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgSpec {
    pub name: String,
    pub required: bool,
    pub kind: ArgKind,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub default_value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagSpec {
    pub name: String,
    pub value_hint: String,
    #[serde(default)]
    pub kind: Option<ArgKind>,
    pub description: String,
    #[serde(default)]
    pub default_value: Option<String>,
    pub takes_value: bool,
    #[serde(default)]
    pub enum_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCommand {
    pub id: String,
    pub path: Vec<String>,
    pub aliases: Vec<String>,
    #[serde(default)]
    pub synopsis: String,
    pub description: String,
    #[serde(default)]
    pub examples: Vec<String>,
    #[serde(default)]
    pub raw_help: String,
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
    #[serde(default)]
    pub schema_version: u32,
    pub cli_version: String,
    pub commands: Vec<CatalogCommand>,
}

pub fn catalog_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("catalog.json")
}

pub fn load_cached_catalog(vault_dir: &Path) -> Option<CachedCatalog> {
    let path = catalog_path(vault_dir);
    let raw = fs::read_to_string(path).ok()?;
    let parsed: CachedCatalog = serde_json::from_str(&raw).ok()?;
    if parsed.schema_version < CATALOG_SCHEMA_VERSION {
        return None;
    }
    Some(parsed)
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

type BuiltinSpec = (
    &'static str,
    &'static str,
    CommandCategory,
    &'static str,
    &'static str,
    &'static [&'static str],
);

/// Built-in non-InstaBox commands (Accounts + App).
pub fn builtin_commands() -> Vec<CatalogCommand> {
    let items: &[BuiltinSpec] = &[
        (
            "account add",
            "account add",
            CommandCategory::Accounts,
            "Add account, verify key, fetch org_id & usage, print Worker add cmd",
            "",
            &["add-account", "add"],
        ),
        (
            "account onboard",
            "account onboard",
            CommandCategory::Accounts,
            "Guided NEW account setup: add, webhook create, Worker D1 sync, /health wait & test",
            "",
            &["onboard"],
        ),
        (
            "sync-to-worker",
            "sync-to-worker",
            CommandCategory::Accounts,
            "Push active account (reusing vault org_id, keeping WHSEC) to Worker D1",
            "",
            &["worker-sync", "account sync"],
        ),
        (
            "worker-health",
            "worker-health",
            CommandCategory::App,
            "Check Worker /health status, missing secrets, and D1 account count",
            "",
            &["health"],
        ),
        (
            "account rotate",
            "account rotate",
            CommandCategory::Accounts,
            "Verify new key, check org_id match, and replace old key",
            "",
            &["rotate-key", "rotate"],
        ),
        (
            "account remove",
            "account remove",
            CommandCategory::Accounts,
            "Remove an account (requires typing exact name)",
            "",
            &["remove-account"],
        ),
        (
            "account org",
            "account org",
            CommandCategory::Accounts,
            "Show/copy stored org_id and refresh from /v1/orgs on demand",
            "",
            &["org-id"],
        ),
        (
            "account list",
            "account list",
            CommandCategory::Accounts,
            "Table of accounts: name, masked key, org_id, plan usage, last verified",
            "",
            &["list-accounts", "accounts"],
        ),
        (
            "account switch",
            "account switch",
            CommandCategory::Accounts,
            "Open account switcher dropdown",
            "Ctrl+A / F2",
            &["switch-account", "switch", "acct"],
        ),
        (
            "account test",
            "account test",
            CommandCategory::Accounts,
            "Verify active account key via instabox whoami --json",
            "",
            &["test-key", "ping"],
        ),
        (
            "refresh",
            "refresh",
            CommandCategory::App,
            "Refresh machines, snapshots, and plan usage",
            "Ctrl+R",
            &["reload"],
        ),
        (
            "refresh-catalog",
            "refresh-catalog",
            CommandCategory::App,
            "Re-discover commands and flags from instabox CLI",
            "",
            &["discover"],
        ),
        (
            "help",
            "help",
            CommandCategory::App,
            "Show command --help side panel / keybindings",
            "F1 / ?",
            &[],
        ),
        (
            "quit",
            "quit",
            CommandCategory::App,
            "Exit ibx",
            "Ctrl+Q",
            &["exit"],
        ),
    ];

    items
        .iter()
        .map(|(name, syn, cat, desc, kb, aliases)| CatalogCommand {
            id: (*name).to_string(),
            path: name.split_whitespace().map(ToString::to_string).collect(),
            aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
            synopsis: (*syn).to_string(),
            description: (*desc).to_string(),
            examples: Vec::new(),
            raw_help: String::new(),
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
        _ => false,
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParsedHelp {
    pub usage_line: String,
    pub summary: String,
    pub subcommands: BTreeMap<String, (String, String)>, // sub -> (synopsis_line, desc)
    pub flags: Vec<FlagSpec>,
    pub args: Vec<ArgSpec>,
    pub examples: Vec<String>,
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
    RE.get_or_init(|| Regex::new(r"^  ([a-z][a-z0-9-]*(?:\s+.*?)?)\s{2,}(.+)$").expect("sub re"))
}

fn pipe_enum_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([a-z0-9_-]+(?:\|[a-z0-9_-]+)+)\b").expect("enum re"))
}

fn default_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\(default:?\s*([^)]+)\)").expect("default re"))
}

pub fn classify_slot(token: &str, hint_text: &str, path: &[String]) -> ArgKind {
    let raw = token
        .trim_matches(|c| c == '<' || c == '>' || c == '[' || c == ']')
        .trim();
    let lower = raw.to_lowercase();
    let desc_lower = hint_text.to_lowercase();
    let group = path.first().map(String::as_str).unwrap_or("");
    let sub = path.get(1).map(String::as_str).unwrap_or("");

    if lower.contains('|') {
        let choices: Vec<String> = raw
            .split('|')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !choices.is_empty() {
            return ArgKind::Enum(choices);
        }
    }

    let is_generic = matches!(
        lower.as_str(),
        "string" | "strings" | "stringarray" | "value"
    );

    if lower.contains("k=v")
        || lower.contains("key=value")
        || lower.contains("var=secret")
        || (is_generic
            && (desc_lower.contains("k=v")
                || desc_lower.contains("key=value")
                || desc_lower.contains("var=secret")))
    {
        return ArgKind::KeyValue;
    }
    if lower == "port" || (lower == "n" && desc_lower.contains("port")) || lower == "<port>" {
        return ArgKind::Port;
    }
    if lower.contains("duration")
        || lower.contains("ttl")
        || lower.contains("timeout")
        || (lower == "d"
            && (desc_lower.contains("duration")
                || desc_lower.contains("timeout")
                || desc_lower.contains("idle")
                || desc_lower.contains("delete")))
        || (is_generic && (desc_lower.contains("duration") || desc_lower.contains("ttl")))
    {
        return ArgKind::Duration;
    }
    if lower == "int"
        || lower == "seconds"
        || lower == "minutes"
        || lower == "<minutes>"
        || lower == "<usd>"
        || (lower == "n"
            && (desc_lower.contains("how many")
                || desc_lower.contains("limit")
                || desc_lower.contains("vcpu")
                || desc_lower.contains("memory")
                || desc_lower.contains("disk")
                || desc_lower.contains("count")))
    {
        return ArgKind::Number;
    }
    if lower.contains("path")
        || lower.contains("file")
        || lower == "dir"
        || lower == "local"
        || lower == "remote"
        || lower == "src"
        || lower == "dst"
        || (is_generic
            && (desc_lower.starts_with("--cwd ")
                || desc_lower.starts_with("--file ")
                || desc_lower.starts_with("--setup-file ")
                || desc_lower.contains("file path")))
    {
        return ArgKind::Path;
    }
    if lower.contains("snapshot")
        || (group == "snapshot" && sub != "save" && lower.contains("id-or-name"))
        || (is_generic && desc_lower.starts_with("--snapshot "))
    {
        return ArgKind::Snapshot;
    }
    if (group == "webhooks" && (lower == "id" || lower == "webhook" || lower == "wh"))
        || (is_generic && desc_lower.starts_with("--webhook "))
    {
        return ArgKind::Webhook;
    }
    if lower == "ws"
        || lower == "org"
        || lower.contains("workspace")
        || (is_generic && (desc_lower.starts_with("--org ") || desc_lower.starts_with("--ws ")))
    {
        return ArgKind::Org;
    }
    if lower.contains("template")
        || (group == "templates" && lower == "t")
        || (is_generic && desc_lower.starts_with("--template "))
    {
        return ArgKind::Template;
    }
    if (group == "secrets" && (lower == "name" || lower == "secrets"))
        || lower.contains("secret")
        || (is_generic
            && (desc_lower.starts_with("--secret") || desc_lower.contains("secret name")))
    {
        return ArgKind::Secret;
    }
    if group == "keys" && (lower.contains("key-id") || lower == "id") {
        return ArgKind::Key;
    }
    if lower.contains("sandbox") || lower.contains("machine") || lower.contains("id-or-name") {
        return ArgKind::Machine;
    }
    if desc_lower.contains("port") && lower == "n" {
        return ArgKind::Port;
    }
    ArgKind::Text(raw.to_string())
}

fn slot_description(token: &str, kind: &ArgKind, path: &[String], cmd_summary: &str) -> String {
    let group = path.first().map(String::as_str).unwrap_or("");
    let sub = path.get(1).map(String::as_str).unwrap_or("");
    let clean = token.trim_matches(|c| c == '<' || c == '>' || c == '[' || c == ']');
    match kind {
        ArgKind::Machine => "sandbox ID or name (pick one below)".to_string(),
        ArgKind::Snapshot => "snapshot ID or name (pick one below)".to_string(),
        ArgKind::Webhook => {
            if sub == "deliveries" {
                "webhook endpoint ID (wh_...) whose deliveries to list".to_string()
            } else {
                "webhook endpoint ID (wh_...)".to_string()
            }
        }
        ArgKind::Org => "workspace/org ID or name".to_string(),
        ArgKind::Template => "sandbox template ID".to_string(),
        ArgKind::Secret => "org Secret name".to_string(),
        ArgKind::Key => "API key ID".to_string(),
        ArgKind::Port => "TCP/HTTP port number (1-65535)".to_string(),
        ArgKind::Path => {
            if group == "cp" {
                "local path or SANDBOX:PATH".to_string()
            } else {
                "local or sandbox filesystem path".to_string()
            }
        }
        ArgKind::Duration => "duration such as 30s, 10m, 1h".to_string(),
        ArgKind::Number => "integer number".to_string(),
        ArgKind::KeyValue => "KEY=VALUE pair".to_string(),
        ArgKind::Enum(vals) => format!("one of: {}", vals.join(", ")),
        ArgKind::Text(_) => {
            if group == "webhooks" && clean == "URL" {
                "public HTTPS webhook URL".to_string()
            } else if clean.contains("cmd") {
                "command to execute (after --)".to_string()
            } else if !cmd_summary.is_empty() {
                format!("{clean} ({cmd_summary})")
            } else {
                clean.to_string()
            }
        }
    }
}

pub fn parse_args_from_usage(
    usage_line: &str,
    path: &[String],
    full_text: &str,
    cmd_summary: &str,
) -> Vec<ArgSpec> {
    parse_args_from_usage_with_strip(usage_line, path, path, full_text, cmd_summary)
}

pub fn parse_args_from_usage_with_strip(
    usage_line: &str,
    strip_path: &[String],
    classify_path: &[String],
    full_text: &str,
    cmd_summary: &str,
) -> Vec<ArgSpec> {
    let stripped = usage_line
        .trim()
        .trim_start_matches("Usage:")
        .trim_start_matches("usage:")
        .trim();

    let mut tokens: Vec<&str> = stripped.split_whitespace().collect();
    if tokens.first() == Some(&"instabox") {
        tokens.remove(0);
    }
    for seg in strip_path {
        if tokens.first() == Some(&seg.as_str()) {
            tokens.remove(0);
        }
    }

    let mut args = Vec::new();
    let mut i = 0usize;
    let mut after_double_dash = false;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash
            && (tok == "[flags]"
                || tok == "[global"
                || tok == "flags]"
                || tok == "<command>"
                || tok == "[args]")
        {
            i += 1;
            continue;
        }
        if tok.starts_with("[--") {
            while i < tokens.len() && !tokens[i].ends_with(']') {
                i += 1;
            }
            i += 1;
            continue;
        }
        if !after_double_dash && tok.starts_with('-') {
            if i + 1 < tokens.len()
                && !tokens[i + 1].starts_with('-')
                && !tokens[i + 1].starts_with('<')
                && !tokens[i + 1].starts_with('[')
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if tok.starts_with('<') && tok.ends_with('>') {
            let kind = classify_slot(tok, full_text, classify_path);
            let desc = slot_description(tok, &kind, classify_path, cmd_summary);
            args.push(ArgSpec {
                name: tok.to_string(),
                required: true,
                kind,
                description: desc,
                default_value: None,
            });
        } else if tok.starts_with('[') && tok.ends_with(']') {
            let inner = tok.trim_start_matches('[').trim_end_matches(']');
            if !inner.starts_with('-') && !inner.is_empty() && inner != "flags" {
                let kind = classify_slot(inner, full_text, classify_path);
                let desc = slot_description(inner, &kind, classify_path, cmd_summary);
                args.push(ArgSpec {
                    name: tok.to_string(),
                    required: false,
                    kind,
                    description: desc,
                    default_value: None,
                });
            }
        } else if tok
            .chars()
            .all(|c| c.is_ascii_uppercase() || c == '-' || c == '_')
            && tok.len() >= 2
        {
            let kind = classify_slot(tok, full_text, classify_path);
            let desc = slot_description(tok, &kind, classify_path, cmd_summary);
            args.push(ArgSpec {
                name: format!("<{tok}>"),
                required: true,
                kind,
                description: desc,
                default_value: None,
            });
        }
        i += 1;
    }

    args.sort_by_key(|a| !a.required);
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

        if section == "Examples" && !trimmed.is_empty() {
            parsed.examples.push(trimmed.to_string());
            continue;
        }

        if section == "Commands"
            || (path.len() <= 1 && line.starts_with("  ") && section.is_empty())
        {
            if let Some(caps) = subcmd_line_re().captures(line) {
                let raw_left = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
                let desc = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
                let first_tok = raw_left.split_whitespace().next().unwrap_or("");
                if first_tok.starts_with('-') || first_tok.is_empty() {
                    // skip flags
                } else if first_tok.contains('|') {
                    for part in first_tok.split('|') {
                        let p = part.trim();
                        if !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                        {
                            parsed
                                .subcommands
                                .entry(p.to_string())
                                .or_insert_with(|| (raw_left.to_string(), desc.to_string()));
                        }
                    }
                } else {
                    parsed
                        .subcommands
                        .entry(first_tok.to_string())
                        .or_insert_with(|| (raw_left.to_string(), desc.to_string()));
                }
            } else if line.starts_with("  ")
                && !trimmed.starts_with('-')
                && !trimmed.starts_with('[')
                && !trimmed.starts_with('<')
            {
                let first_tok = trimmed.split_whitespace().next().unwrap_or("");
                if !first_tok.is_empty()
                    && first_tok
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c == '-')
                    && !matches!(first_tok, "instabox" | "usage:" | "or")
                    && (trimmed.contains("--")
                        || trimmed.contains('<')
                        || trimmed
                            .split_whitespace()
                            .any(|t| t.chars().all(|c| c.is_ascii_uppercase())))
                {
                    parsed
                        .subcommands
                        .entry(first_tok.to_string())
                        .or_insert_with(|| (trimmed.to_string(), String::new()));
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
                } else if name == "--ai" && desc.contains("anthropic") {
                    enums = vec![
                        "anthropic".into(),
                        "gemini".into(),
                        "openai".into(),
                        "openrouter".into(),
                    ];
                }
                let default_value = default_re()
                    .captures(&desc)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().trim().to_string());
                let kind = if !takes_value {
                    None
                } else if !enums.is_empty() {
                    Some(ArgKind::Enum(enums.clone()))
                } else {
                    Some(classify_slot(&hint, &format!("{name} {desc}"), path))
                };
                if name == "--json" {
                    parsed.supports_json = true;
                }
                if name == "--yes" {
                    parsed.supports_yes = true;
                }
                parsed.flags.push(FlagSpec {
                    name,
                    value_hint: hint,
                    kind,
                    description: desc,
                    default_value,
                    takes_value,
                    enum_values: enums,
                });
            }
        }
    }

    if !parsed.usage_line.is_empty() {
        parsed.args = parse_args_from_usage(&parsed.usage_line, path, text, &parsed.summary);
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

pub fn parse_compact_subcommands(help_text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in help_text.lines() {
        if let Some(caps) = subcmd_line_re().captures(line) {
            let left = caps.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let right = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            let first = left.split_whitespace().next().unwrap_or("");
            if first.starts_with('-') || first.is_empty() {
                continue;
            }
            for item in first.split('|') {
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
    let Ok(Ok(out)) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        build_env_cmd(&arg_refs).output(),
    )
    .await
    else {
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

fn format_synopsis(
    path: &[String],
    args: &[ArgSpec],
    flags: &[FlagSpec],
    supports_json: bool,
) -> String {
    let mut parts = path.to_vec();
    for a in args {
        parts.push(a.name.clone());
    }
    let key_flags: Vec<&str> = flags
        .iter()
        .filter(|f| f.name != "--output" && f.name != "--json")
        .take(2)
        .map(|f| f.name.as_str())
        .collect();
    for kf in key_flags {
        parts.push(format!("[{kf}]"));
    }
    if supports_json {
        parts.push("[--json]".to_string());
    } else if flags.len() > 2 {
        parts.push("[flags]".to_string());
    }
    parts.join(" ")
}

/// Build a `CatalogCommand` from command path, help text, and `__complete` flags.
pub fn build_catalog_command(
    path: Vec<String>,
    aliases: Vec<String>,
    help_text: &str,
    complete_flags: &[String],
    fallback_desc: Option<&str>,
) -> CatalogCommand {
    build_catalog_command_with_parent(
        path,
        aliases,
        help_text,
        None,
        complete_flags,
        fallback_desc,
    )
}

pub fn build_catalog_command_with_parent(
    path: Vec<String>,
    aliases: Vec<String>,
    help_text: &str,
    parent_synopsis: Option<&str>,
    complete_flags: &[String],
    fallback_desc: Option<&str>,
) -> CatalogCommand {
    let parsed = parse_help_text(help_text, &path);
    let mut args = parsed.args.clone();
    if args.is_empty() && path.len() >= 2 {
        if let Some(psyn) = parent_synopsis {
            let parent_args = parse_args_from_usage_with_strip(
                psyn,
                &path[1..],
                &path,
                help_text,
                &parsed.summary,
            );
            if !parent_args.is_empty() {
                args = parent_args;
            }
        }
    }

    let mut flags = parsed.flags;
    let seen_flags: BTreeSet<String> = flags.iter().map(|f| f.name.clone()).collect();
    for cf in complete_flags {
        if cf.starts_with('-') && !seen_flags.contains(cf) {
            flags.push(FlagSpec {
                name: cf.clone(),
                value_hint: String::new(),
                kind: None,
                description: String::new(),
                default_value: None,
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

    let synopsis = format_synopsis(&path, &args, &flags, supports_json);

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
        synopsis,
        description: desc,
        examples: parsed.examples,
        raw_help: help_text.to_string(),
        category: CommandCategory::InstaBoxCli,
        keybinding: String::new(),
        args,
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

    for root in canonical_roots {
        let r_path = vec![root.clone()];
        let (help_txt, sub_complete) = tokio::join!(run_help(&r_path), run_complete(&r_path, ""));
        let parsed = parse_help_text(&help_txt, &r_path);

        let mut sub_names: Vec<String> = Vec::new();
        let mut seen_subs: BTreeSet<String> = BTreeSet::new();
        for s in sub_complete {
            if seen_subs.insert(s.clone()) {
                sub_names.push(s);
            }
        }
        for key in parsed.subcommands.keys() {
            if !key.is_empty() && !key.starts_with('-') && seen_subs.insert(key.clone()) {
                sub_names.push(key.clone());
            }
        }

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

                let parent_entry = parsed.subcommands.get(&sub);
                let parent_syn = parent_entry.map(|(syn, _)| syn.as_str());
                let fb = parent_entry
                    .map(|(_, d)| d.as_str())
                    .filter(|d| !d.is_empty());
                let sub_aliases: Vec<String> = alias_map
                    .get(&root)
                    .map(|list| list.iter().map(|a| format!("{a} {sub}")).collect())
                    .unwrap_or_default();
                discovered.push(build_catalog_command_with_parent(
                    sub_path,
                    sub_aliases,
                    &sub_help,
                    parent_syn,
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
        schema_version: CATALOG_SCHEMA_VERSION,
        cli_version,
        commands: all,
    })
}
