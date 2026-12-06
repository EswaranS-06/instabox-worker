use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc::UnboundedSender;
use zeroize::Zeroizing;

use crate::redact::redact_with_extra;

#[derive(Debug, Clone)]
pub enum RunnerEvent {
    OutputLine(String),
    Finished {
        command_label: String,
        exit_code: i32,
        duration_ms: u64,
    },
}

#[derive(Debug, Clone)]
pub struct PlanUsage {
    pub machines_used: i64,
    pub machines_limit: Option<i64>,
    pub snapshots_used: i64,
    pub snapshots_limit: Option<i64>,
    pub raw_summary: String,
}

impl PlanUsage {
    pub fn format_top_bar(&self) -> String {
        let m_lim = self
            .machines_limit
            .map(|v| {
                if v == 0 {
                    "∞".to_string()
                } else {
                    v.to_string()
                }
            })
            .unwrap_or_else(|| "?".to_string());
        let s_lim = self
            .snapshots_limit
            .map(|v| {
                if v == 0 {
                    "∞".to_string()
                } else {
                    v.to_string()
                }
            })
            .unwrap_or_else(|| "?".to_string());
        format!(
            "machines {}/{}, snapshots {}/{}",
            self.machines_used, m_lim, self.snapshots_used, s_lim
        )
    }
}

/// Build an `instabox` command with isolated env vars (`INSTABOX_API_KEY` only in env, `HOME` intact).
pub fn build_instabox_command(
    args: &[String],
    api_key: Option<&str>,
    quiet_discovery: bool,
) -> Command {
    let mut cmd = Command::new("instabox");
    if quiet_discovery {
        cmd.arg("--quiet");
    }
    cmd.args(args)
        .env("INSTABOX_NO_TELEMETRY", "1")
        .env("INSTABOX_NO_UPDATE_CHECK", "1");

    if quiet_discovery {
        cmd.env("INSTABOX_QUIET", "1");
    }
    if let Some(key) = api_key {
        cmd.env("INSTABOX_API_KEY", key);
    } else {
        cmd.env_remove("INSTABOX_API_KEY");
    }
    cmd
}

/// Verify an API key using `instabox whoami --json`.
pub async fn verify_key_via_cli(api_key: &str) -> Result<Value> {
    let args = vec!["whoami".to_string(), "--json".to_string()];
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        build_instabox_command(&args, Some(api_key), true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("Key verification timed out"))??;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let msg = extract_cli_error(&stdout, &stderr, &[api_key]);
        return Err(anyhow!(msg));
    }
    let val: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
    Ok(val)
}

/// Fetch `instabox ls --json` machine list (background discovery, quiet).
pub async fn fetch_machines_json(api_key: &str) -> Result<Vec<Value>> {
    let args = vec!["ls".to_string(), "--json".to_string()];
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        build_instabox_command(&args, Some(api_key), true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("instabox ls timed out"))??;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(anyhow!(extract_cli_error(&stdout, &stderr, &[api_key])));
    }
    let val: Value = serde_json::from_str(&stdout)?;
    Ok(extract_array(&val, &["machines", "sandboxes"]))
}

/// Fetch `instabox snapshot ls --json` snapshot list (background discovery, quiet).
pub async fn fetch_snapshots_json(api_key: &str) -> Result<Vec<Value>> {
    let args = vec![
        "snapshot".to_string(),
        "ls".to_string(),
        "--json".to_string(),
    ];
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        build_instabox_command(&args, Some(api_key), true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("instabox snapshot ls timed out"))??;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(anyhow!(extract_cli_error(&stdout, &stderr, &[api_key])));
    }
    let val: Value = serde_json::from_str(&stdout)?;
    Ok(extract_array(&val, &["snapshots", "images"]))
}

/// Fetch `instabox usage --json` plan usage.
pub async fn fetch_usage_json(api_key: &str) -> Result<PlanUsage> {
    let args = vec!["usage".to_string(), "--json".to_string()];
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        build_instabox_command(&args, Some(api_key), true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("instabox usage timed out"))??;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(anyhow!(extract_cli_error(&stdout, &stderr, &[api_key])));
    }
    let val: Value = serde_json::from_str(&stdout)?;
    Ok(parse_plan_usage(&val))
}

/// Fetch `instabox webhooks ls --json` (background discovery, quiet).
pub async fn fetch_webhooks_json(api_key: &str) -> Result<Vec<Value>> {
    let args = vec![
        "webhooks".to_string(),
        "ls".to_string(),
        "--json".to_string(),
    ];
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        build_instabox_command(&args, Some(api_key), true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("instabox webhooks ls timed out"))??;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(anyhow!(extract_cli_error(&stdout, &stderr, &[api_key])));
    }
    let val: Value = serde_json::from_str(&stdout)?;
    Ok(extract_array(&val, &["webhooks", "endpoints"]))
}

/// Fetch `instabox templates --json` (background discovery, quiet).
pub async fn fetch_templates_json(api_key: &str) -> Result<Vec<Value>> {
    let args = vec!["templates".to_string(), "--json".to_string()];
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        build_instabox_command(&args, Some(api_key), true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("instabox templates timed out"))??;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(anyhow!(extract_cli_error(&stdout, &stderr, &[api_key])));
    }
    let val: Value = serde_json::from_str(&stdout)?;
    Ok(extract_array(&val, &["templates"]))
}

/// Fetch `instabox secrets ls --json` (background discovery, quiet).
pub async fn fetch_secrets_json(api_key: &str) -> Result<Vec<Value>> {
    let args = vec![
        "secrets".to_string(),
        "ls".to_string(),
        "--json".to_string(),
    ];
    let out = tokio::time::timeout(
        Duration::from_secs(12),
        build_instabox_command(&args, Some(api_key), true)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .map_err(|_| anyhow!("instabox secrets ls timed out"))??;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err(anyhow!(extract_cli_error(&stdout, &stderr, &[api_key])));
    }
    let val: Value = serde_json::from_str(&stdout)?;
    Ok(extract_array(&val, &["secrets"]))
}

pub fn parse_plan_usage(val: &Value) -> PlanUsage {
    let machines_used = val.get("machines").and_then(Value::as_i64).unwrap_or(0);
    let snapshots_used = val.get("snapshots").and_then(Value::as_i64).unwrap_or(0);
    let limits = val.get("limits");
    let unlimited: Vec<&str> = limits
        .and_then(|l| l.get("unlimited"))
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let max_m = limits
        .and_then(|l| l.get("maxMachines"))
        .and_then(Value::as_i64);
    let max_s = limits
        .and_then(|l| l.get("maxSnapshots").or_else(|| l.get("maxImages")))
        .and_then(Value::as_i64);

    let machines_limit = max_m.map(|v| {
        if v == 0 && unlimited.contains(&"maxMachines") {
            0
        } else {
            v
        }
    });
    let snapshots_limit = max_s.map(|v| {
        if v == 0 && unlimited.contains(&"maxSnapshots") {
            0
        } else {
            v
        }
    });

    let mut u = PlanUsage {
        machines_used,
        machines_limit,
        snapshots_used,
        snapshots_limit,
        raw_summary: String::new(),
    };
    u.raw_summary = u.format_top_bar();
    u
}

fn extract_array(val: &Value, keys: &[&str]) -> Vec<Value> {
    if let Some(arr) = val.as_array() {
        return arr.clone();
    }
    for k in keys {
        if let Some(arr) = val.get(k).and_then(Value::as_array) {
            return arr.clone();
        }
    }
    Vec::new()
}

pub fn extract_cli_error(stdout: &str, stderr: &str, secrets: &[&str]) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(stdout.trim()) {
        if let Some(err) = val.get("error") {
            let code = err.get("code").and_then(Value::as_str).unwrap_or("error");
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("command failed");
            return redact_with_extra(&format!("{code}: {msg}"), secrets);
        }
    }
    let combined = if !stderr.trim().is_empty() {
        stderr.trim()
    } else if !stdout.trim().is_empty() {
        stdout.trim()
    } else {
        "Command failed"
    };
    redact_with_extra(combined, secrets)
}

/// Stream a non-interactive `instabox` command with Ctrl+C cancellation (SIGINT -> SIGKILL after 2s).
pub async fn run_streaming_command(
    args: Vec<String>,
    api_key: Option<Zeroizing<String>>,
    table_kind: Option<TableRenderKind>,
    tx: UnboundedSender<RunnerEvent>,
    mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
) {
    let started = Instant::now();
    let cmd_label = format!("instabox {}", args.join(" "));
    let key_ref = api_key.as_deref().map(String::as_str);
    let extra_secrets: Vec<&str> = key_ref.into_iter().collect();

    let mut cmd = build_instabox_command(&args, key_ref, false);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            let _ = tx.send(RunnerEvent::OutputLine(redact_with_extra(
                &format!("Failed to start instabox: {err}"),
                &extra_secrets,
            )));
            let _ = tx.send(RunnerEvent::Finished {
                command_label: cmd_label,
                exit_code: 1,
                duration_ms: started.elapsed().as_millis() as u64,
            });
            return;
        }
    };

    let pid = child.id();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let collect_json = table_kind.is_some();
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel::<(bool, String)>();

    if let Some(so) = stdout {
        let ltx = line_tx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(so).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = ltx.send((false, line));
            }
        });
    }
    if let Some(se) = stderr {
        let ltx = line_tx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(se).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = ltx.send((true, line));
            }
        });
    }
    drop(line_tx);

    let mut json_buf = String::new();
    let mut stderr_lines: Vec<String> = Vec::new();
    let mut cancelled = false;
    let mut stream_closed = false;
    let mut exit_code: Option<i32> = None;

    loop {
        tokio::select! {
            _ = &mut cancel_rx, if !cancelled => {
                cancelled = true;
                let _ = tx.send(RunnerEvent::OutputLine("^C sending SIGINT...".to_string()));
                if let Some(p) = pid {
                    unsafe {
                        libc::kill(p as i32, libc::SIGINT);
                    }
                    let tx_kill = tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        unsafe {
                            if libc::kill(p as i32, 0) == 0 {
                                let _ = tx_kill.send(RunnerEvent::OutputLine("Escalating to SIGKILL...".to_string()));
                                libc::kill(p as i32, libc::SIGKILL);
                            }
                        }
                    });
                }
            }
            maybe_line = line_rx.recv(), if !stream_closed => {
                match maybe_line {
                    Some((is_err, raw_line)) => {
                        let clean = redact_with_extra(&raw_line, &extra_secrets);
                        if collect_json && !is_err {
                            json_buf.push_str(&clean);
                            json_buf.push('\n');
                        } else if is_err {
                            stderr_lines.push(clean.clone());
                            let _ = tx.send(RunnerEvent::OutputLine(format!("[stderr] {clean}")));
                        } else {
                            let _ = tx.send(RunnerEvent::OutputLine(clean));
                        }
                    }
                    None => {
                        stream_closed = true;
                    }
                }
            }
            status = child.wait(), if exit_code.is_none() => {
                exit_code = Some(status.ok().and_then(|s| s.code()).unwrap_or(1));
            }
        }
        if stream_closed && exit_code.is_some() {
            break;
        }
    }

    if let Some(kind) = table_kind {
        let trimmed = json_buf.trim();
        if !trimmed.is_empty() {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                for row in render_json_table(kind, &val) {
                    let _ = tx.send(RunnerEvent::OutputLine(redact_with_extra(
                        &row,
                        &extra_secrets,
                    )));
                }
            } else {
                for line in trimmed.lines() {
                    let _ = tx.send(RunnerEvent::OutputLine(line.to_string()));
                }
            }
        }
    }

    let _ = tx.send(RunnerEvent::Finished {
        command_label: cmd_label,
        exit_code: exit_code.unwrap_or(1),
        duration_ms: started.elapsed().as_millis() as u64,
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableRenderKind {
    MachinesLs,
    Usage,
    Whoami,
    SnapshotsLs,
    WebhooksLs,
}

pub fn table_kind_for_path(path: &[String]) -> Option<TableRenderKind> {
    match path {
        [a] if a == "ls" || a == "list" => Some(TableRenderKind::MachinesLs),
        [a] if a == "usage" => Some(TableRenderKind::Usage),
        [a] if a == "whoami" => Some(TableRenderKind::Whoami),
        [a, b]
            if matches!(a.as_str(), "snapshot" | "snapshots" | "image" | "images") && b == "ls" =>
        {
            Some(TableRenderKind::SnapshotsLs)
        }
        [a, b] if matches!(a.as_str(), "webhooks" | "webhook") && b == "ls" => {
            Some(TableRenderKind::WebhooksLs)
        }
        _ => None,
    }
}

fn str_field(obj: &Value, key: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => "-".to_string(),
    }
}

pub fn format_table(headers: &[&str], rows: &[Vec<String>]) -> Vec<String> {
    if rows.is_empty() {
        return vec!["(none)".to_string()];
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, cell) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let w = widths.get(i).copied().unwrap_or(10);
                format!("{c:<w$}")
            })
            .collect::<Vec<_>>()
            .join("  ")
    };
    let mut out = Vec::new();
    let hdr_cells: Vec<String> = headers.iter().map(|s| (*s).to_string()).collect();
    out.push(fmt_row(&hdr_cells));
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    out.push(fmt_row(&sep));
    for r in rows {
        out.push(fmt_row(r));
    }
    out
}

pub fn render_json_table(kind: TableRenderKind, val: &Value) -> Vec<String> {
    if let Some(err) = val.get("error") {
        let code = err.get("code").and_then(Value::as_str).unwrap_or("error");
        let msg = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("failed");
        return vec![format!("Error [{code}]: {msg}")];
    }
    match kind {
        TableRenderKind::MachinesLs => {
            let items = extract_array(val, &["machines", "sandboxes"]);
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|m| {
                    let vcpus = str_field(m, "vcpus");
                    let mem = str_field(m, "memMiB");
                    vec![
                        str_field(m, "name"),
                        str_field(m, "id"),
                        str_field(m, "state"),
                        format!("{vcpus}c/{mem}MiB"),
                        str_field(m, "runStartedAt"),
                    ]
                })
                .collect();
            format_table(&["NAME", "ID", "STATE", "SIZE", "RUN STARTED"], &rows)
        }
        TableRenderKind::Usage => {
            let u = parse_plan_usage(val);
            let alloc = str_field(val, "allocatedDiskGiB");
            let max_gib = val
                .get("limits")
                .map(|l| str_field(l, "maxStoredGiB"))
                .unwrap_or_else(|| "-".to_string());
            let org_name = val
                .get("org")
                .map(|o| str_field(o, "name"))
                .unwrap_or_else(|| "-".to_string());
            let tier = val
                .get("org")
                .map(|o| str_field(o, "tier"))
                .unwrap_or_else(|| "-".to_string());
            let rows = vec![vec![
                org_name,
                tier,
                u.format_top_bar(),
                format!("{alloc}/{max_gib} GiB"),
            ]];
            format_table(&["ORG", "TIER", "USAGE", "STORAGE"], &rows)
        }
        TableRenderKind::Whoami => {
            let org_id = val
                .get("org")
                .map(|o| str_field(o, "id"))
                .unwrap_or_else(|| str_field(val, "orgId"));
            let org_name = val
                .get("org")
                .map(|o| str_field(o, "name"))
                .unwrap_or_else(|| "-".to_string());
            let tier = val
                .get("org")
                .map(|o| str_field(o, "tier"))
                .unwrap_or_else(|| "-".to_string());
            let rows = vec![vec![
                str_field(val, "login"),
                str_field(val, "userId"),
                org_name,
                org_id,
                tier,
            ]];
            format_table(&["LOGIN", "USER ID", "ORG", "ORG ID", "TIER"], &rows)
        }
        TableRenderKind::SnapshotsLs => {
            let items = extract_array(val, &["snapshots", "images"]);
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|s| {
                    vec![
                        str_field(s, "name"),
                        str_field(s, "id"),
                        str_field(s, "status"),
                        str_field(s, "createdAt"),
                    ]
                })
                .collect();
            format_table(&["NAME", "ID", "STATUS", "CREATED"], &rows)
        }
        TableRenderKind::WebhooksLs => {
            let items = extract_array(val, &["webhooks", "endpoints"]);
            let rows: Vec<Vec<String>> = items
                .iter()
                .map(|w| {
                    let events = w
                        .get("events")
                        .and_then(Value::as_array)
                        .map(|a| {
                            if a.is_empty() {
                                "all".to_string()
                            } else {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join(",")
                            }
                        })
                        .unwrap_or_else(|| "all".to_string());
                    vec![
                        str_field(w, "id"),
                        str_field(w, "url"),
                        str_field(w, "enabled"),
                        events,
                    ]
                })
                .collect();
            format_table(&["ID", "URL", "ENABLED", "EVENTS"], &rows)
        }
    }
}
