use std::io::{self, Write};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use anyhow::Result;
use crossterm::event::{Event, EventStream};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use futures::StreamExt;
use ibx::app::{AppEvent, AppState};
use ibx::import::run_bulk_import;
use ibx::orgs::{build_http_client, DEFAULT_API_BASE};
use ibx::platform::std_command;
use ibx::ui;
use ibx::vault::{default_vault_dir, Vault};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use zeroize::Zeroizing;

const VERSION: &str = env!("IBX_EFFECTIVE_VERSION");

fn run_doctor() -> i32 {
    let mut ok = true;
    println!("ibx: {VERSION}");

    let cli_out = std_command("instabox")
        .args(["--quiet", "--version"])
        .env("INSTABOX_NO_TELEMETRY", "1")
        .env("INSTABOX_NO_UPDATE_CHECK", "1")
        .stdin(Stdio::null())
        .output();
    match cli_out {
        Ok(o) if o.status.success() => {
            let v = String::from_utf8_lossy(&o.stdout).trim().to_string();
            println!("instabox CLI: {v} (ok)");
        }
        Ok(o) => {
            println!("instabox CLI: FAIL (exit {:?})", o.status.code());
            ok = false;
        }
        Err(e) => {
            println!("instabox CLI: FAIL ({e})");
            ok = false;
        }
    }

    let dir = default_vault_dir();
    if dir.exists() {
        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&dir)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            let dir_ok = mode == 0o700;
            println!(
                "vault dir ({}): mode {mode:#o} ({})",
                dir.display(),
                if dir_ok { "ok" } else { "WARN: expected 0o700" }
            );
            if !dir_ok {
                ok = false;
            }
        }
        #[cfg(not(unix))]
        {
            println!("vault dir ({}): exists (ok)", dir.display());
        }
    } else {
        println!("vault dir ({}): not initialized yet", dir.display());
    }

    for fname in ["vault.json", "master.key", "catalog.json", "history.json"] {
        let p = dir.join(fname);
        if p.exists() {
            #[cfg(unix)]
            {
                let mode = std::fs::metadata(&p)
                    .map(|m| m.permissions().mode() & 0o777)
                    .unwrap_or(0);
                let f_ok = mode == 0o600;
                println!(
                    "{fname}: mode {mode:#o} ({})",
                    if f_ok { "ok" } else { "FAIL: expected 0o600" }
                );
                if !f_ok {
                    ok = false;
                }
            }
            #[cfg(not(unix))]
            {
                println!("{fname}: exists (ok)");
            }
        }
    }

    let mut v = Vault::new(dir.clone());
    if v.vault_path().exists() {
        match v.load().and_then(|_| v.list()) {
            Ok(accs) => println!("vault: readable ({} account(s))", accs.len()),
            Err(e) => {
                println!("vault: FAIL ({e})");
                ok = false;
            }
        }
    }

    if ok {
        0
    } else {
        1
    }
}

fn run_interactive_passthrough(
    args: &[String],
    api_key: Option<&Zeroizing<String>>,
) -> Result<(i32, u64)> {
    let started = Instant::now();
    let mut cmd = std_command("instabox");
    cmd.args(args)
        .env("INSTABOX_NO_TELEMETRY", "1")
        .env("INSTABOX_NO_UPDATE_CHECK", "1");
    if let Some(k) = api_key {
        cmd.env("INSTABOX_API_KEY", k.as_str());
    }
    let status = cmd.status()?;
    let code = status.code().unwrap_or(1);
    Ok((code, started.elapsed().as_millis() as u64))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = args.first() {
        match first.as_str() {
            "--version" | "-V" => {
                println!("ibx {VERSION}");
                return Ok(());
            }
            "doctor" => {
                std::process::exit(run_doctor());
            }
            "account" if args.get(1).map(String::as_str) == Some("import") => {
                let mut file_path: Option<String> = None;
                let mut replace = false;
                let mut dry_run = false;
                for arg in args.iter().skip(2) {
                    match arg.as_str() {
                        "--replace" => replace = true,
                        "--dry-run" => dry_run = true,
                        _ if arg.starts_with('-') => {
                            eprintln!("Unknown flag: {arg}");
                            eprintln!(
                                "Usage: ibx account import <file.json> [--replace] [--dry-run]"
                            );
                            std::process::exit(2);
                        }
                        _ if file_path.is_none() => file_path = Some(arg.clone()),
                        _ => {
                            eprintln!("Unexpected argument: {arg}");
                            std::process::exit(2);
                        }
                    }
                }
                let Some(path) = file_path else {
                    eprintln!("Usage: ibx account import <file.json> [--replace] [--dry-run]");
                    std::process::exit(2);
                };
                let mut vault = Vault::new(default_vault_dir());
                let client = build_http_client()?;
                let report = run_bulk_import(
                    &mut vault,
                    &PathBuf::from(path),
                    DEFAULT_API_BASE,
                    &client,
                    10,
                    replace,
                    dry_run,
                )
                .await?;
                for line in report.format_lines() {
                    println!("{line}");
                }
                let (_, _, _, failed) = report.counts();
                if failed > 0 {
                    std::process::exit(1);
                }
                return Ok(());
            }
            _ => {}
        }
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut state = AppState::new(default_vault_dir());
    // Paint immediately before spawning async discovery/network workers.
    terminal.draw(|f| ui::render(f, &mut state))?;
    state.spawn_startup_tasks();

    let res = run_event_loop(&mut terminal, &mut state).await;

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

async fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    state: &mut AppState,
) -> Result<()> {
    let mut reader = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));

    while !state.should_quit {
        tokio::select! {
            maybe_ev = reader.next() => {
                if let Some(Ok(Event::Key(key))) = maybe_ev {
                    state.handle_key(key);
                }
            }
            Some(app_ev) = state.rx.recv() => {
                if let Some(action) = state.handle_app_event(app_ev) {
                    match action {
                        AppEvent::Quit => break,
                        AppEvent::Osc52Copy(seq) => {
                            let _ = io::stdout().write_all(seq.as_bytes());
                            let _ = io::stdout().flush();
                        }
                        AppEvent::RunInteractive { args, api_key, cmd_label } => {
                            let _ = disable_raw_mode();
                            let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
                            let _ = terminal.show_cursor();

                            let res = run_interactive_passthrough(&args, api_key.as_ref());

                            let _ = enable_raw_mode();
                            let _ = execute!(terminal.backend_mut(), EnterAlternateScreen);
                            let _ = terminal.clear();

                            match res {
                                Ok((code, ms)) => {
                                    state.last_command_summary = format!("{cmd_label} [exit {code}, {ms}ms]");
                                    state.push_output(&format!("-- interactive exit {code} ({ms}ms) --"));
                                }
                                Err(e) => {
                                    state.push_output(&format!("Interactive error: {e}"));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ = tick.tick() => {}
        }
        terminal.draw(|f| ui::render(f, state))?;
    }
    Ok(())
}
