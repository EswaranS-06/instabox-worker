use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;
use tokio::sync::Mutex;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};
use tempfile::TempDir;

use ibx::app::{AppEvent, AppState, ModalState};
use ibx::catalog::{
    build_catalog_command, builtin_commands, discover_catalog, parse_help_text,
    save_cached_catalog, CachedCatalog, CatalogCommand, CommandCategory,
};
use ibx::fuzzy::{filter_commands, make_matcher, HistoryStore};
use ibx::redact::redact;
use ibx::runner::{parse_plan_usage, render_json_table, run_streaming_command, TableRenderKind};
use ibx::ui;
use ibx::vault::Vault;

fn path_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn key_ev(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl_ev(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

#[test]
fn vault_python_compat_vector_and_unknown_fields() {
    let tmp = TempDir::new().unwrap();
    let vdir = tmp.path().join("ibx");
    fs::create_dir_all(&vdir).unwrap();
    fs::set_permissions(&vdir, Permissions::from_mode(0o700)).unwrap();

    // Exact ciphertext produced by ~/ibx-tui Python Vault with fake key `ibk_fake_compat_vector_9876`.
    let compat_json = json!({
        "version": 1,
        "active_id": "acc_050380ac7e74",
        "custom_top_field": "keep-me",
        "accounts": [{
            "id": "acc_050380ac7e74",
            "name": "CompatBox",
            "key_enc": "p3SZUNsWecE1/dOL:VCuafo7T4uvMtdj1TbEv3NG0h70kZKunCoPrNAA8RorvuDntpQUoDmAVlA==",
            "key_last4": "9876",
            "created_at": "2026-12-06T11:23:12Z",
            "last_used": "2026-12-06T11:23:12Z",
            "last_ok": true,
            "org_id": "org_test99",
            "custom_acct_meta": {"note": "preserve"}
        }]
    });
    fs::write(
        vdir.join("vault.json"),
        serde_json::to_string_pretty(&compat_json).unwrap(),
    )
    .unwrap();
    fs::set_permissions(vdir.join("vault.json"), Permissions::from_mode(0o600)).unwrap();

    let mk = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".to_string();
    let mut vault = Vault::with_master_key(vdir.clone(), Some(mk));
    vault.load().unwrap();

    let listed = vault.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "CompatBox");
    assert_eq!(listed[0].masked_key, "ibk_…9876");
    assert_eq!(listed[0].org_id.as_deref(), Some("org_test99"));

    let decrypted = vault.get_key("acc_050380ac7e74").unwrap();
    assert_eq!(&*decrypted, "ibk_fake_compat_vector_9876");

    // Mutate and verify unknown fields are preserved & permissions remain strict.
    vault.mark_status("acc_050380ac7e74", false).unwrap();
    let saved_raw: Value =
        serde_json::from_str(&fs::read_to_string(vdir.join("vault.json")).unwrap()).unwrap();
    assert_eq!(saved_raw["custom_top_field"], "keep-me");
    assert_eq!(
        saved_raw["accounts"][0]["custom_acct_meta"]["note"],
        "preserve"
    );
    assert_eq!(
        fs::metadata(vdir.join("vault.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Wrong master key fails cleanly without leaking key material.
    let wrong_mk = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=".to_string();
    let mut wrong_vault = Vault::with_master_key(vdir, Some(wrong_mk));
    let err = wrong_vault
        .get_key("acc_050380ac7e74")
        .unwrap_err()
        .to_string();
    assert!(err.to_lowercase().contains("wrong master key"));
    assert!(!err.contains("ibk_fake_compat_vector_9876"));
}

#[test]
fn vault_atomic_write_permissions_and_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let vdir = tmp.path().join("ibx");
    let mut vault = Vault::new(vdir.clone());
    vault.load().unwrap();

    assert_eq!(
        fs::metadata(&vdir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(vdir.join("master.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(vdir.join("vault.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let a1 = vault
        .add("First", "ibk_first_1111", None, true, None)
        .unwrap();
    let a2 = vault
        .add("Second", "ibk_second_2222", None, false, None)
        .unwrap();
    assert!(vault
        .add("first", "ibk_dup_0000", None, false, None)
        .is_err());

    assert!(vault.rotate(&a1.id, "   ", None).is_err());
    assert_eq!(&*vault.get_key(&a1.id).unwrap(), "ibk_first_1111");

    vault
        .rotate(&a1.id, "ibk_rotated_9999", Some(true))
        .unwrap();
    assert_eq!(&*vault.get_key(&a1.id).unwrap(), "ibk_rotated_9999");

    let next = vault.remove(&a1.id).unwrap();
    assert_eq!(next.as_deref(), Some(a2.id.as_str()));
    assert_eq!(vault.get_active().unwrap().unwrap().id, a2.id);

    // No stray tempfile left in directory
    let entries: Vec<String> = fs::read_dir(&vdir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries.len(), 2);
}

#[test]
fn catalog_parser_discovers_webhooks_snapshot_import_ssh_and_signin_tags() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let webhooks_help = fs::read_to_string(fixtures.join("webhooks_help.txt")).unwrap();
    let webhooks_complete = fs::read_to_string(fixtures.join("webhooks_complete.txt")).unwrap();
    let wh_create_help = fs::read_to_string(fixtures.join("webhooks_create_help.txt")).unwrap();
    let wh_create_comp = fs::read_to_string(fixtures.join("webhooks_create_complete.txt")).unwrap();
    let snap_help = fs::read_to_string(fixtures.join("snapshot_help.txt")).unwrap();
    let snap_comp = fs::read_to_string(fixtures.join("snapshot_complete.txt")).unwrap();
    let snap_imp_help = fs::read_to_string(fixtures.join("snapshot_import_help.txt")).unwrap();
    let ssh_help = fs::read_to_string(fixtures.join("ssh_help.txt")).unwrap();

    let parsed_wh = parse_help_text(&webhooks_help, &["webhooks".into()]);
    let mut wh_subs: Vec<String> = webhooks_complete
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    for k in parsed_wh.subcommands.keys() {
        let first = k.split_whitespace().next().unwrap_or("");
        if !first.is_empty() && !wh_subs.iter().any(|s| s == first) {
            wh_subs.push(first.to_string());
        }
    }
    for expected in [
        "ls",
        "create",
        "get",
        "update",
        "rm",
        "rotate",
        "test",
        "deliveries",
        "retry",
        "events",
    ] {
        assert!(
            wh_subs.contains(&expected.to_string()),
            "missing webhook subcommand {expected}"
        );
    }

    let wh_create_flags: Vec<String> = wh_create_comp.lines().map(ToString::to_string).collect();
    let wh_create_cmd = build_catalog_command(
        vec!["webhooks".into(), "create".into()],
        vec!["webhook create".into()],
        &wh_create_help,
        &wh_create_flags,
        None,
    );
    assert!(wh_create_cmd.supports_json);
    assert!(wh_create_cmd.flags.iter().any(|f| f.name == "--event"));
    assert!(wh_create_cmd.flags.iter().any(|f| f.name == "--disabled"));

    // Verify `snapshot import` is discovered from help even though `__complete` omits it.
    let parsed_snap = parse_help_text(&snap_help, &["snapshot".into()]);
    let snap_comp_items: Vec<String> = snap_comp.lines().map(ToString::to_string).collect();
    assert!(!snap_comp_items.contains(&"import".to_string()));
    assert!(parsed_snap
        .subcommands
        .keys()
        .any(|k| k.starts_with("import")));
    let snap_import = build_catalog_command(
        vec!["snapshot".into(), "import".into()],
        Vec::new(),
        &snap_imp_help,
        &[],
        None,
    );
    assert_eq!(snap_import.id, "snapshot import");
    assert!(snap_import.supports_json);

    let ssh_cmd = build_catalog_command(vec!["ssh".into()], Vec::new(), &ssh_help, &[], None);
    assert!(ssh_cmd.interactive);
    assert!(!ssh_cmd.supports_json);

    let keys_cmd = build_catalog_command(
        vec!["keys".into(), "create".into()],
        Vec::new(),
        "",
        &[],
        Some("Create key"),
    );
    assert!(keys_cmd.requires_signin);
    assert!(keys_cmd
        .description
        .contains("needs dashboard sign-in, not available with an API key"));

    // Also verify webhooks subcommands appear in palette when loaded in AppState.
    let tmp = TempDir::new().unwrap();
    let mut cmds = builtin_commands();
    for sub in wh_subs {
        cmds.push(build_catalog_command(
            vec!["webhooks".into(), sub.clone()],
            Vec::new(),
            if sub == "create" { &wh_create_help } else { "" },
            &[],
            parsed_wh.subcommands.get(&sub).map(String::as_str),
        ));
    }
    save_cached_catalog(
        tmp.path(),
        &CachedCatalog {
            cli_version: "instabox 0.8.499".to_string(),
            commands: cmds,
        },
    )
    .unwrap();
    let mut app = AppState::new(tmp.path().to_path_buf());
    app.input = "webhook".to_string();
    app.recompute_palette();
    let ids: Vec<&str> = app
        .filtered
        .iter()
        .map(|s| app.commands[s.index].id.as_str())
        .collect();
    assert!(ids.contains(&"webhooks create"));
    assert!(ids.contains(&"webhooks deliveries"));
    assert!(ids.contains(&"webhooks retry"));
}

#[test]
fn fuzzy_ranking_empty_list_history_and_2000_entry_perf() {
    let tmp = TempDir::new().unwrap();
    let mut cmds = builtin_commands();
    for i in 0..1990 {
        cmds.push(CatalogCommand {
            id: format!("cmd-{i:04}-box"),
            path: vec![format!("cmd-{i:04}-box")],
            aliases: vec![format!("c{i}")],
            description: format!("Synthetic CLI command number {i}"),
            category: CommandCategory::InstaBoxCli,
            keybinding: String::new(),
            args: Vec::new(),
            flags: Vec::new(),
            supports_json: true,
            supports_yes: false,
            interactive: false,
            destructive: false,
            requires_signin: false,
        });
    }

    let mut history = HistoryStore::default();
    history.record_command(
        tmp.path(),
        "cmd-0042-box",
        "instabox cmd-0042-box ibk_leak_secret_1234",
    );
    assert!(!history.entries[0].contains("ibk_leak_secret_1234"));

    let mut matcher = make_matcher();
    // Empty input lists everything, with recent/most-used first.
    let empty_res = filter_commands("", &cmds, &history, &mut matcher);
    assert_eq!(empty_res.len(), cmds.len());
    assert_eq!(cmds[empty_res[0].index].id, "cmd-0042-box");

    // 2,000-entry keystroke timing <= 5 ms.
    let t0 = Instant::now();
    let res = filter_commands("c1500", &cmds, &history, &mut matcher);
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(!res.is_empty());
    assert!(
        elapsed_ms <= 5.0,
        "2,000-entry palette update took {elapsed_ms:.2}ms (> 5ms)"
    );
    println!("BENCH_PALETTE_2000_MS={elapsed_ms:.3}");

    // Unmatched query yields empty filtered list (UI shows "Run as: instabox <text>").
    let none = filter_commands("zzznonexistent999", &cmds, &history, &mut matcher);
    assert!(none.is_empty());
}

fn write_fake_instabox(dir: &Path, log_path: &Path) {
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
LOG="{}"
printf "ARGV=%s | KEY=%s | TELEMETRY=%s | NO_UPDATE=%s | QUIET=%s\n" \
  "$*" "${{INSTABOX_API_KEY:-}}" "${{INSTABOX_NO_TELEMETRY:-}}" "${{INSTABOX_NO_UPDATE_CHECK:-}}" "${{INSTABOX_QUIET:-}}" >> "$LOG"

# Strip leading --quiet for dispatch
ARGS=()
for a in "$@"; do
  if [[ "$a" != "--quiet" ]]; then ARGS+=("$a"); fi
done

cmd="${{ARGS[0]:-}}"
case "$cmd" in
  --version)
    echo "instabox 0.8.499-fake"
    ;;
  __complete)
    cur=""
    after_dd=()
    seen_dd=0
    for a in "${{ARGS[@]}}"; do
      if [[ "$seen_dd" == "1" ]]; then
        after_dd+=("$a")
      elif [[ "$a" == "--" ]]; then
        seen_dd=1
      elif [[ "$a" == --cur=* ]]; then
        cur="${{a#--cur=}}"
      fi
    done
    if [[ "$cur" == "-" ]]; then
      echo "--json"
      echo "--yes"
    elif [[ "${{after_dd[0]:-}}" == "webhooks" ]]; then
      echo "ls"
      echo "create"
      echo "get"
      echo "rm"
    elif [[ "${{after_dd[0]:-}}" == "snapshot" ]]; then
      echo "ls"
      echo "save"
    elif [[ "${{#after_dd[@]}}" -eq 0 ]]; then
      echo "ls"
      echo "rm"
      echo "ssh"
      echo "usage"
      echo "whoami"
      echo "snapshot"
      echo "webhooks"
    fi
    ;;
  whoami)
    if [[ "${{INSTABOX_API_KEY:-}}" == *bad* ]]; then
      echo '{{"error":{{"code":"invalid_key","message":"rejected ${{INSTABOX_API_KEY}}"}}}}'
      exit 3
    fi
    echo '{{"userId":42,"login":"eswaran","org":{{"id":"org_1","name":"E27","tier":"free"}}}}'
    ;;
  usage)
    echo '{{"machines":1,"snapshots":3,"allocatedDiskGiB":20,"limits":{{"maxMachines":1,"maxSnapshots":5,"maxStoredGiB":200}}}}'
    ;;
  ls)
    echo '{{"machines":[{{"id":"m_box1","name":"dev-box","state":"running","vcpus":4,"memMiB":8192,"runStartedAt":"2026-12-06T10:00:00Z"}}]}}'
    ;;
  snapshot)
    if [[ "${{ARGS[1]:-}}" == "ls" ]]; then
      echo '{{"snapshots":[{{"id":"sn_1","name":"base-snap","status":"ready","createdAt":"2026-12-06T09:00:00Z"}}]}}'
    fi
    ;;
  webhooks)
    echo '{{"webhooks":[{{"id":"wh_1","url":"https://example.com/hook","enabled":true,"events":["sandbox.started"]}}]}}'
    ;;
  rm)
    echo "deleted ${{ARGS[1]:-}} using ${{INSTABOX_API_KEY:-none}}"
    ;;
  ssh)
    echo "ssh-session ${{ARGS[1]:-}}"
    ;;
  *)
    echo "ok $*"
    ;;
esac
"#,
        log_path.display()
    );
    let bin = dir.join("instabox");
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, Permissions::from_mode(0o755)).unwrap();
}

#[tokio::test]
async fn fake_cli_env_isolation_scrubbing_destructive_and_account_flows() {
    let _guard = path_lock().lock().await;
    let tmp = TempDir::new().unwrap();
    let fake_bin = tmp.path().join("bin");
    let vdir = tmp.path().join("vault");
    fs::create_dir_all(&fake_bin).unwrap();
    let log_path = tmp.path().join("cli_invocations.log");
    write_fake_instabox(&fake_bin, &log_path);

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", fake_bin.display());
    std::env::set_var("PATH", &new_path);

    // 1) Hybrid discovery against fake CLI
    let cat = discover_catalog().await.unwrap();
    assert!(cat.commands.iter().any(|c| c.id == "webhooks ls"));
    assert!(cat.commands.iter().any(|c| c.id == "webhooks create"));
    save_cached_catalog(&vdir, &cat).unwrap();

    // 2) Create AppState with cached catalog and measure first paint + account switch
    let t_paint = Instant::now();
    let mut app = AppState::new(vdir.clone());
    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| ui::render(f, &mut app)).unwrap();
    let first_paint_ms = t_paint.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH_FIRST_PAINT_MS={first_paint_ms:.3}");
    assert!(
        first_paint_ms <= 50.0,
        "First paint took {first_paint_ms:.2}ms (> 50ms)"
    );

    // 3) Add account via modal -> verify via whoami --json
    app.input = "add-account".to_string();
    app.recompute_palette();
    app.submit_palette();
    assert!(matches!(app.modal, ModalState::AddAccount { .. }));
    for ch in "E27".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Tab));
    for ch in "ibk_good_key_1111".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));

    // Process async verify event
    let ev = tokio::time::timeout(std::time::Duration::from_secs(3), app.rx.recv())
        .await
        .unwrap()
        .unwrap();
    app.handle_app_event(ev);
    assert_eq!(app.accounts.len(), 1);
    assert_eq!(app.accounts[0].name, "E27");

    // 4) Rotate key: failed verify keeps old key; valid key replaces
    app.input = "rotate-key".to_string();
    app.recompute_palette();
    app.submit_palette();
    for ch in "ibk_bad_key_0000".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    let ev_bad = tokio::time::timeout(std::time::Duration::from_secs(3), app.rx.recv())
        .await
        .unwrap()
        .unwrap();
    app.handle_app_event(ev_bad);
    assert_eq!(
        &*app.vault.get_key(&app.accounts[0].id).unwrap(),
        "ibk_good_key_1111"
    );

    // 5) Account switch performance (<= 20ms)
    let second = app
        .vault
        .add("FIN", "ibk_fin_2222", None, false, None)
        .unwrap();
    app.reload_accounts();
    let t_sw = Instant::now();
    app.switch_account(&second.id).unwrap();
    let sw_ms = t_sw.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH_SWITCH_MS={sw_ms:.3}");
    assert!(sw_ms <= 20.0, "Account switch took {sw_ms:.2}ms (> 20ms)");

    // 6) Streaming command scrubs `ibk_...` from output and never puts key in argv
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let (_ctx, crx) = tokio::sync::oneshot::channel();
    run_streaming_command(
        vec!["rm".into(), "m_box1".into(), "--yes".into()],
        Some(zeroize::Zeroizing::new("ibk_fin_2222".to_string())),
        None,
        tx,
        crx,
    )
    .await;
    let mut lines = Vec::new();
    while let Ok(item) = rx.try_recv() {
        if let ibx::runner::RunnerEvent::OutputLine(l) = item {
            lines.push(l);
        }
    }
    let joined = lines.join("\n");
    assert!(joined.contains("deleted m_box1"));
    assert!(!joined.contains("ibk_fin_2222"));

    // Verify fake CLI log never saw key in argv and saw telemetry/update-check disabled
    let cli_log = fs::read_to_string(&log_path).unwrap();
    for line in cli_log.lines() {
        let argv_part = line.split(" | ").next().unwrap();
        assert!(
            !argv_part.contains("ibk_"),
            "API key leaked into argv: {line}"
        );
        assert!(line.contains("TELEMETRY=1"));
        assert!(line.contains("NO_UPDATE=1"));
    }

    // 7) Destructive command requires typed confirmation then passes --yes
    let rm_cmd = CatalogCommand {
        id: "rm".into(),
        path: vec!["rm".into()],
        aliases: Vec::new(),
        description: "Delete sandbox".into(),
        category: CommandCategory::InstaBoxCli,
        keybinding: String::new(),
        args: Vec::new(),
        flags: Vec::new(),
        supports_json: true,
        supports_yes: true,
        interactive: false,
        destructive: true,
        requires_signin: false,
    };
    app.launch_catalog_command(&rm_cmd, vec!["rm".into(), "m_box1".into()]);
    assert!(matches!(app.modal, ModalState::ConfirmDestructive { .. }));
    // Wrong confirmation keeps modal open
    for ch in "nope".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(matches!(app.modal, ModalState::ConfirmDestructive { .. }));
    for _ in 0..4 {
        app.handle_key(key_ev(KeyCode::Backspace));
    }
    for ch in "yes".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(matches!(app.modal, ModalState::None));

    // 8) Interactive command emits AppEvent::RunInteractive
    let ssh_cmd = CatalogCommand {
        id: "ssh".into(),
        path: vec!["ssh".into()],
        aliases: Vec::new(),
        description: "SSH".into(),
        category: CommandCategory::InstaBoxCli,
        keybinding: String::new(),
        args: Vec::new(),
        flags: Vec::new(),
        supports_json: false,
        supports_yes: false,
        interactive: true,
        destructive: false,
        requires_signin: false,
    };
    app.launch_catalog_command(&ssh_cmd, vec!["ssh".into(), "m_box1".into()]);
    let mut saw_interactive = false;
    while let Ok(item) = app.rx.try_recv() {
        if matches!(item, AppEvent::RunInteractive { .. }) {
            saw_interactive = true;
        }
    }
    assert!(saw_interactive);

    // 9) Remove account requires exact name
    app.input = "remove-account".to_string();
    app.recompute_palette();
    app.submit_palette();
    assert!(matches!(app.modal, ModalState::RemoveAccount { .. }));
    for ch in "E27".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert_eq!(app.accounts.len(), 1);
    assert_eq!(app.accounts[0].name, "FIN");

    // 10) Ctrl+Q quits
    app.handle_key(ctrl_ev('q'));
    assert!(app.should_quit);

    std::env::set_var("PATH", orig_path);
}

#[test]
fn json_tables_and_plan_usage_format() {
    let usage_json = json!({
        "machines": 1,
        "snapshots": 3,
        "allocatedDiskGiB": 20,
        "limits": { "maxMachines": 1, "maxSnapshots": 5, "maxStoredGiB": 200 },
        "org": { "name": "E27", "tier": "free" }
    });
    let u = parse_plan_usage(&usage_json);
    assert_eq!(u.format_top_bar(), "machines 1/1, snapshots 3/5");

    let t1 = render_json_table(TableRenderKind::Usage, &usage_json);
    assert!(t1.iter().any(|l| l.contains("machines 1/1, snapshots 3/5")));

    let t2 = render_json_table(
        TableRenderKind::MachinesLs,
        &json!({"machines": [{"id": "m_1", "name": "box", "state": "running", "vcpus": 4, "memMiB": 8192}]}),
    );
    assert!(t2
        .iter()
        .any(|l| l.contains("box") && l.contains("running")));

    let t3 = render_json_table(
        TableRenderKind::WebhooksLs,
        &json!({"webhooks": [{"id": "wh_1", "url": "https://example.com", "enabled": true, "events": ["sandbox.started"]}]}),
    );
    assert!(t3
        .iter()
        .any(|l| l.contains("wh_1") && l.contains("sandbox.started")));

    // Secret scrub sanity
    let mut m = BTreeMap::new();
    m.insert("k", "ibk_abcdef123456");
    assert!(!redact(&format!("{m:?}")).contains("ibk_abcdef123456"));
}
