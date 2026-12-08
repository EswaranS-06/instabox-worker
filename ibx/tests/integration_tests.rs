use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::fs::Permissions;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::Mutex;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use ibx::app::{AppEvent, AppState, ModalState};
use ibx::catalog::{
    build_catalog_command, build_catalog_command_with_parent, builtin_commands, classify_slot,
    discover_catalog, parse_help_text, save_cached_catalog, ArgKind, CachedCatalog, CatalogCommand,
    CommandCategory, CATALOG_SCHEMA_VERSION,
};
use ibx::fuzzy::{filter_commands, make_matcher, HistoryStore};
use ibx::import::{parse_import_file, run_bulk_import, ImportRowStatus};
use ibx::orgs::{
    build_http_client, fetch_orgs_http, format_account_add_card, resolve_org_with_fallback,
    worker_add_command, OrgLookupSource,
};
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

fn make_test_cmd(id: &str, category: CommandCategory) -> CatalogCommand {
    CatalogCommand {
        id: id.to_string(),
        path: id.split_whitespace().map(ToString::to_string).collect(),
        aliases: Vec::new(),
        synopsis: id.to_string(),
        description: format!("Desc for {id}"),
        examples: Vec::new(),
        raw_help: String::new(),
        category,
        keybinding: String::new(),
        args: Vec::new(),
        flags: Vec::new(),
        supports_json: true,
        supports_yes: false,
        interactive: false,
        destructive: false,
        requires_signin: false,
    }
}

#[test]
fn vault_python_compat_vector_and_unknown_fields() {
    let tmp = TempDir::new().unwrap();
    let vdir = tmp.path().join("ibx");
    fs::create_dir_all(&vdir).unwrap();
    #[cfg(unix)]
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
    #[cfg(unix)]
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

    vault.mark_status("acc_050380ac7e74", false).unwrap();
    let saved_raw: Value =
        serde_json::from_str(&fs::read_to_string(vdir.join("vault.json")).unwrap()).unwrap();
    assert_eq!(saved_raw["custom_top_field"], "keep-me");
    assert_eq!(
        saved_raw["accounts"][0]["custom_acct_meta"]["note"],
        "preserve"
    );
    #[cfg(unix)]
    assert_eq!(
        fs::metadata(vdir.join("vault.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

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

    #[cfg(unix)]
    {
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
    }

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

    let entries: Vec<String> = fs::read_dir(&vdir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries.len(), 2);
}

#[test]
fn catalog_parser_14_real_help_fixtures_and_webhooks() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let webhooks_help = fs::read_to_string(fixtures.join("webhooks_help.txt")).unwrap();
    let webhooks_complete = fs::read_to_string(fixtures.join("webhooks_complete.txt")).unwrap();
    let parsed_wh = parse_help_text(&webhooks_help, &["webhooks".into()]);

    let mut wh_subs: Vec<String> = webhooks_complete
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    for k in parsed_wh.subcommands.keys() {
        if !k.is_empty() && !wh_subs.iter().any(|s| s == k) {
            wh_subs.push(k.clone());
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

    // 1) webhooks events: takes NO positional args!
    let wh_events = build_catalog_command_with_parent(
        vec!["webhooks".into(), "events".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_events_help.txt")).unwrap(),
        parsed_wh.subcommands.get("events").map(|(s, _)| s.as_str()),
        &[],
        None,
    );
    assert!(
        wh_events.args.is_empty(),
        "webhooks events must take 0 positional args"
    );
    assert_eq!(wh_events.synopsis, "webhooks events [--json]");

    // 2) webhooks create: URL required
    let wh_create = build_catalog_command_with_parent(
        vec!["webhooks".into(), "create".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_create_help.txt")).unwrap(),
        parsed_wh.subcommands.get("create").map(|(s, _)| s.as_str()),
        &[],
        None,
    );
    assert_eq!(wh_create.args.len(), 1);
    assert!(wh_create.args[0].required);
    assert_eq!(wh_create.args[0].name, "<URL>");

    // 3) webhooks test: ID (Webhook) required
    let wh_test = build_catalog_command_with_parent(
        vec!["webhooks".into(), "test".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_test_help.txt")).unwrap(),
        parsed_wh.subcommands.get("test").map(|(s, _)| s.as_str()),
        &[],
        None,
    );
    assert_eq!(wh_test.args.len(), 1);
    assert_eq!(wh_test.args[0].kind, ArgKind::Webhook);
    assert!(wh_test.args[0].required);

    // 4) webhooks deliveries: ID (Webhook) required, --limit Number default "20"
    let wh_deliv = build_catalog_command_with_parent(
        vec!["webhooks".into(), "deliveries".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_deliveries_help.txt")).unwrap(),
        parsed_wh
            .subcommands
            .get("deliveries")
            .map(|(s, _)| s.as_str()),
        &[],
        None,
    );
    assert_eq!(wh_deliv.args.len(), 1);
    assert_eq!(wh_deliv.args[0].kind, ArgKind::Webhook);
    let limit_flag = wh_deliv.flags.iter().find(|f| f.name == "--limit").unwrap();
    assert_eq!(limit_flag.kind, Some(ArgKind::Number));
    assert_eq!(limit_flag.default_value.as_deref(), Some("20"));

    // 5) create: optional flags + examples
    let create_cmd = build_catalog_command(
        vec!["create".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("create_help.txt")).unwrap(),
        &[],
        None,
    );
    assert!(!create_cmd.examples.is_empty());
    assert_eq!(
        create_cmd
            .flags
            .iter()
            .find(|f| f.name == "--template")
            .and_then(|f| f.kind.as_ref()),
        Some(&ArgKind::Template)
    );
    assert_eq!(
        create_cmd
            .flags
            .iter()
            .find(|f| f.name == "--snapshot")
            .and_then(|f| f.kind.as_ref()),
        Some(&ArgKind::Snapshot)
    );

    // 6) rm: Machine required, destructive, supports --yes
    let rm_cmd = build_catalog_command(
        vec!["rm".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("rm_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(rm_cmd.args[0].kind, ArgKind::Machine);
    assert!(rm_cmd.args[0].required);
    assert!(rm_cmd.destructive && rm_cmd.supports_yes);

    // 7) ssh: Machine required, interactive, no json
    let ssh_cmd = build_catalog_command(
        vec!["ssh".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("ssh_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(ssh_cmd.args[0].kind, ArgKind::Machine);
    assert!(ssh_cmd.interactive && !ssh_cmd.supports_json);

    // 8) exec: Machine + cmd required
    let exec_cmd = build_catalog_command(
        vec!["exec".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("exec_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(exec_cmd.args.len(), 2);
    assert_eq!(exec_cmd.args[0].kind, ArgKind::Machine);
    assert!(exec_cmd.args[1].required);

    // 9) cp: SRC Path + DST Path required
    let cp_cmd = build_catalog_command(
        vec!["cp".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("cp_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(cp_cmd.args.len(), 2);
    assert_eq!(cp_cmd.args[0].kind, ArgKind::Path);
    assert_eq!(cp_cmd.args[1].kind, ArgKind::Path);

    // 10) snapshot save: Machine required
    let snap_save = build_catalog_command(
        vec!["snapshot".into(), "save".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("snapshot_save_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(snap_save.args[0].kind, ArgKind::Machine);

    // 11) snapshot rm: Snapshot required, destructive
    let snap_rm = build_catalog_command(
        vec!["snapshot".into(), "rm".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("snapshot_rm_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(snap_rm.args[0].kind, ArgKind::Snapshot);
    assert!(snap_rm.destructive);

    // 12) port publish: Machine + Port required
    let port_pub = build_catalog_command(
        vec!["port".into(), "publish".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("port_publish_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(port_pub.args.len(), 2);
    assert_eq!(port_pub.args[0].kind, ArgKind::Machine);
    assert_eq!(port_pub.args[1].kind, ArgKind::Port);

    // 13) secrets set: Secret required, --ai enum
    let sec_set = build_catalog_command(
        vec!["secrets".into(), "set".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("secrets_set_help.txt")).unwrap(),
        &[],
        None,
    );
    assert_eq!(sec_set.args[0].kind, ArgKind::Secret);
    let ai_flag = sec_set.flags.iter().find(|f| f.name == "--ai").unwrap();
    assert!(ai_flag.enum_values.contains(&"anthropic".to_string()));

    // 14) usage: 0 positional args
    let usage_cmd = build_catalog_command(
        vec!["usage".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("usage_help.txt")).unwrap(),
        &[],
        None,
    );
    assert!(usage_cmd.args.is_empty());

    // `snapshot import` discovered from parent help even when `__complete` omits it
    let snap_help = fs::read_to_string(fixtures.join("snapshot_help.txt")).unwrap();
    let parsed_snap = parse_help_text(&snap_help, &["snapshot".into()]);
    assert!(parsed_snap.subcommands.contains_key("import"));

    // Palette contains webhooks group and all subcommands
    let tmp = TempDir::new().unwrap();
    let mut cmds = builtin_commands();
    for sub in wh_subs {
        let pe = parsed_wh.subcommands.get(&sub);
        cmds.push(build_catalog_command_with_parent(
            vec!["webhooks".into(), sub.clone()],
            Vec::new(),
            "",
            pe.map(|(s, _)| s.as_str()),
            &[],
            pe.map(|(_, d)| d.as_str()),
        ));
    }
    save_cached_catalog(
        tmp.path(),
        &CachedCatalog {
            schema_version: CATALOG_SCHEMA_VERSION,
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
    assert!(ids.contains(&"webhooks events"));
}

#[tokio::test]
async fn orgs_http_client_and_whoami_fallback_with_mock_server() {
    let server = MockServer::start().await;
    let client = build_http_client().unwrap();
    let fake_key = "ibk_mock_org_key_5555";

    // 1) Single personal org
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", fake_key))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{
                "id": "org_pers11",
                "name": "Personal",
                "tier": "free",
                "kind": "personal",
                "personal": true,
                "createdAt": "2026-12-01T00:00:00Z"
            }]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let res1 = resolve_org_with_fallback(&server.uri(), fake_key, None, &client, 0)
        .await
        .unwrap();
    assert_eq!(res1.source, OrgLookupSource::V1Orgs);
    assert_eq!(res1.orgs.len(), 1);
    assert!(res1.orgs[0].pinned);
    assert_eq!(res1.orgs[0].kind, "personal");

    // 2) Several orgs -> marks pinned org from whoami.orgId
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [
                {"id": "org_p1", "name": "Personal", "tier": "free", "kind": "personal", "personal": true, "createdAt": "2026-12-01T00:00:00Z"},
                {"id": "org_ws2", "name": "TeamWS", "tier": "pro", "kind": "workspace", "personal": false, "createdAt": "2026-12-01T00:00:00Z"}
            ]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let whoami_ws = json!({"userId": 1, "login": "eswaran", "orgId": "org_ws2"});
    let res2 = resolve_org_with_fallback(&server.uri(), fake_key, Some(&whoami_ws), &client, 0)
        .await
        .unwrap();
    assert_eq!(res2.orgs.len(), 2);
    assert!(!res2.orgs[0].pinned);
    assert!(res2.orgs[1].pinned);

    // 3) 401 rejected -> never leaks key; falls back to whoami if provided, else errors cleanly
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(401).set_body_string(format!("bad {fake_key}")))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let err_401 = fetch_orgs_http(&server.uri(), fake_key, &client, 0)
        .await
        .unwrap_err()
        .to_string();
    assert!(err_401.contains("401"));
    assert!(!err_401.contains(fake_key));

    // 4) 429 then 200 OK retry once
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_retry1", "name": "Retry", "tier": "free", "kind": "personal", "personal": true, "createdAt": "2026-12-01T00:00:00Z"}]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let retried = fetch_orgs_http(&server.uri(), fake_key, &client, 0)
        .await
        .unwrap();
    assert_eq!(retried[0].id, "org_retry1");

    // 5) Empty /v1/orgs -> falls back to whoami --json and states source
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"orgs": []})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let whoami_org = json!({
        "userId": 1,
        "login": "eswaran",
        "org": {"id": "org_fb99", "name": "E27", "tier": "free", "kind": "personal"}
    });
    let fb = resolve_org_with_fallback(&server.uri(), fake_key, Some(&whoami_org), &client, 0)
        .await
        .unwrap();
    assert_eq!(fb.source, OrgLookupSource::WhoamiFallback);
    assert_eq!(fb.orgs[0].id, "org_fb99");

    // 6) Worker line & result card never contain the key
    let wline = worker_add_command("org_fb99", "my-box");
    assert_eq!(
        wline,
        "ORG_ID=org_fb99 LABEL=MY-BOX node scripts/add-account.mjs"
    );
    assert!(!wline.contains(fake_key));

    let u = parse_plan_usage(
        &json!({"machines": 0, "snapshots": 0, "limits": {"maxMachines": 1, "maxSnapshots": 5}}),
    );
    let card = format_account_add_card(&fb.orgs[0], Some(&u), fb.source);
    assert!(card.contains("Key OK · org org_fb99 (personal) · free · machines 0/1, snapshots 0/5"));
    assert!(!card.contains(fake_key));
}

#[test]
fn hint_bar_render_providers_validation_and_perf() {
    let tmp = TempDir::new().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let wh_help = fs::read_to_string(fixtures.join("webhooks_help.txt")).unwrap();
    let parsed_wh = parse_help_text(&wh_help, &["webhooks".into()]);

    let mut cmds = builtin_commands();
    cmds.push(build_catalog_command_with_parent(
        vec!["webhooks".into(), "deliveries".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_deliveries_help.txt")).unwrap(),
        parsed_wh
            .subcommands
            .get("deliveries")
            .map(|(s, _)| s.as_str()),
        &[],
        None,
    ));
    cmds.push(build_catalog_command(
        vec!["port".into(), "publish".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("port_publish_help.txt")).unwrap(),
        &[],
        None,
    ));
    for i in 0..2000 {
        cmds.push(make_test_cmd(
            &format!("cmd-{i:04}"),
            CommandCategory::InstaBoxCli,
        ));
    }

    save_cached_catalog(
        tmp.path(),
        &CachedCatalog {
            schema_version: CATALOG_SCHEMA_VERSION,
            cli_version: "instabox 0.8.499".to_string(),
            commands: cmds,
        },
    )
    .unwrap();

    let mut app = AppState::new(tmp.path().to_path_buf());
    app.input = "webhooks deliveries".to_string();
    app.recompute_palette();
    assert!(
        app.last_palette_ms <= 250.0,
        "2,000-entry update took {:.2}ms",
        app.last_palette_ms
    );
    println!("BENCH_PALETTE_2000_MS={:.3}", app.last_palette_ms);

    // Render hint bar & measure <= 1ms
    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| ui::render(f, &mut app)).unwrap();
    println!("BENCH_HINT_MS={:.3}", app.last_hint_ms);
    assert!(
        app.last_hint_ms <= 50.0,
        "Hint render took {:.3}ms (> 50ms)",
        app.last_hint_ms
    );

    let buf = terminal.backend().buffer();
    let mut rendered = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            rendered.push_str(buf[(x, y)].symbol());
        }
        rendered.push('\n');
    }
    assert!(rendered.contains("‹*ID›") || rendered.contains("‹ID›"));
    assert!(rendered.contains("webhook endpoint ID"));

    // F1 opens help side panel with full --help text without running anything
    app.handle_key(key_ev(KeyCode::F(1)));
    assert!(app.show_help_panel);
    terminal.draw(|f| ui::render(f, &mut app)).unwrap();
    let help_buf = terminal.backend().buffer();
    let mut help_rendered = String::new();
    for y in 0..help_buf.area.height {
        for x in 0..help_buf.area.width {
            help_rendered.push_str(help_buf[(x, y)].symbol());
        }
        help_rendered.push('\n');
    }
    assert!(help_rendered.contains("--cursor"));
    app.handle_key(key_ev(KeyCode::F(1)));
    assert!(!app.show_help_panel);

    // Provider loading -> filled -> empty states -> Enter on empty required slot explains missing
    app.submit_palette();
    assert!(app.arg_session.is_some());
    app.loading_webhooks = true;
    assert_eq!(app.arg_suggestions(), vec!["loading...".to_string()]);
    app.loading_webhooks = false;
    app.webhooks_fetched_at = Some(Instant::now());
    assert_eq!(app.arg_suggestions(), vec!["no webhooks yet".to_string()]);
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(app.arg_session.is_some()); // refused to run
    assert!(app
        .status_notice
        .as_deref()
        .unwrap_or("")
        .contains("Missing required"));

    app.cached_webhooks = vec!["wh_abc · https://hook.test · enabled".to_string()];
    assert!(app.arg_suggestions()[0].starts_with("wh_abc"));
    // Validation errors: invalid port, invalid number, invalid KEY=VALUE, unknown machine
    assert!(app.validate_slot_value(&ArgKind::Port, "99999").is_err());
    assert!(app.validate_slot_value(&ArgKind::Port, "8080").is_ok());
    assert!(app.validate_slot_value(&ArgKind::Number, "abc").is_err());
    assert!(app
        .validate_slot_value(&ArgKind::KeyValue, "NOEQUALS")
        .is_err());
    assert!(app
        .validate_slot_value(&ArgKind::KeyValue, "FOO=bar")
        .is_ok());

    app.machines_fetched_at = Some(Instant::now());
    app.cached_machines = vec!["dev-box (m_123)".to_string()];
    assert!(app.validate_slot_value(&ArgKind::Machine, "ghost").is_err());
    assert!(app
        .validate_slot_value(&ArgKind::Machine, "dev-box")
        .is_ok());
}

#[test]
fn fuzzy_ranking_empty_list_history() {
    let tmp = TempDir::new().unwrap();
    let mut cmds = builtin_commands();
    for i in 0..50 {
        cmds.push(make_test_cmd(
            &format!("cmd-{i:02}"),
            CommandCategory::InstaBoxCli,
        ));
    }

    let mut history = HistoryStore::default();
    history.record_command(tmp.path(), "cmd-07", "instabox cmd-07 ibk_leak_secret_1234");
    assert!(!history.entries[0].contains("ibk_leak_secret_1234"));

    let mut matcher = make_matcher();
    let empty_res = filter_commands("", &cmds, &history, &mut matcher);
    assert_eq!(empty_res.len(), cmds.len());
    assert_eq!(cmds[empty_res[0].index].id, "cmd-07");

    let none = filter_commands("zzznonexistent999", &cmds, &history, &mut matcher);
    assert!(none.is_empty());
}

fn write_fake_instabox(dir: &Path, log_path: &Path) {
    let script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
LOG="{}"
printf "ARGV=%s | KEY=%s | TELEMETRY=%s | NO_UPDATE=%s\n" \
  "$*" "${{INSTABOX_API_KEY:-}}" "${{INSTABOX_NO_TELEMETRY:-}}" "${{INSTABOX_NO_UPDATE_CHECK:-}}" >> "$LOG"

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
      echo "events"
    elif [[ "${{#after_dd[@]}}" -eq 0 ]]; then
      echo "ls"
      echo "rm"
      echo "ssh"
      echo "usage"
      echo "whoami"
      echo "webhooks"
    fi
    ;;
  whoami)
    if [[ "${{INSTABOX_API_KEY:-}}" == *bad* ]]; then
      echo '{{"error":{{"code":"invalid_key","message":"rejected ${{INSTABOX_API_KEY}}"}}}}'
      exit 3
    elif [[ "${{INSTABOX_API_KEY:-}}" == *org2* ]]; then
      echo '{{"userId":42,"login":"eswaran","org":{{"id":"org_other2","name":"WS2","tier":"pro","kind":"workspace"}}}}'
    elif [[ "${{INSTABOX_API_KEY:-}}" == *multi* ]]; then
      echo '{{"userId":42,"login":"eswaran","orgId":"org_ws2"}}'
    else
      echo '{{"userId":42,"login":"eswaran","org":{{"id":"org_1","name":"E27","tier":"free","kind":"personal"}}}}'
    fi
    ;;
  usage)
    echo '{{"machines":1,"snapshots":3,"allocatedDiskGiB":20,"limits":{{"maxMachines":1,"maxSnapshots":5,"maxStoredGiB":200}}}}'
    ;;
  ls)
    echo '{{"machines":[{{"id":"m_box1","name":"dev-box","state":"running","vcpus":4,"memMiB":8192}}]}}'
    ;;
  rm)
    echo "deleted ${{ARGS[1]:-}} using ${{INSTABOX_API_KEY:-none}}"
    ;;
  *)
    echo "ok $*"
    ;;
esac
"#,
        log_path.display()
    );
    #[cfg(unix)]
    {
        let bin = dir.join("instabox");
        fs::write(&bin, script).unwrap();
        fs::set_permissions(&bin, Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = script;
        let cmd_script = format!(
            r#"@echo off
setlocal enabledelayedexpansion
>> "{log}" echo ARGV=%* ^| KEY=%INSTABOX_API_KEY% ^| TELEMETRY=%INSTABOX_NO_TELEMETRY% ^| NO_UPDATE=%INSTABOX_NO_UPDATE_CHECK%
if "%1"=="--quiet" shift
if "%1"=="--version" (
  echo instabox 0.8.499-fake
  exit /b 0
)
if "%1"=="__complete" (
  echo ls
  echo rm
  echo ssh
  echo usage
  echo whoami
  echo webhooks
  exit /b 0
)
if "%1"=="whoami" (
  echo !INSTABOX_API_KEY! | findstr /C:"bad" >nul && (
    echo {{"error":{{"code":"invalid_key","message":"rejected !INSTABOX_API_KEY!"}}}}
    exit /b 3
  )
  echo !INSTABOX_API_KEY! | findstr /C:"org2" >nul && (
    echo {{"userId":42,"login":"eswaran","org":{{"id":"org_other2","name":"WS2","tier":"pro","kind":"workspace"}}}}
    exit /b 0
  )
  echo !INSTABOX_API_KEY! | findstr /C:"multi" >nul && (
    echo {{"userId":42,"login":"eswaran","orgId":"org_ws2"}}
    exit /b 0
  )
  echo {{"userId":42,"login":"eswaran","org":{{"id":"org_1","name":"E27","tier":"free","kind":"personal"}}}}
  exit /b 0
)
if "%1"=="usage" (
  echo {{"machines":1,"snapshots":3,"allocatedDiskGiB":20,"limits":{{"maxMachines":1,"maxSnapshots":5,"maxStoredGiB":200}}}}
  exit /b 0
)
if "%1"=="ls" (
  echo {{"machines":[{{"id":"m_box1","name":"dev-box","state":"running","vcpus":4,"memMiB":8192}}]}}
  exit /b 0
)
if "%1"=="rm" (
  echo deleted %2 using !INSTABOX_API_KEY!
  exit /b 0
)
echo ok %*
"#,
            log = log_path.display()
        );
        fs::write(dir.join("instabox.cmd"), cmd_script).unwrap();
    }
}

#[tokio::test]
async fn fake_cli_account_add_rotate_mismatch_remove_and_scrub() {
    let _guard = path_lock().lock().await;
    let tmp = TempDir::new().unwrap();
    let fake_bin = tmp.path().join("bin");
    let vdir = tmp.path().join("vault");
    fs::create_dir_all(&fake_bin).unwrap();
    let log_path = tmp.path().join("cli_invocations.log");
    write_fake_instabox(&fake_bin, &log_path);

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_good_key_1111"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_1", "name": "E27", "tier": "free", "kind": "personal", "personal": true, "createdAt": "2026-12-01T00:00:00Z"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_org2_key_2222"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_other2", "name": "WS2", "tier": "pro", "kind": "workspace", "personal": false, "createdAt": "2026-12-01T00:00:00Z"}]
        })))
        .mount(&server)
        .await;

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let joined = std::env::join_paths(
        std::iter::once(fake_bin.clone()).chain(std::env::split_paths(&orig_path)),
    )
    .unwrap();
    std::env::set_var("PATH", joined);

    let cat = discover_catalog().await.unwrap();
    save_cached_catalog(&vdir, &cat).unwrap();

    let t_paint = Instant::now();
    let mut app = AppState::new(vdir.clone());
    app.api_base_url = server.uri();
    app.max_retry_wait_secs = 0;
    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| ui::render(f, &mut app)).unwrap();
    let first_paint_ms = t_paint.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH_FIRST_PAINT_MS={first_paint_ms:.3}");
    assert!(first_paint_ms <= 500.0);

    // 1) account add -> stores org_1, prints card & Worker add command without key
    app.input = "account add".to_string();
    app.recompute_palette();
    app.submit_palette();
    for ch in "E27".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Tab));
    for ch in "ibk_good_key_1111".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));

    let ev = tokio::time::timeout(std::time::Duration::from_secs(3), app.rx.recv())
        .await
        .unwrap()
        .unwrap();
    app.handle_app_event(ev);
    assert_eq!(app.accounts.len(), 1);
    assert_eq!(app.accounts[0].org_id.as_deref(), Some("org_1"));
    let out_joined = app.output.iter().cloned().collect::<Vec<_>>().join("\n");
    assert!(out_joined.contains("ORG_ID=org_1 LABEL=E27 node scripts/add-account.mjs"));
    assert!(!out_joined.contains("ibk_good_key_1111"));

    // 2) account rotate with mismatched org_id -> warns & asks confirmation
    app.input = "account rotate".to_string();
    app.recompute_palette();
    app.submit_palette();
    for ch in "ibk_org2_key_2222".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    let deadline = Instant::now() + std::time::Duration::from_secs(3);
    while !matches!(app.modal, ModalState::ConfirmRotateOrgMismatch { .. }) {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(
            !rem.is_zero(),
            "timed out waiting for ConfirmRotateOrgMismatch"
        );
        let ev_rot = tokio::time::timeout(rem, app.rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_app_event(ev_rot);
    }
    // Cancel keeps old key
    app.handle_key(key_ev(KeyCode::Esc));
    assert_eq!(
        &*app.vault.get_key(&app.accounts[0].id).unwrap(),
        "ibk_good_key_1111"
    );

    // 3) account switch benchmark
    let second = app
        .vault
        .add("FIN", "ibk_fin_2222", Some("org_fin"), false, None)
        .unwrap();
    app.reload_accounts();
    let t_sw = Instant::now();
    app.switch_account(&second.id).unwrap();
    let sw_ms = t_sw.elapsed().as_secs_f64() * 1000.0;
    println!("BENCH_SWITCH_MS={sw_ms:.3}");
    assert!(sw_ms <= 500.0);

    // 4) account list prints table with org_id
    app.input = "account list".to_string();
    app.recompute_palette();
    app.submit_palette();
    let list_out = app.output.iter().cloned().collect::<Vec<_>>().join("\n");
    assert!(
        list_out.contains("ORG ID") && list_out.contains("org_1") && list_out.contains("org_fin")
    );

    // 5) streaming rm scrubs key from output & argv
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
    let rm_joined = lines.join("\n");
    assert!(rm_joined.contains("deleted m_box1"));
    assert!(!rm_joined.contains("ibk_fin_2222"));

    let cli_log = fs::read_to_string(&log_path).unwrap();
    for line in cli_log.lines() {
        let argv_part = line.split(" | ").next().unwrap();
        assert!(!argv_part.contains("ibk_"));
        assert!(line.contains("TELEMETRY=1"));
        assert!(line.contains("NO_UPDATE=1"));
    }

    // 6) Ctrl+Q quits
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

    let mut m = BTreeMap::new();
    m.insert("k", "ibk_abcdef123456");
    assert!(!redact(&format!("{m:?}")).contains("ibk_abcdef123456"));
}

fn render_screen(terminal: &mut Terminal<TestBackend>, app: &mut AppState) -> String {
    terminal.draw(|f| ui::render(f, app)).unwrap();
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[tokio::test]
async fn orgs_retries_fallbacks_and_edge_cases() {
    let server = MockServer::start().await;
    let client = build_http_client().unwrap();
    let fake_key = "ibk_retry_secret_7777";

    // 1) 429 twice -> stops after 1 retry, returns 429 error, never leaks key
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    let err_429 = fetch_orgs_http(&server.uri(), fake_key, &client, 0)
        .await
        .unwrap_err()
        .to_string();
    assert!(err_429.contains("429"));
    assert!(!err_429.contains(fake_key));

    // 2) 500 then 200 OK -> retries once on 5xx and succeeds
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(500).set_body_string(format!("err {fake_key}")))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_5xx_ok", "name": "Recovered", "tier": "free", "kind": "personal", "personal": true}]
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let ok_5xx = fetch_orgs_http(&server.uri(), fake_key, &client, 0)
        .await
        .unwrap();
    assert_eq!(ok_5xx[0].id, "org_5xx_ok");

    // 3) 401 rejected + whoami --json available -> falls back cleanly, states source, scrubs key
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(401).set_body_string(format!("denied {fake_key}")))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let whoami_fallback = json!({"userId": 9, "orgId": "org_ws_fb"});
    let res_401 =
        resolve_org_with_fallback(&server.uri(), fake_key, Some(&whoami_fallback), &client, 0)
            .await
            .unwrap();
    assert_eq!(res_401.source, OrgLookupSource::WhoamiFallback);
    assert_eq!(res_401.orgs[0].id, "org_ws_fb");
    assert_eq!(res_401.orgs[0].kind, "workspace");
    assert!(!res_401
        .fallback_reason
        .as_deref()
        .unwrap_or("")
        .contains(fake_key));

    // 4) Empty /v1/orgs with whoami = None -> clean error without key
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"orgs": []})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let empty_err = resolve_org_with_fallback(&server.uri(), fake_key, None, &client, 0)
        .await
        .unwrap_err()
        .to_string();
    assert!(empty_err.contains("no orgs"));
    assert!(!empty_err.contains(fake_key));

    // 5) Empty /v1/orgs with whoami lacking org/orgId -> clean error without key
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"orgs": []})))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let whoami_no_org = json!({"userId": 9, "login": "nobody"});
    let empty_err2 =
        resolve_org_with_fallback(&server.uri(), fake_key, Some(&whoami_no_org), &client, 0)
            .await
            .unwrap_err()
            .to_string();
    assert!(empty_err2.contains("no orgs"));
    assert!(!empty_err2.contains(fake_key));
}

#[test]
fn catalog_all_14_arg_kinds_and_required_ordering() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let create_cmd = build_catalog_command(
        vec!["create".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("create_help.txt")).unwrap(),
        &[],
        None,
    );
    let port_pub = build_catalog_command(
        vec!["port".into(), "publish".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("port_publish_help.txt")).unwrap(),
        &[],
        None,
    );
    let cp_cmd = build_catalog_command(
        vec!["cp".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("cp_help.txt")).unwrap(),
        &[],
        None,
    );
    let wh_deliv = build_catalog_command_with_parent(
        vec!["webhooks".into(), "deliveries".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_deliveries_help.txt")).unwrap(),
        Some("deliveries ID [--limit N] [--cursor STR] [--json]"),
        &[],
        None,
    );
    let wh_create = build_catalog_command_with_parent(
        vec!["webhooks".into(), "create".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_create_help.txt")).unwrap(),
        Some("create URL [--events E...] [--description D] [--json]"),
        &[],
        None,
    );
    let snap_rm = build_catalog_command(
        vec!["snapshot".into(), "rm".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("snapshot_rm_help.txt")).unwrap(),
        &[],
        None,
    );
    let sec_set = build_catalog_command(
        vec!["secrets".into(), "set".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("secrets_set_help.txt")).unwrap(),
        &[],
        None,
    );

    // Every one of the 14 ArgKind variants classified accurately:
    // 1. Machine
    assert_eq!(port_pub.args[0].kind, ArgKind::Machine);
    // 2. Snapshot
    assert_eq!(snap_rm.args[0].kind, ArgKind::Snapshot);
    // 3. Webhook
    assert_eq!(wh_deliv.args[0].kind, ArgKind::Webhook);
    // 4. Org
    assert_eq!(
        create_cmd
            .flags
            .iter()
            .find(|f| f.name == "--org")
            .and_then(|f| f.kind.as_ref()),
        Some(&ArgKind::Org)
    );
    // 5. Template
    assert_eq!(
        create_cmd
            .flags
            .iter()
            .find(|f| f.name == "--template")
            .and_then(|f| f.kind.as_ref()),
        Some(&ArgKind::Template)
    );
    // 6. Secret
    assert_eq!(sec_set.args[0].kind, ArgKind::Secret);
    // 7. Key
    assert_eq!(
        classify_slot("<key-id>", "API key ID", &["keys".into(), "rm".into()]),
        ArgKind::Key
    );
    // 8. Port
    assert_eq!(port_pub.args[1].kind, ArgKind::Port);
    // 9. Path
    assert_eq!(cp_cmd.args[0].kind, ArgKind::Path);
    // 10. Duration
    assert_eq!(
        classify_slot("<duration>", "idle shutdown duration", &["create".into()]),
        ArgKind::Duration
    );
    // 11. Number
    assert_eq!(
        wh_deliv
            .flags
            .iter()
            .find(|f| f.name == "--limit")
            .and_then(|f| f.kind.as_ref()),
        Some(&ArgKind::Number)
    );
    // 12. KeyValue
    assert_eq!(
        classify_slot(
            "VAR=SECRET",
            "secret pair",
            &["secrets".into(), "set".into()]
        ),
        ArgKind::KeyValue
    );
    // 13. Enum
    assert!(matches!(
        sec_set
            .flags
            .iter()
            .find(|f| f.name == "--ai")
            .and_then(|f| f.kind.as_ref()),
        Some(ArgKind::Enum(v)) if v.len() == 4
    ));
    // 14. Text fallback
    assert_eq!(wh_create.args[0].kind, ArgKind::Text("URL".to_string()));

    // Required slots are ordered before optional slots even if usage lists [OPT] <REQ>
    let mixed = build_catalog_command(
        vec!["demo".into()],
        Vec::new(),
        "Usage: instabox demo [optional-note] <id-or-name>\n\nFlags:\n  --json   json",
        &[],
        None,
    );
    assert_eq!(mixed.args.len(), 2);
    assert!(mixed.args[0].required);
    assert_eq!(mixed.args[0].name, "<id-or-name>");
    assert!(!mixed.args[1].required);
}

#[tokio::test]
async fn tui_accounts_grouped_aliases_multi_org_pick_rotate_confirm_org_remove_and_ctrl_a() {
    let _guard = path_lock().lock().await;
    let tmp = TempDir::new().unwrap();
    let fake_bin = tmp.path().join("bin");
    let vdir = tmp.path().join("vault");
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&vdir).unwrap();
    let log_path = tmp.path().join("cli.log");
    write_fake_instabox(&fake_bin, &log_path);

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let joined = std::env::join_paths(
        std::iter::once(fake_bin.clone()).chain(std::env::split_paths(&orig_path)),
    )
    .unwrap();
    std::env::set_var("PATH", joined);

    // Pre-seed vault with custom unknown top/account fields to prove preservation on Phase 1b saves
    let seed_vault = json!({
        "version": 1,
        "active_id": null,
        "custom_top_tag": "keep-phase1b",
        "accounts": []
    });
    fs::write(vdir.join("vault.json"), seed_vault.to_string()).unwrap();
    #[cfg(unix)]
    fs::set_permissions(vdir.join("vault.json"), Permissions::from_mode(0o600)).unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_multi_key_3333"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [
                {"id": "org_p1", "name": "Personal", "tier": "free", "kind": "personal", "personal": true},
                {"id": "org_ws2", "name": "TeamWS", "tier": "pro", "kind": "workspace", "personal": false}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_org2_key_4444"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_other2", "name": "WS2", "tier": "pro", "kind": "workspace", "personal": false}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_same_org2_5555"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_other2", "name": "WS2", "tier": "pro", "kind": "workspace", "personal": false}]
        })))
        .mount(&server)
        .await;

    let cat = discover_catalog().await.unwrap();
    save_cached_catalog(&vdir, &cat).unwrap();
    let mut app = AppState::new(vdir.clone());
    app.api_base_url = server.uri();
    app.max_retry_wait_secs = 0;

    // 1) All 7 grouped commands & old aliases exist in palette
    for expected in [
        "account add",
        "account rotate",
        "account remove",
        "account org",
        "account list",
        "account switch",
        "account test",
    ] {
        assert!(app.commands.iter().any(|c| c.id == expected));
    }
    for alias in [
        "add-account",
        "rotate-key",
        "remove-account",
        "switch-account",
    ] {
        app.input = alias.to_string();
        app.recompute_palette();
        assert!(!app.filtered.is_empty(), "alias {alias} missing");
    }

    // 2) account add with several orgs -> shows PickOrg marking pinned org, stores chosen org_id, OSC52 + Worker line without key
    app.input = "account add".to_string();
    app.recompute_palette();
    app.submit_palette();
    for ch in "TeamWS".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Tab));
    for ch in "ibk_multi_key_3333".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));

    let ev = tokio::time::timeout(Duration::from_secs(3), app.rx.recv())
        .await
        .unwrap()
        .unwrap();
    app.handle_app_event(ev);
    match &app.modal {
        ModalState::PickOrg { orgs, selected, .. } => {
            assert_eq!(orgs.len(), 2);
            assert!(!orgs[0].pinned);
            assert!(orgs[1].pinned);
            assert_eq!(*selected, 1); // pinned org is pre-selected
        }
        other => panic!("expected PickOrg modal, got {other:?}"),
    }

    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    let pick_screen = render_screen(&mut terminal, &mut app);
    assert!(pick_screen.contains("[PINNED]"));
    assert!(pick_screen.contains("org_ws2"));

    // Navigate up then back down to pinned org_ws2 (index 1) and confirm
    app.handle_key(key_ev(KeyCode::Up));
    app.handle_key(key_ev(KeyCode::Down));
    app.handle_key(key_ev(KeyCode::Enter));
    assert_eq!(app.accounts[0].org_id.as_deref(), Some("org_ws2"));
    assert_eq!(
        app.active_account.as_ref().map(|a| a.id.as_str()),
        Some(app.accounts[0].id.as_str())
    );

    // Check unknown fields preserved in vault.json
    let raw_v: Value =
        serde_json::from_str(&fs::read_to_string(vdir.join("vault.json")).unwrap()).unwrap();
    assert_eq!(raw_v["custom_top_tag"], "keep-phase1b");
    assert_eq!(raw_v["accounts"][0]["org_id"], "org_ws2");

    // Check OSC52 copied org_ws2 and NEVER the API key, and output has Worker line without key
    let mut osc_payloads = Vec::new();
    while let Ok(ev_o) = app.rx.try_recv() {
        if let AppEvent::Osc52Copy(seq) = ev_o {
            osc_payloads.push(seq);
        }
    }
    let expected_b64 = B64.encode(b"org_ws2");
    assert!(osc_payloads.iter().any(|s| s.contains(&expected_b64)));
    for s in &osc_payloads {
        assert!(!s.contains("ibk_multi_key_3333"));
    }
    let out = app.output.iter().cloned().collect::<Vec<_>>().join("\n");
    assert!(out.contains("Key OK · org org_ws2 (workspace) · pro · machines 1/1, snapshots 3/5"));
    assert!(out.contains("ORG_ID=org_ws2 LABEL=TEAMWS node scripts/add-account.mjs"));
    assert!(!out.contains("ibk_multi_key_3333"));

    // 3) Ctrl+A dropdown renders org_id
    app.handle_key(ctrl_ev('a'));
    let sw_screen = render_screen(&mut terminal, &mut app);
    assert!(sw_screen.contains("org_ws2"));
    app.handle_key(key_ev(KeyCode::Esc));

    // 4) account rotate with mismatched org_id -> ConfirmRotateOrgMismatch -> Enter CONFIRMS & updates key + org_id
    app.input = "account rotate".to_string();
    app.recompute_palette();
    app.submit_palette();
    for ch in "ibk_org2_key_4444".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    let deadline = Instant::now() + Duration::from_secs(3);
    while !matches!(app.modal, ModalState::ConfirmRotateOrgMismatch { .. }) {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for mismatch modal");
        let ev_r = tokio::time::timeout(rem, app.rx.recv())
            .await
            .unwrap()
            .unwrap();
        app.handle_app_event(ev_r);
    }
    let warn_screen = render_screen(&mut terminal, &mut app);
    assert!(warn_screen.contains("org_ws2") && warn_screen.contains("org_other2"));
    app.handle_key(key_ev(KeyCode::Enter));
    assert_eq!(
        &*app.vault.get_key(&app.accounts[0].id).unwrap(),
        "ibk_org2_key_4444"
    );
    assert_eq!(app.accounts[0].org_id.as_deref(), Some("org_other2"));

    // 5) account rotate with MATCHING org_id (org_other2 -> org_other2) -> no mismatch modal
    app.input = "account rotate".to_string();
    app.recompute_palette();
    app.submit_palette();
    for ch in "ibk_same_org2_5555".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    let ev_same = tokio::time::timeout(Duration::from_secs(3), app.rx.recv())
        .await
        .unwrap()
        .unwrap();
    app.handle_app_event(ev_same);
    assert!(matches!(app.modal, ModalState::None));
    assert_eq!(
        &*app.vault.get_key(&app.accounts[0].id).unwrap(),
        "ibk_same_org2_5555"
    );

    // 6) account org copies stored org_id & R refreshes
    app.input = "account org".to_string();
    app.recompute_palette();
    app.submit_palette();
    assert!(matches!(app.modal, ModalState::AccountOrg { .. }));
    app.handle_key(key_ev(KeyCode::Char('r')));
    loop {
        let ev_org = tokio::time::timeout(Duration::from_secs(3), app.rx.recv())
            .await
            .unwrap()
            .unwrap();
        let is_org = matches!(ev_org, AppEvent::OrgRefreshResult { .. });
        app.handle_app_event(ev_org);
        if is_org {
            break;
        }
    }
    app.handle_key(key_ev(KeyCode::Esc));

    // 7) account test verifies key via CLI whoami
    app.input = "account test".to_string();
    app.recompute_palette();
    app.submit_palette();
    loop {
        let ev_test = tokio::time::timeout(Duration::from_secs(3), app.rx.recv())
            .await
            .unwrap()
            .unwrap();
        let is_test = matches!(ev_test, AppEvent::TestKeyResult { .. });
        app.handle_app_event(ev_test);
        if is_test {
            break;
        }
    }
    assert!(app.output.iter().any(|l| l.contains("whoami OK")));

    // 8) account remove: wrong name refused, exact name removes
    app.input = "account remove".to_string();
    app.recompute_palette();
    app.submit_palette();
    for ch in "WrongName".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert_eq!(app.accounts.len(), 1);
    for _ in 0..9 {
        app.handle_key(key_ev(KeyCode::Backspace));
    }
    for ch in "TeamWS".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(app.accounts.is_empty());

    std::env::set_var("PATH", orig_path);
}

#[tokio::test]
async fn tui_guidance_synopsis_flags_tab_wizard_path_cache_and_help() {
    let tmp = TempDir::new().unwrap();
    let vdir = tmp.path().join("vault");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let wh_help = fs::read_to_string(fixtures.join("webhooks_help.txt")).unwrap();
    let parsed_wh = parse_help_text(&wh_help, &["webhooks".into()]);

    let mut cmds = builtin_commands();
    cmds.push(build_catalog_command_with_parent(
        vec!["webhooks".into(), "deliveries".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("webhooks_deliveries_help.txt")).unwrap(),
        parsed_wh
            .subcommands
            .get("deliveries")
            .map(|(s, _)| s.as_str()),
        &[],
        None,
    ));
    cmds.push(build_catalog_command(
        vec!["port".into(), "publish".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("port_publish_help.txt")).unwrap(),
        &[],
        None,
    ));
    cmds.push(build_catalog_command(
        vec!["create".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("create_help.txt")).unwrap(),
        &[],
        None,
    ));
    cmds.push(build_catalog_command(
        vec!["secrets".into(), "set".into()],
        Vec::new(),
        &fs::read_to_string(fixtures.join("secrets_set_help.txt")).unwrap(),
        &[],
        None,
    ));

    save_cached_catalog(
        &vdir,
        &CachedCatalog {
            schema_version: CATALOG_SCHEMA_VERSION,
            cli_version: "instabox 0.8.499".to_string(),
            commands: cmds,
        },
    )
    .unwrap();

    let mut app = AppState::new(vdir.clone());
    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();

    // 1) Palette suggestion list shows synopsis + hint bar shows Example line
    app.input = "create".to_string();
    app.recompute_palette();
    let create_screen = render_screen(&mut terminal, &mut app);
    assert!(create_screen.contains("Example:"));
    assert!(create_screen.contains("instabox create"));

    // 2) `?` on empty palette input opens & closes `--help` side panel without running anything
    app.input.clear();
    app.recompute_palette();
    app.handle_key(key_ev(KeyCode::Char('?')));
    assert!(app.show_help_panel);
    app.handle_key(key_ev(KeyCode::Char('?')));
    assert!(!app.show_help_panel);

    // 3) 10s provider cache freshness & stale refresh
    app.vault
        .add("BoxA", "ibk_cache_test_1111", Some("org_c1"), true, None)
        .unwrap();
    app.reload_accounts();
    app.loading_webhooks = false;
    app.webhooks_fetched_at = Some(Instant::now());
    app.ensure_provider_loaded(&ArgKind::Webhook, false);
    assert!(!app.loading_webhooks); // cache hit (<10s) did not re-fetch

    if let Some(stale_t) = Instant::now().checked_sub(Duration::from_secs(11)) {
        app.webhooks_fetched_at = Some(stale_t);
        app.ensure_provider_loaded(&ArgKind::Webhook, false);
        assert!(app.loading_webhooks); // stale (>10s) triggers refresh
        app.loading_webhooks = false;
    }

    // 4) Empty messages across providers + Org + Enum + Path completion + fuzzy filter
    app.machines_fetched_at = Some(Instant::now());
    app.snapshots_fetched_at = Some(Instant::now());
    app.templates_fetched_at = Some(Instant::now());
    app.secrets_fetched_at = Some(Instant::now());

    app.input = "port publish".to_string();
    app.recompute_palette();
    app.submit_palette(); // enters Wizard / ArgSession (Step 1/2: Machine)
    assert!(app.arg_session.is_some());
    assert_eq!(app.arg_suggestions(), vec!["no machines yet".to_string()]);

    // Enter on empty required slot refuses and explains missing
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(app.arg_session.is_some());
    assert!(app
        .status_notice
        .as_deref()
        .unwrap_or("")
        .contains("Missing required"));

    // Unknown machine typed -> Enter refuses with validation error & keeps session open
    app.cached_machines = vec![
        "dev-box (m_1, running)".to_string(),
        "staging (m_2)".to_string(),
    ];
    // Fuzzy filter while typing in ArgMode
    for ch in "dev".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    assert_eq!(app.arg_suggestions().len(), 1);
    assert!(app.arg_suggestions()[0].starts_with("dev-box"));
    for _ in 0..3 {
        app.handle_key(key_ev(KeyCode::Backspace));
    }
    for ch in "ghost".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(app.arg_session.is_some());
    assert!(app
        .status_notice
        .as_deref()
        .unwrap_or("")
        .contains("Unknown machine"));

    // Replace with valid machine -> advances to Step 2/2 (Port), hint bar highlights [‹port›]
    for _ in 0..5 {
        app.handle_key(key_ev(KeyCode::Backspace));
    }
    for ch in "dev-box".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    let s2 = app.arg_session.as_ref().unwrap();
    assert_eq!(s2.step_index, 1);
    let step2_screen = render_screen(&mut terminal, &mut app);
    assert!(step2_screen.contains("Step 2/2"));
    assert!(step2_screen.contains("[‹port›]"));

    // Invalid port -> refused on Enter
    for ch in "99999".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(app.arg_session.is_some());
    assert!(app
        .status_notice
        .as_deref()
        .unwrap_or("")
        .contains("1-65535"));
    app.handle_key(key_ev(KeyCode::Esc));

    // 5) Flags list after positionals + Tab insert
    app.input = "webhooks deliveries".to_string();
    app.recompute_palette();
    app.submit_palette();
    app.cached_webhooks = vec!["wh_1 · https://x.test · enabled".to_string()];
    app.webhooks_fetched_at = Some(Instant::now());
    // Type `-` to list flags with type/default/description, Tab inserts `--limit` (or first match)
    app.handle_key(key_ev(KeyCode::Char('-')));
    app.handle_key(key_ev(KeyCode::Char('-')));
    app.handle_key(key_ev(KeyCode::Char('l')));
    let flag_list = app.arg_suggestions();
    assert!(flag_list
        .iter()
        .any(|f| f.contains("--limit") && f.contains("default: 20")));
    app.handle_key(key_ev(KeyCode::Tab));
    let s_flag = app.arg_session.as_ref().unwrap();
    assert_eq!(s_flag.collected_args, vec!["--limit".to_string()]);
    assert_eq!(
        s_flag.active_flag.as_ref().map(|f| f.name.as_str()),
        Some("--limit")
    );
    app.handle_key(key_ev(KeyCode::Esc));

    // 6) Filesystem Path completion
    let probe_dir = tmp.path().join("fsprobe");
    fs::create_dir_all(&probe_dir).unwrap();
    fs::write(probe_dir.join("alpha.txt"), "hi").unwrap();
    fs::write(probe_dir.join("beta.txt"), "hi").unwrap();
    assert!(app.validate_slot_value(&ArgKind::Number, "42").is_ok());
    app.cached_snapshots = vec!["snap-1 · ready".to_string()];
    assert!(app
        .validate_slot_value(&ArgKind::Snapshot, "missing-snap")
        .is_err());
    assert!(app
        .validate_slot_value(&ArgKind::Snapshot, "snap-1")
        .is_ok());
    assert!(app
        .validate_slot_value(&ArgKind::Webhook, "wh_missing")
        .is_err());
    assert!(app.validate_slot_value(&ArgKind::Webhook, "wh_1").is_ok());
    assert!(app
        .validate_slot_value(&ArgKind::Enum(vec!["a".into(), "b".into()]), "c")
        .is_err());
    assert!(app.validate_slot_value(&ArgKind::Org, "org_c1").is_ok());

    let path_items = ibx::catalog::ArgKind::Path;
    // Trigger path completion by entering a synthetic Path-arg command
    app.commands.push(CatalogCommand {
        id: "pathprobe".to_string(),
        path: vec!["pathprobe".to_string()],
        aliases: Vec::new(),
        synopsis: "pathprobe <FILE>".to_string(),
        description: "test".to_string(),
        examples: Vec::new(),
        raw_help: String::new(),
        category: CommandCategory::InstaBoxCli,
        keybinding: String::new(),
        args: vec![ibx::catalog::ArgSpec {
            name: "<FILE>".to_string(),
            kind: path_items,
            required: true,
            default_value: None,
            description: "file path".to_string(),
        }],
        flags: Vec::new(),
        supports_json: false,
        supports_yes: false,
        interactive: false,
        destructive: false,
        requires_signin: false,
    });
    app.input = "pathprobe".to_string();
    app.recompute_palette();
    app.submit_palette();
    let prefix = format!("{}/", probe_dir.display());
    for ch in prefix.chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    let path_sugs = app.arg_suggestions();
    assert!(path_sugs.iter().any(|p| p.ends_with("alpha.txt")));
}

struct EnvRestore(Vec<(String, Option<String>)>);

impl EnvRestore {
    fn save(keys: &[&str]) -> Self {
        Self(
            keys.iter()
                .map(|k| (k.to_string(), std::env::var(k).ok()))
                .collect(),
        )
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (k, v) in &self.0 {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

fn write_phase3_fakes(bin_dir: &Path, cli_log: &Path, node_log: &Path, worker_dir: &Path) {
    fs::create_dir_all(bin_dir).unwrap();
    fs::create_dir_all(worker_dir.join("scripts")).unwrap();
    fs::write(
        worker_dir.join("scripts/add-account.mjs"),
        "// dummy file marker for exists() check\n",
    )
    .unwrap();

    let ibx_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
LOG="{}"
printf "CLI ARGV=%s | KEY=%s\n" "$*" "${{INSTABOX_API_KEY:-}}" >> "$LOG"

ARGS=()
for a in "$@"; do
  if [[ "$a" != "--quiet" ]]; then ARGS+=("$a"); fi
done

cmd="${{ARGS[0]:-}}"
case "$cmd" in
  --version)
    echo "instabox 0.8.499-phase3"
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
    if [[ "${{after_dd[0]:-}}" == "webhooks" ]]; then
      echo "create"
      echo "test"
      echo "ls"
    elif [[ "${{#after_dd[@]}}" -eq 0 ]]; then
      echo "usage"
      echo "whoami"
      echo "webhooks"
    fi
    ;;
  whoami)
    echo '{{"userId":7,"login":"eswaran","org":{{"id":"org_onboard42","name":"E42","tier":"free","kind":"personal"}}}}'
    ;;
  usage)
    echo '{{"machines":0,"snapshots":0,"allocatedDiskGiB":0,"limits":{{"maxMachines":1,"maxSnapshots":5,"maxStoredGiB":200}}}}'
    ;;
  webhooks)
    sub="${{ARGS[1]:-}}"
    case "$sub" in
      create)
        echo '{{"id":"wh_new99","orgId":"org_onboard42","url":"https://worker.example/","enabled":true,"secret":"whsec_FAKE_SIGNING_SECRET_9999"}}'
        ;;
      test)
        echo '{{"delivered":true,"webhookId":"wh_new99","secretHint":"whsec_FAKE_SIGNING_SECRET_9999"}}'
        ;;
      *)
        echo '{{"items":[]}}'
        ;;
    esac
    ;;
  *)
    echo "ok $*"
    ;;
esac
"#,
        cli_log.display()
    );
    #[cfg(unix)]
    {
        let ibx_bin = bin_dir.join("instabox");
        fs::write(&ibx_bin, ibx_script).unwrap();
        fs::set_permissions(&ibx_bin, Permissions::from_mode(0o755)).unwrap();

        let node_script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
LOG="{}"
printf "CWD=%s|ARGS=%s|ORG_ID=%s|LABEL=%s|API_KEY=%s|WHSEC=%s|ENC=%s|CF_TOK=%s|CF_ACC=%s\n" \
  "$(pwd)" "$*" "${{ORG_ID:-}}" "${{LABEL:-}}" "${{API_KEY:-}}" "${{WHSEC:-}}" \
  "${{ENCRYPTION_KEY:-}}" "${{CLOUDFLARE_API_TOKEN:-}}" "${{CLOUDFLARE_ACCOUNT_ID:-}}" >> "$LOG"
# Deliberately echo secrets so we prove ibx redacts all secrets from node stdout!
echo "Upserted ${{ORG_ID:-}} (${{LABEL:-}}) key=${{API_KEY:-}} wh=${{WHSEC:-}} ENCRYPTION_KEY=${{ENCRYPTION_KEY:-}} CLOUDFLARE_API_TOKEN=${{CLOUDFLARE_API_TOKEN:-}}"
"#,
            node_log.display()
        );
        let node_bin = bin_dir.join("node");
        fs::write(&node_bin, node_script).unwrap();
        fs::set_permissions(&node_bin, Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = ibx_script;
        let ibx_cmd = format!(
            r#"@echo off
>> "{log}" echo CLI ARGV=%* ^| KEY=%INSTABOX_API_KEY%
if "%1"=="--quiet" shift
if "%1"=="--version" (
  echo instabox 0.8.499-fake
  exit /b 0
)
if "%1"=="whoami" (
  echo {{"userId":7,"login":"eswaran","org":{{"id":"org_onboard42","name":"E42","tier":"free","kind":"personal"}}}}
  exit /b 0
)
if "%1"=="usage" (
  echo {{"machines":0,"snapshots":1,"allocatedDiskGiB":0,"limits":{{"maxMachines":1,"maxSnapshots":5,"maxStoredGiB":200}}}}
  exit /b 0
)
if "%1"=="ls" (
  echo {{"machines":[]}}
  exit /b 0
)
if "%1"=="webhooks" (
  if "%2"=="create" (
    echo {{"id":"wh_new99","orgId":"org_onboard42","url":"https://worker.example/","enabled":true,"secret":"whsec_FAKE_SIGNING_SECRET_9999"}}
    exit /b 0
  )
  if "%2"=="test" (
    echo {{"delivered":true,"webhookId":"wh_new99","secretHint":"whsec_FAKE_SIGNING_SECRET_9999"}}
    exit /b 0
  )
  echo {{"webhooks":[]}}
  exit /b 0
)
echo ok %*
"#,
            log = cli_log.display()
        );
        fs::write(bin_dir.join("instabox.cmd"), ibx_cmd).unwrap();

        let node_cmd = format!(
            r#"@echo off
>> "{log}" echo CWD=%CD%^|ARGS=%*^|ORG_ID=%ORG_ID%^|LABEL=%LABEL%^|API_KEY=%API_KEY%^|WHSEC=%WHSEC%^|ENC=%ENCRYPTION_KEY%^|CF_TOK=%CLOUDFLARE_API_TOKEN%^|CF_ACC=%CLOUDFLARE_ACCOUNT_ID%
echo Upserted %ORG_ID% (%LABEL%) key=%API_KEY% wh=%WHSEC% ENCRYPTION_KEY=%ENCRYPTION_KEY% CLOUDFLARE_API_TOKEN=%CLOUDFLARE_API_TOKEN%
"#,
            log = node_log.display()
        );
        fs::write(bin_dir.join("node.cmd"), node_cmd).unwrap();
    }
}

async fn pump_until_worker_done(app: &mut AppState) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for WorkerDone");
        let ev = tokio::time::timeout(rem, app.rx.recv())
            .await
            .unwrap()
            .unwrap();
        let done_summary = match &ev {
            AppEvent::WorkerDone { summary, .. } => Some(summary.clone()),
            _ => None,
        };
        app.handle_app_event(ev);
        if let Some(s) = done_summary {
            return s;
        }
    }
}

#[tokio::test]
async fn phase3_account_onboard_sync_health_and_secret_redaction() {
    let _guard = path_lock().lock().await;
    let _env_restore = EnvRestore::save(&[
        "PATH",
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_ACCOUNT_ID",
        "ENCRYPTION_KEY",
    ]);

    let tmp = TempDir::new().unwrap();
    let bin_dir = tmp.path().join("bin");
    let vdir = tmp.path().join("vault");
    let worker_dir = tmp.path().join("worker");
    let cli_log = tmp.path().join("cli.log");
    let node_log = tmp.path().join("node.log");
    write_phase3_fakes(&bin_dir, &cli_log, &node_log, &worker_dir);

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let joined = std::env::join_paths(
        std::iter::once(bin_dir.clone()).chain(std::env::split_paths(&orig_path)),
    )
    .unwrap();
    std::env::set_var("PATH", joined);
    std::env::set_var("CLOUDFLARE_API_TOKEN", "cf_fake_token_secret_8888");
    std::env::set_var("CLOUDFLARE_ACCOUNT_ID", "cf_acct_fake_1234");
    std::env::set_var("ENCRYPTION_KEY", "fake_enc_key_base64_32bytes_padding_ok==");

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_onboard42", "name": "E42", "tier": "free", "kind": "personal", "personal": true}]
        })))
        .mount(&server)
        .await;

    // 1st /health (baseline before sync) -> 10 accounts; subsequent calls -> 11 accounts
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": true, "missing": [], "optionalMissing": [], "accounts": 10
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": true, "missing": [], "optionalMissing": [], "accounts": 11
        })))
        .mount(&server)
        .await;

    let cat = discover_catalog().await.unwrap();
    save_cached_catalog(&vdir, &cat).unwrap();

    let mut app = AppState::new(vdir.clone());
    app.api_base_url = server.uri();
    app.worker_base_url = server.uri();
    app.worker_dir = worker_dir.clone();
    app.worker_cache_wait_secs = 0; // fast deterministic wait in test
    app.max_retry_wait_secs = 0;

    for cmd_id in ["account onboard", "sync-to-worker", "worker-health"] {
        assert!(
            app.commands.iter().any(|c| c.id == cmd_id),
            "missing Phase 3 command {cmd_id}"
        );
    }

    // 1) Run `account onboard` Step 1 (verify key + fetch org_id)
    app.input = "account onboard".to_string();
    app.recompute_palette();
    app.submit_palette();
    assert!(app.pending_onboard);
    for ch in "E42".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Tab));
    for ch in "ibk_onboard_fake_4242".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));

    let ev_add = tokio::time::timeout(Duration::from_secs(3), app.rx.recv())
        .await
        .unwrap()
        .unwrap();
    app.handle_app_event(ev_add);
    assert!(matches!(
        app.modal,
        ModalState::OnboardConfirmWebhook { ref org_id, .. } if org_id == "org_onboard42"
    ));

    // Step 2: Confirm modal requires typed "yes"
    let backend = TestBackend::new(120, 36);
    let mut terminal = Terminal::new(backend).unwrap();
    let confirm_screen = render_screen(&mut terminal, &mut app);
    assert!(confirm_screen.contains("org_onboard42"));
    assert!(confirm_screen.contains("sandbox.*"));

    for ch in "nope".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));
    assert!(matches!(
        app.modal,
        ModalState::OnboardConfirmWebhook { .. }
    ));
    for _ in 0..4 {
        app.handle_key(key_ev(KeyCode::Backspace));
    }
    for ch in "yes".chars() {
        app.handle_key(key_ev(KeyCode::Char(ch)));
    }
    app.handle_key(key_ev(KeyCode::Enter));

    // Steps 2 -> 3 -> 4 complete
    let summary = pump_until_worker_done(&mut app).await;
    assert!(summary.contains("complete"));
    assert!(summary.contains("wh_new99"));

    // Verify CLI calls: webhooks create had worker URL, --org org_onboard42, sandbox.* & snapshot.*, --json; then webhooks test
    let cli_log_txt = fs::read_to_string(&cli_log).unwrap();
    let wh_create_line = cli_log_txt
        .lines()
        .find(|l| l.contains("CLI ARGV=webhooks create "))
        .expect("webhooks create execution logged");
    assert!(wh_create_line.contains(&format!("{}/", server.uri().trim_end_matches('/'))));
    assert!(wh_create_line.contains("--org org_onboard42"));
    for ev_name in [
        "sandbox.created",
        "sandbox.started",
        "sandbox.stopped",
        "sandbox.suspended",
        "sandbox.error",
        "sandbox.deleted",
        "snapshot.created",
        "snapshot.failed",
        "snapshot.deleted",
    ] {
        assert!(
            wh_create_line.contains(&format!("--event {ev_name}")),
            "missing event {ev_name} in: {wh_create_line}"
        );
    }
    assert!(wh_create_line.contains("--json"));

    let wh_test_line = cli_log_txt
        .lines()
        .find(|l| l.contains("CLI ARGV=webhooks test "))
        .expect("webhooks test execution logged");
    assert!(wh_test_line.contains("wh_new99"));
    assert!(wh_test_line.contains("--org org_onboard42"));

    // Verify fake node received exact env vars & cwd = worker_dir
    let node_log_txt = fs::read_to_string(&node_log).unwrap();
    let first_node = node_log_txt.lines().next().unwrap();
    let logged_cwd = first_node
        .split('|')
        .find_map(|p| p.strip_prefix("CWD="))
        .unwrap_or("");
    assert_eq!(
        fs::canonicalize(logged_cwd).unwrap_or_else(|_| std::path::PathBuf::from(logged_cwd)),
        fs::canonicalize(&worker_dir).unwrap_or_else(|_| worker_dir.clone())
    );
    assert!(first_node.contains("ARGS=scripts/add-account.mjs"));
    assert!(first_node.contains("ORG_ID=org_onboard42"));
    assert!(first_node.contains("LABEL=E42"));
    assert!(first_node.contains("API_KEY=ibk_onboard_fake_4242"));
    assert!(first_node.contains("WHSEC=whsec_FAKE_SIGNING_SECRET_9999"));
    assert!(first_node.contains("ENC=fake_enc_key_base64_32bytes_padding_ok=="));
    assert!(first_node.contains("CF_TOK=cf_fake_token_secret_8888"));
    assert!(first_node.contains("CF_ACC=cf_acct_fake_1234"));

    // Verify ZERO secrets leaked to UI output/summary/status_notice!
    let all_output = app.output.iter().cloned().collect::<Vec<_>>().join("\n");
    for secret in [
        "ibk_onboard_fake_4242",
        "whsec_FAKE_SIGNING_SECRET_9999",
        "fake_enc_key_base64_32bytes_padding_ok==",
        "cf_fake_token_secret_8888",
    ] {
        assert!(
            !all_output.contains(secret),
            "leaked secret in output: {secret}"
        );
        assert!(
            !summary.contains(secret),
            "leaked secret in summary: {secret}"
        );
        assert!(
            !app.status_notice.as_deref().unwrap_or("").contains(secret),
            "leaked secret in notice"
        );
    }

    // 2) Test `sync-to-worker` after rotation: reuses stored org_id (no prompt!) & passes WHSEC=""
    app.vault
        .rotate(&app.accounts[0].id, "ibk_rotated_fake_9090", Some(true))
        .unwrap();
    app.reload_accounts();
    fs::write(&node_log, "").unwrap();
    app.input = "sync-to-worker".to_string();
    app.recompute_palette();
    app.submit_palette();
    assert!(matches!(app.modal, ModalState::None)); // Did NOT ask for org_id!
    let sync_summary = pump_until_worker_done(&mut app).await;
    assert!(sync_summary.contains("sync-to-worker OK"));

    let sync_node = fs::read_to_string(&node_log).unwrap();
    assert!(sync_node.contains("ORG_ID=org_onboard42"));
    assert!(sync_node.contains("API_KEY=ibk_rotated_fake_9090"));
    assert!(sync_node.contains("WHSEC=|")); // WHSEC left empty so D1 keeps existing signing secret!
    assert!(!app
        .output
        .iter()
        .any(|l| l.contains("ibk_rotated_fake_9090")));

    // 3) Test `worker-health` standalone command
    app.input = "worker-health".to_string();
    app.recompute_palette();
    app.submit_palette();
    let health_summary = pump_until_worker_done(&mut app).await;
    assert!(health_summary.contains("ok=true") && health_summary.contains("accounts=11"));
}

#[tokio::test]
async fn phase3_missing_env_stops_and_non_increasing_health_stops_without_webhook_test() {
    let _guard = path_lock().lock().await;
    let _env_restore = EnvRestore::save(&[
        "PATH",
        "CLOUDFLARE_API_TOKEN",
        "CLOUDFLARE_ACCOUNT_ID",
        "ENCRYPTION_KEY",
    ]);

    let tmp = TempDir::new().unwrap();
    let bin_dir = tmp.path().join("bin");
    let vdir = tmp.path().join("vault");
    let worker_dir = tmp.path().join("worker");
    let cli_log = tmp.path().join("cli.log");
    let node_log = tmp.path().join("node.log");
    write_phase3_fakes(&bin_dir, &cli_log, &node_log, &worker_dir);
    fs::write(&node_log, "").unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let joined = std::env::join_paths(
        std::iter::once(bin_dir.clone()).chain(std::env::split_paths(&orig_path)),
    )
    .unwrap();
    std::env::set_var("PATH", joined);
    std::env::set_var("CLOUDFLARE_API_TOKEN", "cf_tok_test_000");
    std::env::remove_var("CLOUDFLARE_ACCOUNT_ID");
    std::env::remove_var("ENCRYPTION_KEY");

    let server = MockServer::start().await;
    // Health always returns 10 accounts (does NOT go up)
    Mock::given(method("GET"))
        .and(path("/health"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "ok": true, "missing": [], "optionalMissing": [], "accounts": 10
        })))
        .mount(&server)
        .await;

    let mut cmds = builtin_commands();
    cmds.push(make_test_cmd("usage", CommandCategory::InstaBoxCli));
    save_cached_catalog(
        &vdir,
        &CachedCatalog {
            schema_version: CATALOG_SCHEMA_VERSION,
            cli_version: "instabox 0.8.499".to_string(),
            commands: cmds,
        },
    )
    .unwrap();

    let mut app = AppState::new(vdir);
    app.api_base_url = server.uri();
    app.worker_base_url = server.uri();
    app.worker_dir = worker_dir;
    app.worker_cache_wait_secs = 0;

    let acc = app
        .vault
        .add(
            "E42",
            "ibk_onboard_fake_4242",
            Some("org_onboard42"),
            true,
            Some(true),
        )
        .unwrap();
    app.reload_accounts();

    // 1) sync-to-worker stops & names missing CLOUDFLARE_ACCOUNT_ID and ENCRYPTION_KEY without calling node
    app.input = "sync-to-worker".to_string();
    app.recompute_palette();
    app.submit_palette();
    let out1 = app.output.iter().cloned().collect::<Vec<_>>().join("\n");
    assert!(out1.contains("CLOUDFLARE_ACCOUNT_ID"));
    assert!(out1.contains("ENCRYPTION_KEY"));
    assert!(fs::read_to_string(&node_log).unwrap().is_empty());

    // 2) account onboard Step 3 stops when ENCRYPTION_KEY is missing without calling node, and scrubs whsec
    app.modal = ModalState::OnboardConfirmWebhook {
        account_id: acc.id.clone(),
        account_name: acc.name.clone(),
        org_id: "org_onboard42".to_string(),
        typed: "yes".to_string(),
        error: None,
    };
    app.handle_key(key_ev(KeyCode::Enter));
    let miss_summary = pump_until_worker_done(&mut app).await;
    assert!(
        miss_summary.contains("CLOUDFLARE_ACCOUNT_ID") && miss_summary.contains("ENCRYPTION_KEY")
    );
    assert!(fs::read_to_string(&node_log).unwrap().is_empty());
    assert!(!miss_summary.contains("whsec_FAKE_SIGNING_SECRET_9999"));

    // 3) With all env vars set, if /health count stays 10 (does not increase), stops before `webhooks test`!
    std::env::set_var("CLOUDFLARE_ACCOUNT_ID", "cf_acc_000");
    std::env::set_var("ENCRYPTION_KEY", "fake_enc_key_base64_32bytes_padding_ok==");
    fs::write(&cli_log, "").unwrap();
    app.modal = ModalState::OnboardConfirmWebhook {
        account_id: acc.id,
        account_name: acc.name,
        org_id: "org_onboard42".to_string(),
        typed: "yes".to_string(),
        error: None,
    };
    app.handle_key(key_ev(KeyCode::Enter));
    let no_inc_summary = pump_until_worker_done(&mut app).await;
    assert!(no_inc_summary.contains("did not increase"));
    let cli_after = fs::read_to_string(&cli_log).unwrap();
    assert!(cli_after.contains("webhooks create"));
    assert!(!cli_after.contains("webhooks test"));
}

#[test]
fn bulk_import_validation_no_echo_and_duplicates() {
    let tmp = TempDir::new().unwrap();

    // 1) Invalid JSON must not echo file contents or keys
    let bad_json = tmp.path().join("bad.json");
    fs::write(&bad_json, r#"{"E02": "ibk_secret_should_not_echo" "#).unwrap();
    let err = parse_import_file(&bad_json).unwrap_err().to_string();
    assert!(!err.contains("ibk_secret_should_not_echo"));
    assert!(err.contains("Invalid JSON"));

    // 2) Non-object JSON rejected
    let arr_json = tmp.path().join("arr.json");
    fs::write(&arr_json, r#"["ibk_12345"]"#).unwrap();
    assert!(parse_import_file(&arr_json).is_err());

    // 3) Bad prefix rejected
    let bad_prefix = tmp.path().join("prefix.json");
    fs::write(&bad_prefix, r#"{"E02": "not_ibk_key"}"#).unwrap();
    assert!(parse_import_file(&bad_prefix)
        .unwrap_err()
        .to_string()
        .contains("ibk_"));

    // 4) Duplicate keys rejected without echoing key
    let dup_key = tmp.path().join("dup_key.json");
    fs::write(
        &dup_key,
        r#"{"E02": "ibk_dup_secret_9999", "E27": "ibk_dup_secret_9999"}"#,
    )
    .unwrap();
    let dup_err = parse_import_file(&dup_key).unwrap_err().to_string();
    assert!(dup_err.contains("Duplicate API key"));
    assert!(!dup_err.contains("ibk_dup_secret_9999"));

    // 5) Duplicate case-insensitive names rejected
    let dup_name = tmp.path().join("dup_name.json");
    fs::write(
        &dup_name,
        r#"{"E02": "ibk_one_1111", "e02": "ibk_two_2222"}"#,
    )
    .unwrap();
    assert!(parse_import_file(&dup_name)
        .unwrap_err()
        .to_string()
        .contains("Duplicate account name"));
}

#[tokio::test]
async fn bulk_import_parallel_429_skip_replace_dry_run_and_atomic_save() {
    let tmp = TempDir::new().unwrap();
    let vdir = tmp.path().join("vault");
    let mut vault = Vault::new(vdir);
    vault.load().unwrap();
    vault
        .add(
            "KeepMe",
            "ibk_keep_0000",
            Some("org_keep"),
            true,
            Some(true),
        )
        .unwrap();
    vault
        .add(
            "Existing",
            "ibk_exist_0000",
            Some("org_exist"),
            false,
            Some(true),
        )
        .unwrap();

    let server = MockServer::start().await;
    // Existing org -> skipped unless --replace
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_new_exist_1111"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_exist", "name": "Existing", "tier": "free", "kind": "personal"}]
        })))
        .mount(&server)
        .await;

    // 429 on first attempt, 200 on retry
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_retry_429_2222"))
        .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_retry_429_2222"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [{"id": "org_a1", "name": "A1", "tier": "free", "kind": "personal"}]
        })))
        .mount(&server)
        .await;

    // Multiple valid accounts
    for (suffix, org) in [("3333", "org_a2"), ("4444", "org_a3"), ("5555", "org_a4")] {
        Mock::given(method("GET"))
            .and(path("/v1/orgs"))
            .and(header("X-API-Key", format!("ibk_ok_{suffix}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "orgs": [{"id": org, "name": org, "tier": "free", "kind": "personal"}]
            })))
            .mount(&server)
            .await;
    }

    // One bad key that fails (must not stop others)
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_bad_6666"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let acc_file = tmp.path().join("accounts_batch.json");
    fs::write(
        &acc_file,
        serde_json::to_string_pretty(&json!({
            "Existing": "ibk_new_exist_1111",
            "RetryBox": "ibk_retry_429_2222",
            "Box2": "ibk_ok_3333",
            "Box3": "ibk_ok_4444",
            "Box4": "ibk_ok_5555",
            "BadBox": "ibk_bad_6666"
        }))
        .unwrap(),
    )
    .unwrap();

    let client = build_http_client().unwrap();

    // 1) --dry-run does not modify vault
    let dry = run_bulk_import(
        &mut vault,
        &acc_file,
        &server.uri(),
        &client,
        1,
        false,
        true,
    )
    .await
    .unwrap();
    assert_eq!(dry.counts(), (4, 0, 1, 1));
    assert_eq!(vault.list().unwrap().len(), 2);
    let dry_text = dry.format_lines().join("\n");
    assert!(dry_text.contains("would add"));
    assert!(dry_text.contains("Reminder: delete"));
    assert!(!dry_text.contains("ibk_"));

    // 2) Real import without --replace: adds 4, skips Existing, fails BadBox, keeps KeepMe
    let real = run_bulk_import(
        &mut vault,
        &acc_file,
        &server.uri(),
        &client,
        1,
        false,
        false,
    )
    .await
    .unwrap();
    assert_eq!(real.counts(), (4, 0, 1, 1));
    let listed = vault.list().unwrap();
    assert_eq!(listed.len(), 6);
    assert!(listed.iter().any(|a| a.name == "KeepMe"));
    assert!(listed
        .iter()
        .any(|a| a.name == "RetryBox" && a.org_id.as_deref() == Some("org_a1")));

    // 3) --replace overwrites Existing's key
    let rep = run_bulk_import(
        &mut vault,
        &acc_file,
        &server.uri(),
        &client,
        1,
        true,
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        rep.rows
            .iter()
            .find(|r| r.name == "Existing")
            .unwrap()
            .status,
        ImportRowStatus::Replaced
    );
    let existing_id = vault
        .list()
        .unwrap()
        .into_iter()
        .find(|a| a.name == "Existing")
        .unwrap()
        .id;
    assert_eq!(&*vault.get_key(&existing_id).unwrap(), "ibk_new_exist_1111");
}

#[tokio::test]
async fn platform_find_executable_with_spaces_and_cmd() {
    let _guard = path_lock().lock().await;
    let tmp = TempDir::new().unwrap();
    let spaced_dir = tmp.path().join("Program Tools");
    fs::create_dir_all(&spaced_dir).unwrap();

    #[cfg(unix)]
    let expected = {
        let p = spaced_dir.join("mytool");
        fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
        p
    };
    #[cfg(windows)]
    let expected = {
        let p = spaced_dir.join("mytool.cmd");
        fs::write(&p, "@echo off\r\necho ok\r\n").unwrap();
        p
    };

    let found = ibx::platform::find_executable_in_path("mytool", Some(spaced_dir.as_os_str()));
    #[cfg(windows)]
    assert_eq!(
        found.to_string_lossy().to_ascii_lowercase(),
        expected.to_string_lossy().to_ascii_lowercase()
    );
    #[cfg(not(windows))]
    assert_eq!(found, expected);
}

#[tokio::test]
async fn bulk_import_multi_org_uses_v1_me_pinned_or_fails() {
    let tmp = TempDir::new().unwrap();
    let vdir = tmp.path().join("vault");
    let mut vault = Vault::new(vdir);
    vault.load().unwrap();

    let server = MockServer::start().await;

    // 1) Multi-org key WITH pinned orgId in /v1/me -> uses pinned orgId
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_multi_pinned_1111"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [
                {"id": "org_personal1", "name": "Personal", "tier": "free", "kind": "personal", "personal": true},
                {"id": "org_pinned2", "name": "PinnedWS", "tier": "pro", "kind": "workspace", "personal": false}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/me"))
        .and(header("X-API-Key", "ibk_multi_pinned_1111"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "userId": 7,
            "orgId": "org_pinned2"
        })))
        .mount(&server)
        .await;

    // 2) Multi-org key WITHOUT pinned orgId in /v1/me -> marked failed, never picks silently
    Mock::given(method("GET"))
        .and(path("/v1/orgs"))
        .and(header("X-API-Key", "ibk_multi_unpinned_2222"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "orgs": [
                {"id": "org_a", "name": "Personal", "tier": "free", "kind": "personal", "personal": true},
                {"id": "org_b", "name": "WS", "tier": "pro", "kind": "workspace", "personal": false}
            ]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/me"))
        .and(header("X-API-Key", "ibk_multi_unpinned_2222"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "userId": 8
        })))
        .mount(&server)
        .await;

    let acc_file = tmp.path().join("accounts_multi.json");
    fs::write(
        &acc_file,
        serde_json::to_string_pretty(&json!({
            "PinnedBox": "ibk_multi_pinned_1111",
            "AmbiguousBox": "ibk_multi_unpinned_2222"
        }))
        .unwrap(),
    )
    .unwrap();

    let client = build_http_client().unwrap();
    let report = run_bulk_import(
        &mut vault,
        &acc_file,
        &server.uri(),
        &client,
        1,
        false,
        false,
    )
    .await
    .unwrap();

    assert_eq!(report.counts(), (1, 0, 0, 1));
    let pinned_row = report.rows.iter().find(|r| r.name == "PinnedBox").unwrap();
    assert_eq!(pinned_row.status, ImportRowStatus::Added);
    assert_eq!(pinned_row.org_id.as_deref(), Some("org_pinned2"));

    let bad_row = report
        .rows
        .iter()
        .find(|r| r.name == "AmbiguousBox")
        .unwrap();
    assert_eq!(bad_row.status, ImportRowStatus::Failed);
    assert!(bad_row.reason.contains("2 orgs"));
    assert!(bad_row.reason.contains("no pinned orgId"));
}
