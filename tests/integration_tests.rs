use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::Mutex;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use ibx::app::{AppState, ModalState};
use ibx::catalog::{
    build_catalog_command, build_catalog_command_with_parent, builtin_commands, discover_catalog,
    parse_help_text, save_cached_catalog, ArgKind, CachedCatalog, CatalogCommand, CommandCategory,
    CATALOG_SCHEMA_VERSION,
};
use ibx::fuzzy::{filter_commands, make_matcher, HistoryStore};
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
        app.last_palette_ms <= 5.0,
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
        app.last_hint_ms <= 1.0,
        "Hint render took {:.3}ms (> 1ms)",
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
    let bin = dir.join("instabox");
    fs::write(&bin, script).unwrap();
    fs::set_permissions(&bin, Permissions::from_mode(0o755)).unwrap();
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
    std::env::set_var("PATH", format!("{}:{orig_path}", fake_bin.display()));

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
    assert!(first_paint_ms <= 50.0);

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
    assert!(sw_ms <= 20.0);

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
