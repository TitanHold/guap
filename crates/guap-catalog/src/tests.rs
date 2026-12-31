use super::*;

#[test]
fn offline_catalog_discovers_all_10_suites_and_enforces_safety_gates() {
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    assert_eq!(cat.suites().len(), 10);
    assert_eq!(cat.ready_suite_count(), 10);
    assert!(cat.total_readonly_tools() >= 20);
    assert!(cat.total_mutating_tools() >= 5);

    // Ranked search caps results and respects read_only_only
    let matches = cat.search_tools("smart disk", None, None, true, 5);
    assert!(!matches.is_empty());
    assert_eq!(matches[0].qualified_id, "fs2rust/disk_smart_view");

    // Read-only call succeeds on read-only tool
    let ro = cat
        .call_tool("fs2rust/disk_smart_view", &json!({}), ToolExecMode::ReadOnly)
        .expect("read-only tool succeeds");
    assert!(ro.simulated);
    assert_eq!(ro.exec_mode, "read_only");

    // Read-only gateway MUST block mutating tool!
    let err = cat
        .call_tool(
            "sys2rust/hw_service_control",
            &json!({ "confirm_destructive": true }),
            ToolExecMode::ReadOnly,
        )
        .expect_err("mutating tool must be refused in ReadOnly mode");
    assert!(err.to_string().contains("safety refusal"));

    // DryRunPreview succeeds on mutating tool
    let preview = cat
        .call_tool(
            "sys2rust/hw_service_control",
            &json!({ "target": "Spooler" }),
            ToolExecMode::DryRunPreview,
        )
        .expect("dry run preview succeeds");
    assert_eq!(preview.payload["dry_run"], json!(true));

    // TableProviders work cleanly
    let providers = SuiteCatalog::table_providers(cat);
    assert_eq!(providers.len(), 2);
    let suites_data = providers[0].query(&TableQuery::default()).unwrap();
    assert_eq!(suites_data.total_rows, 10);
}

#[test]
fn prefers_release_binaries_and_reads_portable_suite_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    let spec = &KNOWN_SUITES[6]; // mail2rust
    let dbg_dir = ws.join(spec.repo_dir).join("target").join("debug");
    let rel_dir = ws.join(spec.repo_dir).join("target").join("release");
    fs::create_dir_all(&dbg_dir).unwrap();
    fs::create_dir_all(&rel_dir).unwrap();

    let bin_file = exe_filename(spec.mcp_bin);
    fs::write(rel_dir.join(&bin_file), b"release").unwrap();
    std::thread::sleep(Duration::from_millis(20));
    fs::write(dbg_dir.join(&bin_file), b"debug-newer").unwrap();

    // prefer_release = true selects release even when debug has newer mtime
    let rel_launch = locate_suite_mcp_binary(Some(ws), spec, true).expect("release launch");
    assert!(rel_launch.program.ends_with(Path::new("release").join(&bin_file)));

    // Portable layout reads suites/<suite_id>/metadata.json and isolates discovery
    let port = ws.join("portable");
    let suite_port = port.join("suites").join(spec.suite_id);
    fs::create_dir_all(&suite_port).unwrap();
    fs::write(port.join("guap-portable.marker"), b"guap-portable v0.1.0\n").unwrap();
    fs::write(suite_port.join(&bin_file), b"portable-bin").unwrap();
    fs::write(
        suite_port.join("metadata.json"),
        r#"{"version":"3.5.0","description":"Portable PST engine"}"#,
    )
    .unwrap();

    let meta = read_suite_metadata(Some(&port), spec).expect("portable metadata");
    assert_eq!(meta["version"], json!("3.5.0"));
    assert_eq!(meta["description"], json!("Portable PST engine"));

    let port_launch = locate_suite_mcp_binary(Some(&port), spec, true).expect("portable launch");
    assert_eq!(port_launch.program, suite_port.join(&bin_file));

    // Missing suite in portable layout must NOT leak to host PATH
    let absent_spec = &KNOWN_SUITES[0];
    assert!(locate_suite_mcp_binary(Some(&port), absent_spec, true).is_none());
}

#[test]
fn parse_metadata_v2_tools_respects_mutating_action_even_when_actions_present() {
    let spec = &KNOWN_SUITES[1]; // net2rust
    let meta = json!({
        "tools": [
            { "id": "sockets.ports", "title": "Active Ports", "mutatingAction": true },
            { "id": "sockets.tcplog", "title": "TCP Log", "mutatingAction": false },
            { "id": "sockets.unannotated", "title": "Unannotated Tool" },
            { "id": "explicit.mut", "title": "Explicit RO False", "readOnly": false }
        ],
        "actions": [
            { "id": "action.close_tcp", "title": "Close TCP Socket" }
        ]
    });
    let parsed = parse_metadata_v2_tools(spec, &meta);
    assert_eq!(parsed.len(), 5);
    assert!(
        !parsed[0].read_only,
        "mutatingAction=true must be respected even when actions[] exists"
    );
    assert!(parsed[1].read_only);
    assert!(
        parsed[2].read_only,
        "unannotated tool defaults to RO when actions[] exists"
    );
    assert!(!parsed[3].read_only);
    assert!(!parsed[4].read_only);
    assert!(!parsed[4].supports_dry_run_arg);

    // Strict dry_run schema type check: missing type or non-boolean type must NOT qualify
    let loose_missing_type = parse_raw_tool(
        spec,
        &json!({
            "name": "mut_a",
            "inputSchema": { "type": "object", "properties": { "dry_run": {} } }
        }),
    )
    .unwrap();
    assert!(!loose_missing_type.supports_dry_run_arg);
    let loose_array_type = parse_raw_tool(
        spec,
        &json!({
            "name": "mut_b",
            "inputSchema": { "type": "object", "properties": { "dry_run": { "type": ["string", "null"] } } }
        }),
    )
    .unwrap();
    assert!(!loose_array_type.supports_dry_run_arg);
    let strict_bool = parse_raw_tool(
        spec,
        &json!({
            "name": "mut_c",
            "inputSchema": { "type": "object", "properties": { "dry_run": { "type": "boolean" } } }
        }),
    )
    .unwrap();
    assert!(strict_bool.supports_dry_run_arg);
}

#[test]
fn infer_read_only_fails_closed_and_prioritizes_mutating_verbs() {
    let sys_spec = &KNOWN_SUITES[0];
    let chrome_spec = &KNOWN_SUITES[5];

    // Mutating verbs take precedence over read-only nouns like "profiles" or "status"
    assert_eq!(infer_read_only(sys_spec, "delete_profiles", &json!({})), (false, true));
    assert_eq!(infer_read_only(sys_spec, "update_status", &json!({})), (false, true));
    assert_eq!(infer_read_only(sys_spec, "restart_service", &json!({})), (false, true));
    assert_eq!(infer_read_only(sys_spec, "flush_dns", &json!({})), (false, true));
    assert_eq!(infer_read_only(sys_spec, "restore_backup", &json!({})), (false, true));
    // Unannotated unknown tool fails closed
    assert_eq!(infer_read_only(sys_spec, "mystery_op", &json!({})), (false, true));
    // Substring collisions with short read-only hints ("get", "info", "list") must NOT bypass fail-closed
    assert_eq!(infer_read_only(sys_spec, "target_nuke", &json!({})), (false, true));
    assert_eq!(infer_read_only(sys_spec, "reinforce_policy", &json!({})), (false, true));
    assert_eq!(
        infer_read_only(sys_spec, "run_preview_attack", &json!({})),
        (false, true)
    );
    // Contradictory annotations with destructiveHint=true fail closed
    assert_eq!(
        infer_read_only(
            sys_spec,
            "weird_tool",
            &json!({ "annotations": { "readOnlyHint": true, "destructiveHint": true } })
        ),
        (false, true)
    );
    // Explicit dry_run / preview stays read-only
    assert_eq!(
        infer_read_only(sys_spec, "android2rust_dry_run", &json!({})),
        (true, false)
    );
    // chrome2rust honors explicit destructive annotations rather than assuming all RO
    assert_eq!(
        infer_read_only(
            chrome_spec,
            "chrome2rust_cache_extract",
            &json!({ "annotations": { "readOnlyHint": false, "destructiveHint": true } })
        ),
        (false, true)
    );

    // parse_metadata_v2_tools without actions/readOnly/mutatingAction fails closed on unannotated tools
    let unannotated_meta = json!({
        "tools": [
            { "id": "mystery_op", "title": "Unannotated" },
            { "id": "list_items", "title": "List items" }
        ]
    });
    let parsed = parse_metadata_v2_tools(sys_spec, &unannotated_meta);
    assert!(!parsed[0].read_only);
    assert!(parsed[1].read_only);
}

#[test]
fn dry_run_preview_never_injects_confirm_destructive() {
    let cat = SuiteCatalog::discover(CatalogConfig::offline());
    let preview = cat
        .call_tool(
            "sys2rust/hw_service_control",
            &json!({ "target": "Spooler", "confirm_destructive": true }),
            ToolExecMode::DryRunPreview,
        )
        .expect("dry run preview succeeds");
    assert_eq!(preview.payload["dry_run"], json!(true));
    assert!(preview.payload["arguments"].get("confirm_destructive").is_none());

    // In Live mode, a mutating tool without native supports_dry_run_arg synthesizes a preview
    // without spawning any child binary and never retains confirm_destructive.
    let tmp = tempfile::tempdir().unwrap();
    let meta_dir = tmp.path().join("sys2rust");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::write(
        meta_dir.join("metadata.json"),
        r#"{"version":"0.1.0","tools":[{"id":"nuke_target","readOnly":false}]}"#,
    )
    .unwrap();
    let live_cat = SuiteCatalog::discover(CatalogConfig {
        mode: CatalogMode::Live,
        workspace_root: Some(tmp.path().to_path_buf()),
        call_timeout: Duration::from_secs(2),
        prefer_suite_offline_flag: false,
        prefer_release_binaries: false,
        rollback_dir: None,
        protected_roots: Vec::new(),
    });
    let synth = live_cat
        .call_tool(
            "sys2rust/nuke_target",
            &json!({ "confirm_destructive": true }),
            ToolExecMode::DryRunPreview,
        )
        .expect("synthesized dry-run preview without child spawn");
    assert!(synth.simulated);
    assert_eq!(synth.payload["dry_run"], json!(true));
    assert!(synth.payload["planned_arguments"].get("confirm_destructive").is_none());

    // ReadOnly downstream flag builder must never include --allow-mutating or --dry-run-only;
    // DryRunPreview prefers --dry-run-only; ApprovedMutating passes --allow-mutating.
    let sys_suite = cat.get_suite("sys2rust").unwrap();
    let ro_flags = build_downstream_extra_flags(sys_suite, false, ToolExecMode::ReadOnly);
    assert!(!ro_flags.contains(&"--allow-mutating".to_string()));
    assert!(!ro_flags.contains(&"--dry-run-only".to_string()));
    let dry_flags = build_downstream_extra_flags(sys_suite, false, ToolExecMode::DryRunPreview);
    assert!(dry_flags.contains(&"--dry-run-only".to_string()));
    assert!(!dry_flags.contains(&"--allow-mutating".to_string()));
    let mut_flags = build_downstream_extra_flags(sys_suite, false, ToolExecMode::ApprovedMutating);
    assert!(mut_flags.contains(&"--allow-mutating".to_string()));
}

#[test]
#[cfg_attr(miri, ignore = "spawns python subprocess; verified natively")]
fn stdio_subprocess_drains_large_stderr_without_deadlock() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("chatty_mcp.py");
        // Writes 200 KiB to stderr (exceeding 64 KiB Linux pipe buffer) before answering id=2
        fs::write(
                &script,
                r#"#!/usr/bin/env python3
import json, sys
sys.stderr.write("X" * 200000 + "\n")
sys.stderr.flush()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") == 2:
        resp = {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "{\"ok\":true}"}], "isError": False}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#,
            )
            .unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();
        if let Some(py) = find_on_path("python3") {
            let launch = McpLaunchSpec {
                program: py,
                prefix_args: vec![script.display().to_string()],
            };
            let res =
                invoke_mcp_stdio_call(&launch, &[], "demo", &json!({}), Duration::from_secs(5)).unwrap_or_else(|e| {
                    match e {
                        StdioCallError::Timeout(ms) => panic!("deadlocked on stderr after {ms}ms"),
                        StdioCallError::JsonRpc { code, message } => {
                            panic!("unexpected JSON-RPC error {code}: {message}")
                        }
                        StdioCallError::Other(m) => panic!("unexpected error: {m}"),
                    }
                });
            assert_eq!(res["ok"], json!(true));
        }
    }
}

#[test]
fn discovers_mail2mail_repo_dir_and_legacy_all2pst_fallback() {
    let spec = KNOWN_SUITES
        .iter()
        .find(|s| s.suite_id == "mail2mail")
        .expect("mail2mail spec");
    assert_eq!(spec.repo_dir, "mail2mail");

    // Primary `mail2mail/` layout
    let tmp_primary = tempfile::tempdir().unwrap();
    let m2m_dir = tmp_primary.path().join("mail2mail");
    fs::create_dir_all(&m2m_dir).unwrap();
    fs::write(m2m_dir.join("mail2mcp.py"), "# stub\n").unwrap();
    fs::write(
        m2m_dir.join("metadata.json"),
        r#"{"version":"2.3.0","description":"mail2mail"}"#,
    )
    .unwrap();

    let meta_primary = read_suite_metadata(Some(tmp_primary.path()), spec).expect("primary metadata");
    assert_eq!(meta_primary["version"], json!("2.3.0"));
    if let Some(launch) = locate_suite_mcp_binary(Some(tmp_primary.path()), spec, false) {
        assert!(launch.prefix_args.iter().any(|a| a.contains("mail2mail")));
    }

    // Legacy `all2pst/` fallback when `mail2mail/` is absent
    let tmp_legacy = tempfile::tempdir().unwrap();
    let legacy_dir = tmp_legacy.path().join("all2pst");
    fs::create_dir_all(&legacy_dir).unwrap();
    fs::write(legacy_dir.join("mail2mcp.py"), "# legacy stub\n").unwrap();
    fs::write(
        legacy_dir.join("metadata.json"),
        r#"{"version":"2.2.0","description":"legacy"}"#,
    )
    .unwrap();

    let meta_legacy = read_suite_metadata(Some(tmp_legacy.path()), spec).expect("legacy metadata");
    assert_eq!(meta_legacy["version"], json!("2.2.0"));
    if let Some(launch) = locate_suite_mcp_binary(Some(tmp_legacy.path()), spec, false) {
        assert!(launch.prefix_args.iter().any(|a| a.contains("all2pst")));
    }
}

#[test]
fn mail2mail_runtime_degrades_gracefully_to_mail2rust() {
    let offline_status = probe_mail2mail_runtime(true);
    assert!(!offline_status.python_available);
    assert!(!offline_status.pywin32_available);
    assert!(offline_status.status_label.starts_with("optional/unavailable"));
    assert_eq!(offline_status.fallback_suite, "mail2rust");

    let no_com = evaluate_mail2mail_runtime(true, false);
    assert!(no_com.python_available);
    assert!(!no_com.pywin32_available);
    assert!(no_com.status_label.contains("optional/unavailable"));
    assert_eq!(no_com.fallback_suite, "mail2rust");

    let full = evaluate_mail2mail_runtime(true, true);
    assert!(full.status_label.starts_with("available"));
}

#[test]
fn parses_target_metadata_from_metadata_json_and_filters_by_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let sys_dir = tmp.path().join("sys2rust");
    fs::create_dir_all(&sys_dir).unwrap();
    fs::write(
        sys_dir.join("metadata.json"),
        r#"{
                "version": "0.2.0",
                "description": "Sys2Rust test suite",
                "target_mode": "dual",
                "supported_os": ["windows", "linux"],
                "requires_elevation_live": false,
                "offline_args": ["--offline"],
                "tools": [
                    {
                        "id": "hw_battery",
                        "readOnly": true,
                        "summary": "Live battery telemetry",
                        "target_mode": "live-host",
                        "is_mutating": false,
                        "offline_args": [],
                        "supported_os": ["windows"],
                        "requires_elevation_live": true,
                        "unavailable_reason_offline": "Requires live SMBIOS/ACPI battery IOCTL."
                    },
                    {
                        "id": "hive_offline_scan",
                        "readOnly": true,
                        "summary": "Offline hive scanner",
                        "target_mode": "offline-artifact",
                        "is_mutating": false,
                        "offline_args": ["--hive", "--evidence-root"],
                        "supported_os": ["windows", "linux"],
                        "requires_elevation_live": false,
                        "unavailable_reason_offline": null
                    },
                    {
                        "id": "pe_inspect",
                        "readOnly": true,
                        "summary": "Inspect PE headers (inherits suite dual defaults)"
                    }
                ]
            }"#,
    )
    .unwrap();

    let cat = SuiteCatalog::discover(CatalogConfig {
        mode: CatalogMode::Live,
        workspace_root: Some(tmp.path().to_path_buf()),
        call_timeout: Duration::from_secs(2),
        prefer_suite_offline_flag: false,
        prefer_release_binaries: false,
        rollback_dir: None,
        protected_roots: Vec::new(),
    });

    let battery = cat.resolve_tool("sys2rust/hw_battery").unwrap();
    assert_eq!(battery.target_metadata.target_mode, TargetMode::LiveHost);
    assert!(battery.target_metadata.requires_elevation_live);
    assert_eq!(battery.target_metadata.supported_os, vec![OperatingSystem::Windows]);
    assert!(battery.target_metadata.offline_args.is_empty());
    assert_eq!(
        battery.target_metadata.unavailable_reason_offline.as_deref(),
        Some("Requires live SMBIOS/ACPI battery IOCTL.")
    );

    let offline_only = cat.resolve_tool("sys2rust/hive_offline_scan").unwrap();
    assert_eq!(offline_only.target_metadata.target_mode, TargetMode::OfflineArtifact);
    assert_eq!(
        offline_only.target_metadata.offline_args,
        vec!["--hive", "--evidence-root"]
    );
    assert_eq!(
        offline_only.target_metadata.supported_os,
        vec![OperatingSystem::Windows, OperatingSystem::Linux]
    );

    let dual = cat.resolve_tool("sys2rust/pe_inspect").unwrap();
    assert_eq!(dual.target_metadata.target_mode, TargetMode::Dual);
    assert_eq!(dual.target_metadata.offline_args, vec!["--offline"]);

    let live_tools = cat.tools_for_profile(TargetProfile::LiveHost);
    assert!(live_tools.iter().any(|t| t.tool_name == "hw_battery"));
    assert!(live_tools.iter().any(|t| t.tool_name == "pe_inspect"));
    assert!(!live_tools.iter().any(|t| t.tool_name == "hive_offline_scan"));

    let usb_tools = cat.tools_for_profile(TargetProfile::UsbForensics);
    assert!(!usb_tools.iter().any(|t| t.tool_name == "hw_battery"));
    assert!(usb_tools.iter().any(|t| t.tool_name == "pe_inspect"));
    assert!(usb_tools.iter().any(|t| t.tool_name == "hive_offline_scan"));
}

#[test]
fn ready_suite_validates_schema_before_spawning_and_preserves_32003_precedence() {
    let sentinel_launch = Some(McpLaunchSpec {
        program: PathBuf::from("/nonexistent/guap-sentinel-should-never-spawn"),
        prefix_args: Vec::new(),
    });
    let suites = vec![DiscoveredSuite {
        suite_id: "sys2rust".to_string(),
        portal: "sys2rust".to_string(),
        domain: "system".to_string(),
        version: "0.1.0".to_string(),
        description: "Sentinel Ready suite".to_string(),
        availability: SuiteAvailability::Ready,
        launch: sentinel_launch,
        supports_allow_mutating_flag: true,
        supports_offline_flag: true,
        supports_rollback_dir: true,
        readonly_count: 0,
        mutating_count: 0,
    }];
    let tools = vec![
        IndexedTool {
            suite_id: "sys2rust".to_string(),
            portal: "sys2rust".to_string(),
            domain: "system".to_string(),
            tool_name: "strict_ro".to_string(),
            qualified_id: "sys2rust/strict_ro".to_string(),
            description: "Strict read-only tool".to_string(),
            read_only: true,
            destructive: false,
            supports_dry_run_arg: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string", "minLength": 2 },
                    "mode": { "type": "string", "enum": ["fast", "deep"] }
                },
                "required": ["name"],
                "additionalProperties": false
            }),
            keywords: vec!["strict".to_string()],
            target_metadata: GuapToolTargetMetadata::default(),
        },
        IndexedTool {
            suite_id: "sys2rust".to_string(),
            portal: "sys2rust".to_string(),
            domain: "system".to_string(),
            tool_name: "strict_mut".to_string(),
            qualified_id: "sys2rust/strict_mut".to_string(),
            description: "Strict mutating tool with native dry_run".to_string(),
            read_only: false,
            destructive: true,
            supports_dry_run_arg: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1 },
                    "dry_run": { "type": "boolean", "default": false },
                    "confirm_destructive": { "type": "boolean", "default": false }
                },
                "required": ["target"],
                "additionalProperties": false
            }),
            keywords: vec!["strict".to_string()],
            target_metadata: GuapToolTargetMetadata::default(),
        },
        IndexedTool {
            suite_id: "sys2rust".to_string(),
            portal: "sys2rust".to_string(),
            domain: "system".to_string(),
            tool_name: "no_dry_run_mut".to_string(),
            qualified_id: "sys2rust/no_dry_run_mut".to_string(),
            description: "Strict mutating tool without native dry_run".to_string(),
            read_only: false,
            destructive: true,
            supports_dry_run_arg: false,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1 }
                },
                "required": ["target"],
                "additionalProperties": false
            }),
            keywords: vec!["strict".to_string()],
            target_metadata: GuapToolTargetMetadata::default(),
        },
    ];
    let cat = SuiteCatalog::finalize_indexes(suites, tools, CatalogConfig::default());

    // 1. Missing required / extra unknown property / wrong type / non-object args reject with InvalidArguments WITHOUT spawning
    let err_missing = cat
        .call_tool("sys2rust/strict_ro", &json!({}), ToolExecMode::ReadOnly)
        .expect_err("missing required field must reject before spawn");
    assert!(matches!(err_missing, CatalogError::InvalidArguments(..)));

    let err_extra = cat
        .call_tool(
            "sys2rust/strict_ro",
            &json!({ "name": "ok", "bogus": 1 }),
            ToolExecMode::ReadOnly,
        )
        .expect_err("additionalProperties: false must reject before spawn");
    assert!(matches!(err_extra, CatalogError::InvalidArguments(..)));

    let err_non_obj = cat
        .call_tool("sys2rust/strict_ro", &json!(["not", "object"]), ToolExecMode::ReadOnly)
        .expect_err("non-object args must reject with InvalidArguments");
    assert!(matches!(err_non_obj, CatalogError::InvalidArguments(..)));

    // 2. -32003 (MutatingBlocked) takes precedence over -32602 (InvalidArguments)
    let err_tier = cat
        .call_tool("sys2rust/strict_mut", &json!({}), ToolExecMode::ReadOnly)
        .expect_err("ReadOnly call to mutating tool with invalid args must yield MutatingBlocked");
    assert!(matches!(err_tier, CatalogError::MutatingBlocked(_)));

    // 3. Invalid dry_run type supplied by caller is caught before bridge injects dry_run bool
    let err_bad_dry = cat
        .call_tool(
            "sys2rust/strict_mut",
            &json!({ "target": "Spooler", "dry_run": "yes" }),
            ToolExecMode::DryRunPreview,
        )
        .expect_err("caller-supplied invalid dry_run type must reject before injection");
    assert!(matches!(err_bad_dry, CatalogError::InvalidArguments(..)));

    // 4. !supports_dry_run_arg with additionalProperties: false:
    //    - invalid args fail with InvalidArguments (even though preview wouldn't spawn)
    //    - valid args (even with confirm_destructive stripped) synthesize preview without dry_run false rejection
    let err_no_dry_invalid = cat
        .call_tool("sys2rust/no_dry_run_mut", &json!({}), ToolExecMode::DryRunPreview)
        .expect_err("missing required on !supports_dry_run_arg must reject");
    assert!(matches!(err_no_dry_invalid, CatalogError::InvalidArguments(..)));

    let ok_no_dry = cat
        .call_tool(
            "sys2rust/no_dry_run_mut",
            &json!({ "target": "Spooler", "confirm_destructive": true }),
            ToolExecMode::DryRunPreview,
        )
        .expect("valid !supports_dry_run_arg preview must succeed without additionalProperties false positive");
    assert!(ok_no_dry.simulated);
    assert_eq!(ok_no_dry.payload["dry_run"], json!(true));
    assert!(
        ok_no_dry.payload["planned_arguments"]
            .get("confirm_destructive")
            .is_none()
    );

    // 5. MetadataOnly skips strict schema validation
    let meta_suites = vec![DiscoveredSuite {
        suite_id: "sys2rust".to_string(),
        portal: "sys2rust".to_string(),
        domain: "system".to_string(),
        version: "0.1.0".to_string(),
        description: "MetadataOnly suite".to_string(),
        availability: SuiteAvailability::MetadataOnly,
        launch: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: true,
        supports_rollback_dir: true,
        readonly_count: 0,
        mutating_count: 0,
    }];
    let meta_tools = vec![IndexedTool {
        suite_id: "sys2rust".to_string(),
        portal: "sys2rust".to_string(),
        domain: "system".to_string(),
        tool_name: "no_dry_run_mut".to_string(),
        qualified_id: "sys2rust/no_dry_run_mut".to_string(),
        description: "MetadataOnly mutating tool".to_string(),
        read_only: false,
        destructive: true,
        supports_dry_run_arg: false,
        input_schema: json!({
            "type": "object",
            "properties": { "target": { "type": "string" } },
            "required": ["target"]
        }),
        keywords: Vec::new(),
        target_metadata: GuapToolTargetMetadata::default(),
    }];
    let meta_cat = SuiteCatalog::finalize_indexes(meta_suites, meta_tools, CatalogConfig::default());
    let meta_preview = meta_cat
        .call_tool("sys2rust/no_dry_run_mut", &json!({}), ToolExecMode::DryRunPreview)
        .expect("MetadataOnly skips schema validation");
    assert!(meta_preview.simulated);
}

#[test]
#[cfg_attr(miri, ignore = "spawns python subprocess; verified natively")]
fn rollback_tool_enforces_tier_restorable_flag_and_offline_contracts() {
    let cat = SuiteCatalog::discover(CatalogConfig::offline());
    let restorable_snap = guap_mcp::RollbackSnapshot::new(
        "hw_service_control",
        "Fax",
        json!({ "start_type": "Manual" }),
        "Restore Fax to Manual",
        true,
    );
    let non_restorable_snap = guap_mcp::RollbackSnapshot::non_restorable(
        "sockets.ports.close",
        "127.0.0.1:8080",
        json!({ "pid": 4242 }),
        "Irreversible socket close",
    );

    // 1. ReadOnly mode always blocked (-32003 precedence even for non-restorable snapshot)
    let ro_err = cat
        .rollback_tool("sys2rust", &non_restorable_snap, ToolExecMode::ReadOnly)
        .expect_err("ReadOnly must block rollback_tool");
    assert!(matches!(ro_err, CatalogError::MutatingBlocked(_)));

    // 2. Non-restorable snapshot rejected with InvalidArguments
    let non_rest_err = cat
        .rollback_tool("net2rust", &non_restorable_snap, ToolExecMode::DryRunPreview)
        .expect_err("non-restorable snapshot must fail");
    assert!(matches!(non_rest_err, CatalogError::InvalidArguments(..)));

    // 3. Offline DryRunPreview and ApprovedMutating produce deterministic payloads
    let preview = cat
        .rollback_tool("sys2rust", &restorable_snap, ToolExecMode::DryRunPreview)
        .expect("offline dry-run rollback succeeds");
    assert!(preview.simulated);
    assert_eq!(preview.exec_mode, "dry_run_preview");
    assert_eq!(preview.payload["dry_run"], json!(true));
    assert_eq!(preview.payload["would_rollback"], json!(true));
    assert_eq!(preview.payload["rolled_back"], json!(false));

    let applied = cat
        .rollback_tool("sys2rust", &restorable_snap, ToolExecMode::ApprovedMutating)
        .expect("offline approved rollback succeeds");
    assert!(applied.simulated);
    assert_eq!(applied.exec_mode, "approved_mutating");
    assert_eq!(applied.payload["dry_run"], json!(false));
    assert_eq!(applied.payload["applied"], json!(true));
    assert_eq!(applied.payload["rolled_back"], json!(true));

    // 4. Live stdio JSON-RPC "guap/rollback" extracts structuredContent and passes --dry-run-only / --allow-mutating
    if let Some(py) = find_on_path(if cfg!(windows) { "python.exe" } else { "python3" })
        .or_else(|| find_on_path("python3"))
        .or_else(|| find_on_path("python"))
    {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("mock_rollback_mcp.py");
        fs::write(
            &script,
            r#"import json, sys
flags = sys.argv[1:]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") == 2:
        method = req.get("method")
        params = req.get("params", {})
        dry_run = params.get("dry_run", False)
        snap = params.get("snapshot", {})
        if method == "guap/rollback":
            payload = {
                "dry_run": dry_run,
                "rolled_back": not dry_run,
                "snapshot_id": snap.get("snapshot_id"),
                "flags": flags,
                "confirm_destructive": params.get("confirm_destructive", False),
            }
            resp = {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [{"type": "text", "text": "not-json-text-fallback"}],
                    "structuredContent": payload,
                    "isError": False,
                },
            }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
"#,
        )
        .unwrap();
        let suites = vec![DiscoveredSuite {
            suite_id: "sys2rust".to_string(),
            portal: "sys2rust".to_string(),
            domain: "system".to_string(),
            version: "0.1.0".to_string(),
            description: "Mock rollback stdio suite".to_string(),
            availability: SuiteAvailability::Ready,
            launch: Some(McpLaunchSpec {
                program: py,
                prefix_args: vec![script.display().to_string()],
            }),
            supports_allow_mutating_flag: true,
            supports_offline_flag: false,
            supports_rollback_dir: true,
            readonly_count: 0,
            mutating_count: 0,
        }];
        let live_cat = SuiteCatalog::finalize_indexes(suites, Vec::new(), CatalogConfig::default());

        let live_dry = live_cat
            .rollback_tool("sys2rust", &restorable_snap, ToolExecMode::DryRunPreview)
            .expect("live dry-run guap/rollback succeeds");
        assert!(!live_dry.simulated);
        assert_eq!(live_dry.payload["dry_run"], json!(true));
        assert_eq!(live_dry.payload["rolled_back"], json!(false));
        assert_eq!(live_dry.payload["confirm_destructive"], json!(false));
        assert_eq!(live_dry.payload["flags"], json!(["--dry-run-only"]));

        let live_mut = live_cat
            .rollback_tool("sys2rust", &restorable_snap, ToolExecMode::ApprovedMutating)
            .expect("live mutating guap/rollback succeeds");
        assert!(!live_mut.simulated);
        assert_eq!(live_mut.payload["dry_run"], json!(false));
        assert_eq!(live_mut.payload["rolled_back"], json!(true));
        assert_eq!(live_mut.payload["confirm_destructive"], json!(true));
        assert_eq!(live_mut.payload["flags"], json!(["--allow-mutating"]));
    }
}

#[test]
fn known_suites_offline_flag_parity_matches_binaries() {
    let find = |id: &str| {
        KNOWN_SUITES
            .iter()
            .find(|s| s.suite_id == id)
            .unwrap_or_else(|| panic!("missing KNOWN_SUITES entry '{id}'"))
    };
    assert!(!find("winctl2rust").supports_offline_flag);
    assert!(find("sys2rust").supports_offline_flag);
    assert!(find("net2rust").supports_offline_flag);
    assert!(find("fs2rust").supports_offline_flag);
}

#[test]
#[cfg_attr(miri, ignore = "spawns python subprocess; verified natively")]
fn invoke_mcp_stdio_method_preserves_jsonrpc_error_codes_in_call_and_rollback() {
    let py = find_on_path(if cfg!(windows) { "python.exe" } else { "python3" })
        .or_else(|| find_on_path("python3"))
        .or_else(|| find_on_path("python"))
        .expect("python interpreter required for stdio mock test");

    let tmp = tempfile::tempdir().unwrap();
    let script = tmp.path().join("mock_error_codes_mcp.py");
    fs::write(
        &script,
        r#"import json, sys
if "--dry-run-only" in sys.argv[1:]:
    sys.stderr.write("error: unexpected argument '--dry-run-only' found\n")
    sys.exit(2)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") != 2:
        continue
    method = req.get("method")
    params = req.get("params", {})
    if method == "tools/call":
        key = params.get("name", "")
    elif method == "guap/rollback":
        key = params.get("snapshot", {}).get("target", "")
    else:
        key = ""
    code_map = {
        "err_32003": (-32003, "SAFETY REFUSAL: denied by policy"),
        "err_32602": (-32602, "invalid filter expression"),
        "err_32601": (-32601, "unknown tool or action"),
        "err_32603": (-32603, "internal backend failure"),
    }
    if key in code_map:
        code, message = code_map[key]
        resp = {"jsonrpc": "2.0", "id": 2, "error": {"code": code, "message": message}}
    else:
        resp = {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [{"type": "text", "text": json.dumps({"ok": True})}],
                "structuredContent": {"ok": True},
                "isError": False,
            },
        }
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let suites = vec![DiscoveredSuite {
        suite_id: "sys2rust".to_string(),
        portal: "sys2rust".to_string(),
        domain: "system".to_string(),
        version: "0.1.0".to_string(),
        description: "Mock error-code stdio suite".to_string(),
        availability: SuiteAvailability::Ready,
        launch: Some(McpLaunchSpec {
            program: py,
            prefix_args: vec![script.display().to_string()],
        }),
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        supports_rollback_dir: true,
        readonly_count: 4,
        mutating_count: 1,
    }];
    let make_tool = |name: &str, read_only: bool| IndexedTool {
        suite_id: "sys2rust".to_string(),
        portal: "sys2rust".to_string(),
        domain: "system".to_string(),
        tool_name: name.to_string(),
        qualified_id: format!("sys2rust/{name}"),
        description: "Mock error-code tool".to_string(),
        read_only,
        destructive: !read_only,
        supports_dry_run_arg: !read_only,
        input_schema: json!({ "type": "object", "properties": {} }),
        keywords: Vec::new(),
        target_metadata: GuapToolTargetMetadata::default(),
    };
    let tools = vec![
        make_tool("err_32003", true),
        make_tool("err_32602", true),
        make_tool("err_32601", true),
        make_tool("err_32603", true),
        make_tool("ok_mut", false),
    ];
    let cat = SuiteCatalog::finalize_indexes(suites, tools, CatalogConfig::default());

    assert!(matches!(
        cat.call_tool("sys2rust/err_32003", &json!({}), ToolExecMode::ReadOnly)
            .unwrap_err(),
        CatalogError::PolicyDenied(ref q, ref m) if q == "sys2rust/err_32003" && m.contains("SAFETY REFUSAL")
    ));
    assert!(matches!(
        cat.call_tool("sys2rust/err_32602", &json!({}), ToolExecMode::ReadOnly)
            .unwrap_err(),
        CatalogError::InvalidArguments(ref q, ref m) if q == "sys2rust/err_32602" && m.contains("invalid filter")
    ));
    assert!(matches!(
        cat.call_tool("sys2rust/err_32601", &json!({}), ToolExecMode::ReadOnly)
            .unwrap_err(),
        CatalogError::ToolNotFound(ref m) if m.contains("sys2rust/err_32601")
    ));
    assert!(matches!(
        cat.call_tool("sys2rust/err_32603", &json!({}), ToolExecMode::ReadOnly)
            .unwrap_err(),
        CatalogError::Execution(ref q, ref m) if q == "sys2rust/err_32603" && m.contains("internal backend")
    ));

    // A suite that rejects --dry-run-only must NOT be re-launched with --allow-mutating
    // for a preview (C23). The mock would answer {"ok": true} if it were re-launched.
    let dry = cat
        .call_tool(
            "sys2rust/ok_mut",
            &json!({ "target": "svc" }),
            ToolExecMode::DryRunPreview,
        )
        .expect("preview falls back to a non-executing plan");
    assert!(dry.simulated);
    assert_eq!(dry.payload["simulated_preview"], json!(true));
    assert_eq!(dry.payload["dry_run"], json!(true));
    assert!(dry.payload.get("ok").is_none(), "suite must not have been re-launched");

    let dry_rb = cat
        .rollback_tool(
            "sys2rust",
            &guap_mcp::RollbackSnapshot::new("mock_action", "svc", json!({}), "restore", true),
            ToolExecMode::DryRunPreview,
        )
        .expect("rollback preview falls back to a non-executing plan");
    assert!(dry_rb.simulated);
    assert_eq!(dry_rb.payload["rolled_back"], json!(false));
    assert!(
        dry_rb.payload.get("ok").is_none(),
        "suite must not have been re-launched"
    );

    let snap_for = |target: &str| guap_mcp::RollbackSnapshot::new("mock_action", target, json!({}), "restore", true);
    assert!(matches!(
        cat.rollback_tool("sys2rust", &snap_for("err_32003"), ToolExecMode::ApprovedMutating)
            .unwrap_err(),
        CatalogError::PolicyDenied(ref q, ref m) if q == "sys2rust/mock_action" && m.contains("SAFETY REFUSAL")
    ));
    assert!(matches!(
        cat.rollback_tool("sys2rust", &snap_for("err_32602"), ToolExecMode::ApprovedMutating)
            .unwrap_err(),
        CatalogError::InvalidArguments(ref q, ref m) if q == "sys2rust/mock_action" && m.contains("invalid filter")
    ));
    assert!(matches!(
        cat.rollback_tool("sys2rust", &snap_for("err_32601"), ToolExecMode::ApprovedMutating)
            .unwrap_err(),
        CatalogError::ToolNotFound(ref m) if m.contains("sys2rust/mock_action")
    ));
    assert!(matches!(
        cat.rollback_tool("sys2rust", &snap_for("err_32603"), ToolExecMode::ApprovedMutating)
            .unwrap_err(),
        CatalogError::Execution(ref q, ref m) if q == "sys2rust/mock_action" && m.contains("internal backend")
    ));
}

#[test]
fn conditional_write_args_return_policy_denied_before_schema_validation() {
    let sentinel_launch = || {
        Some(McpLaunchSpec {
            program: PathBuf::from("/nonexistent/guap-sentinel-should-never-spawn"),
            prefix_args: Vec::new(),
        })
    };
    let make_suite = |id: &str| DiscoveredSuite {
        suite_id: id.to_string(),
        portal: id.to_string(),
        domain: "test".to_string(),
        version: "0.1.0".to_string(),
        description: "Sentinel Ready suite".to_string(),
        availability: SuiteAvailability::Ready,
        launch: sentinel_launch(),
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        supports_rollback_dir: true,
        readonly_count: 1,
        mutating_count: 0,
    };
    let suites = vec![
        make_suite("chrome2rust"),
        make_suite("mail2rust"),
        make_suite("mail2mail"),
        make_suite("android2rust"),
    ];

    let make_cond_tool = |suite: &str, name: &str, write_keys: &[&str]| {
        let mut props = Map::new();
        props.insert("path".to_string(), json!({ "type": "string" }));
        for &wk in write_keys {
            props.insert(wk.to_string(), json!({ "type": "string" }));
        }
        IndexedTool {
            suite_id: suite.to_string(),
            portal: suite.to_string(),
            domain: "test".to_string(),
            tool_name: name.to_string(),
            qualified_id: format!("{suite}/{name}"),
            description: "Conditionally mutating RO tool".to_string(),
            read_only: true,
            destructive: false,
            supports_dry_run_arg: false,
            input_schema: json!({
                "type": "object",
                "properties": Value::Object(props),
                "required": ["path"],
                "additionalProperties": false
            }),
            keywords: Vec::new(),
            target_metadata: GuapToolTargetMetadata::default(),
        }
    };

    let tools = vec![
        make_cond_tool("chrome2rust", "chrome2rust_custody", &["output_manifest"]),
        make_cond_tool("chrome2rust", "chrome2rust_carve_images", &["extract_dir"]),
        make_cond_tool("chrome2rust", "chrome2rust_carve_video", &["extract_dir"]),
        make_cond_tool("mail2rust", "mail2rust_audit", &["output_csv"]),
        make_cond_tool("mail2mail", "mail2mail_audit", &["output_csv"]),
        make_cond_tool(
            "android2rust",
            "android2rust_mobile_file_search",
            &["copy_out_dir", "export_path"],
        ),
    ];
    let cat = SuiteCatalog::finalize_indexes(suites, tools, CatalogConfig::default());

    let cases = [
        ("chrome2rust/chrome2rust_custody", "output_manifest"),
        ("chrome2rust/chrome2rust_carve_images", "extract_dir"),
        ("chrome2rust/chrome2rust_carve_video", "extract_dir"),
        ("mail2rust/mail2rust_audit", "output_csv"),
        ("mail2mail/mail2mail_audit", "output_csv"),
        ("android2rust/android2rust_mobile_file_search", "copy_out_dir"),
        ("android2rust/android2rust_mobile_file_search", "export_path"),
    ];

    for (qual_id, write_key) in cases {
        // 1. Non-empty trimmed write arg + schema-invalid args (`path: 123`) -> PolicyDenied BEFORE schema check
        let mut bad_with_write = Map::new();
        bad_with_write.insert("path".to_string(), json!(123));
        bad_with_write.insert(write_key.to_string(), json!("  out/file.dat  "));
        let err_write = cat
            .call_tool(qual_id, &Value::Object(bad_with_write), ToolExecMode::ReadOnly)
            .expect_err("non-empty write arg must return PolicyDenied before schema validation");
        assert!(
            matches!(err_write, CatalogError::PolicyDenied(ref q, ref m) if q == qual_id && m.contains(write_key)),
            "{qual_id} ({write_key}): expected PolicyDenied, got {err_write:?}"
        );

        // 2. Absent, null, "", whitespace-only, and non-string write args + invalid schema -> InvalidArguments
        for (label, val) in [
            ("absent", None),
            ("null", Some(Value::Null)),
            ("empty", Some(json!(""))),
            ("whitespace", Some(json!("   \t "))),
            ("non_string", Some(json!(123))),
        ] {
            let mut bad_no_write = Map::new();
            bad_no_write.insert("path".to_string(), json!(123));
            if let Some(v) = val {
                bad_no_write.insert(write_key.to_string(), v);
            }
            let err_schema = cat
                .call_tool(qual_id, &Value::Object(bad_no_write), ToolExecMode::ReadOnly)
                .expect_err("invalid schema without write arg must return InvalidArguments");
            assert!(
                matches!(err_schema, CatalogError::InvalidArguments(ref q, _) if q == qual_id),
                "{qual_id} ({write_key}={label}): expected InvalidArguments, got {err_schema:?}"
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "spawns child executable; verified natively")]
fn locate_suite_mcp_binary_supports_target_triple_subdirectories_and_guap_target_env() {
    let target = "x86_64-unknown-linux-gnu";
    if let Ok(ws_str) = env::var("GUAP_TEST_TARGET_WS") {
        let ws = Path::new(&ws_str);
        let spec = &KNOWN_SUITES[6]; // mail2rust
        let launch = locate_suite_mcp_binary(Some(ws), spec, true).expect("GUAP_TARGET launch");
        let bin_file = exe_filename(spec.mcp_bin);
        assert_eq!(
            launch.program,
            ws.join(spec.repo_dir)
                .join("target")
                .join(target)
                .join("release")
                .join(&bin_file)
        );
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    let spec = &KNOWN_SUITES[6]; // mail2rust
    let bin_file = exe_filename(spec.mcp_bin);
    let target_rel_dir = ws.join(spec.repo_dir).join("target").join(target).join("release");
    let target_dbg_dir = ws.join(spec.repo_dir).join("target").join(target).join("debug");
    let host_dbg_dir = ws.join(spec.repo_dir).join("target").join("debug");
    fs::create_dir_all(&target_rel_dir).unwrap();
    fs::create_dir_all(&target_dbg_dir).unwrap();
    fs::create_dir_all(&host_dbg_dir).unwrap();

    fs::write(target_rel_dir.join(&bin_file), b"target-release").unwrap();
    std::thread::sleep(Duration::from_millis(20));
    fs::write(target_dbg_dir.join(&bin_file), b"target-debug").unwrap();
    fs::write(host_dbg_dir.join(&bin_file), b"host-debug").unwrap();

    // prefer_release = true selects target/<triple>/release even when target debug & host debug exist
    let rel = locate_suite_mcp_binary_with_target(Some(ws), spec, true, Some(target)).expect("target release");
    assert_eq!(rel.program, target_rel_dir.join(&bin_file));

    // prefer_release = false with newer target debug selects target/<triple>/debug
    let dbg = locate_suite_mcp_binary_with_target(Some(ws), spec, false, Some(target)).expect("target debug");
    assert_eq!(dbg.program, target_dbg_dir.join(&bin_file));

    // Unknown target triple falls back to target/debug
    let fallback = locate_suite_mcp_binary_with_target(Some(ws), spec, false, Some("aarch64-unknown-linux-gnu"))
        .expect("host fallback");
    assert_eq!(fallback.program, host_dbg_dir.join(&bin_file));

    // Real GUAP_TARGET environment variable integration check without unsafe env::set_var
    let exe = env::current_exe().unwrap();
    let out = Command::new(exe)
        .args([
            "--exact",
            "tests::locate_suite_mcp_binary_supports_target_triple_subdirectories_and_guap_target_env",
        ])
        .env_remove("CARGO_BUILD_TARGET")
        .env("GUAP_TARGET", target)
        .env("GUAP_TEST_TARGET_WS", ws)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "child GUAP_TARGET check failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn known_suites_expected_tools_hint_matches_329_total() {
    let mail2mail = KNOWN_SUITES
        .iter()
        .find(|s| s.suite_id == "mail2mail")
        .expect("mail2mail spec");
    assert_eq!(mail2mail.expected_tools_hint, 8);
    let total: usize = KNOWN_SUITES.iter().map(|s| s.expected_tools_hint).sum();
    assert_eq!(total, 329);
}

#[test]
#[cfg_attr(miri, ignore = "spawns python subprocess; verified natively")]
fn rollback_dir_forwarded_only_on_approved_mutating_call_and_rollback() {
    let tmp = tempfile::tempdir().unwrap();
    let rb_root = tmp.path().join("rollback_root");

    let find_spec = |id: &str| {
        KNOWN_SUITES
            .iter()
            .find(|s| s.suite_id == id)
            .unwrap_or_else(|| panic!("missing KNOWN_SUITES entry '{id}'"))
    };
    assert!(!find_spec("forensics2rust").supports_rollback_dir);
    for id in [
        "sys2rust",
        "net2rust",
        "winctl2rust",
        "fs2rust",
        "chrome2rust",
        "mail2rust",
        "android2rust",
        "robocopy2rust",
        "mail2mail",
    ] {
        assert!(
            find_spec(id).supports_rollback_dir,
            "expected rollback_dir support for {id}"
        );
    }

    let offline_cat = SuiteCatalog::discover(CatalogConfig::offline());
    let sys_suite = offline_cat.get_suite("sys2rust").unwrap();
    let forensics_suite = offline_cat.get_suite("forensics2rust").unwrap();

    // Never passed on ReadOnly or DryRunPreview, nor for suites without supports_rollback_dir.
    assert!(
        !build_downstream_extra_flags_with_rollback(sys_suite, false, ToolExecMode::ReadOnly, Some(&rb_root), &[])
            .iter()
            .any(|f| f == "--rollback-dir")
    );
    assert!(
        !build_downstream_extra_flags_with_rollback(sys_suite, false, ToolExecMode::DryRunPreview, Some(&rb_root), &[])
            .iter()
            .any(|f| f == "--rollback-dir")
    );
    assert!(
        !build_downstream_extra_flags_with_rollback(
            forensics_suite,
            false,
            ToolExecMode::ApprovedMutating,
            Some(&rb_root),
            &[]
        )
        .iter()
        .any(|f| f == "--rollback-dir")
    );
    let expected_suite_dir = rb_root.join("sys2rust").to_string_lossy().into_owned();
    let mut_flags = build_downstream_extra_flags_with_rollback(
        sys_suite,
        false,
        ToolExecMode::ApprovedMutating,
        Some(&rb_root),
        &[],
    );
    assert_eq!(
        mut_flags,
        vec!["--allow-mutating", "--rollback-dir", expected_suite_dir.as_str()]
    );

    // End-to-end stdio mock verifying argv across ReadOnly, DryRunPreview, ApprovedMutating call, and guap/rollback.
    let Some(py) = find_on_path(if cfg!(windows) { "python.exe" } else { "python3" })
        .or_else(|| find_on_path("python3"))
        .or_else(|| find_on_path("python"))
    else {
        return;
    };
    let script = tmp.path().join("mock_rb_dir_mcp.py");
    fs::write(
        &script,
        r#"import json, sys
flags = sys.argv[1:]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") == 2:
        payload = {"flags": flags, "method": req.get("method")}
        resp = {
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "structuredContent": payload,
                "isError": False,
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
"#,
    )
    .unwrap();
    let suites = vec![DiscoveredSuite {
        suite_id: "sys2rust".to_string(),
        portal: "sys2rust".to_string(),
        domain: "system".to_string(),
        version: "0.1.0".to_string(),
        description: "Mock rollback-dir stdio suite".to_string(),
        availability: SuiteAvailability::Ready,
        launch: Some(McpLaunchSpec {
            program: py,
            prefix_args: vec![script.display().to_string()],
        }),
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        supports_rollback_dir: true,
        readonly_count: 1,
        mutating_count: 1,
    }];
    let tools = vec![
        IndexedTool {
            suite_id: "sys2rust".to_string(),
            portal: "sys2rust".to_string(),
            domain: "system".to_string(),
            tool_name: "ro_op".to_string(),
            qualified_id: "sys2rust/ro_op".to_string(),
            description: "RO".to_string(),
            read_only: true,
            destructive: false,
            supports_dry_run_arg: false,
            input_schema: json!({ "type": "object", "properties": {} }),
            keywords: Vec::new(),
            target_metadata: GuapToolTargetMetadata::default(),
        },
        IndexedTool {
            suite_id: "sys2rust".to_string(),
            portal: "sys2rust".to_string(),
            domain: "system".to_string(),
            tool_name: "mut_op".to_string(),
            qualified_id: "sys2rust/mut_op".to_string(),
            description: "Mut".to_string(),
            read_only: false,
            destructive: true,
            supports_dry_run_arg: true,
            input_schema: json!({
                "type": "object",
                "properties": {
                    "dry_run": { "type": "boolean" },
                    "confirm_destructive": { "type": "boolean" }
                }
            }),
            keywords: Vec::new(),
            target_metadata: GuapToolTargetMetadata::default(),
        },
    ];
    let live_cat = SuiteCatalog::finalize_indexes(
        suites,
        tools,
        CatalogConfig {
            rollback_dir: Some(rb_root.clone()),
            ..CatalogConfig::default()
        },
    );

    let ro = live_cat
        .call_tool("sys2rust/ro_op", &json!({}), ToolExecMode::ReadOnly)
        .unwrap();
    assert_eq!(ro.payload["flags"], json!([]));
    assert!(!rb_root.exists(), "ReadOnly must not create rollback_dir");

    let dry = live_cat
        .call_tool("sys2rust/mut_op", &json!({}), ToolExecMode::DryRunPreview)
        .unwrap();
    assert_eq!(dry.payload["flags"], json!(["--dry-run-only"]));

    let live = live_cat
        .call_tool("sys2rust/mut_op", &json!({}), ToolExecMode::ApprovedMutating)
        .unwrap();
    assert_eq!(
        live.payload["flags"],
        json!(["--allow-mutating", "--rollback-dir", expected_suite_dir])
    );

    let snap = guap_mcp::RollbackSnapshot::new("mut_op", "svc", json!({}), "restore", true);
    let rb_dry = live_cat
        .rollback_tool("sys2rust", &snap, ToolExecMode::DryRunPreview)
        .unwrap();
    assert_eq!(rb_dry.payload["flags"], json!(["--dry-run-only"]));

    let rb_live = live_cat
        .rollback_tool("sys2rust", &snap, ToolExecMode::ApprovedMutating)
        .unwrap();
    assert_eq!(
        rb_live.payload["flags"],
        json!(["--allow-mutating", "--rollback-dir", expected_suite_dir])
    );
}

#[test]
#[cfg_attr(miri, ignore = "spawns python subprocess; verified natively")]
fn probe_command_succeeds_with_timeout_kills_hanging_child() {
    let Some(py) = find_on_path(if cfg!(windows) { "python.exe" } else { "python3" })
        .or_else(|| find_on_path("python3"))
        .or_else(|| find_on_path("python"))
    else {
        return;
    };
    assert!(probe_command_succeeds_with_timeout(
        &py,
        &["-c", "import sys; sys.exit(0)"],
        Duration::from_secs(3)
    ));
    assert!(!probe_command_succeeds_with_timeout(
        &py,
        &["-c", "import sys; sys.exit(1)"],
        Duration::from_secs(3)
    ));

    let started = Instant::now();
    assert!(!probe_command_succeeds_with_timeout(
        &py,
        &["-c", "import time; time.sleep(10)"],
        Duration::from_millis(250),
    ));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn find_in_path_os_skips_empty_and_relative_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let abs_dir = tmp.path().join("bin");
    fs::create_dir_all(&abs_dir).unwrap();
    let exe_name = "guap-path-test-tool";
    let expected = abs_dir.join(exe_name);
    fs::write(&expected, b"stub").unwrap();

    let joined_empty_and_rel = env::join_paths([PathBuf::from(""), PathBuf::from("."), abs_dir.clone()]).unwrap();
    assert_eq!(find_in_path_os(&joined_empty_and_rel, exe_name), Some(expected));

    let only_empty_and_rel = env::join_paths([PathBuf::from(""), PathBuf::from(".")]).unwrap();
    assert_eq!(find_in_path_os(&only_empty_and_rel, exe_name), None);
}

#[test]
fn build_downstream_extra_flags_propagates_protected_roots() {
    let cat = SuiteCatalog::discover(CatalogConfig::offline());
    let sys_suite = cat.get_suite("sys2rust").unwrap();
    let forensics_suite = cat.get_suite("forensics2rust").unwrap();
    let ev = PathBuf::from(if cfg!(windows) { r"D:\Evidence" } else { "/mnt/evidence" });
    let flags = build_downstream_extra_flags_with_rollback(
        sys_suite,
        false,
        ToolExecMode::ApprovedMutating,
        None,
        std::slice::from_ref(&ev),
    );
    assert!(flags.contains(&"--protected-root".to_string()));
    assert!(flags.contains(&ev.to_string_lossy().into_owned()));

    let ro_suite_flags = build_downstream_extra_flags_with_rollback(
        forensics_suite,
        false,
        ToolExecMode::ReadOnly,
        None,
        std::slice::from_ref(&ev),
    );
    assert!(!ro_suite_flags.contains(&"--protected-root".to_string()));
}

#[test]
fn explicit_workspace_root_never_leaks_to_host_path_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("workspace");
    let path_bin_dir = tmp.path().join("host-path-bin");
    fs::create_dir_all(ws.join("sys2rust")).unwrap();
    fs::create_dir_all(&path_bin_dir).unwrap();

    let spec = &KNOWN_SUITES[0]; // sys2rust
    let bin_file = exe_filename(spec.mcp_bin);
    let decoy = path_bin_dir.join(&bin_file);
    fs::write(&decoy, b"host-path-decoy").unwrap();
    let fake_path = env::join_paths([&path_bin_dir]).unwrap();

    assert_eq!(
        locate_suite_mcp_binary_with_options(Some(&ws), spec, false, None, Some(&fake_path)),
        None,
        "explicit workspace_root without a built binary must not leak to PATH"
    );

    let from_path = locate_suite_mcp_binary_with_options(None, spec, false, None, Some(&fake_path))
        .expect("unscoped lookup (workspace_root = None) should still resolve PATH binaries");
    assert_eq!(from_path.program, decoy);
}
