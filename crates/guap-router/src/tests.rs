use guap_catalog::CatalogConfig;

use super::*;

fn offline_router(tmp: &Path) -> Arc<RouterEngine> {
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.to_path_buf()), cat, rb).unwrap())
}

#[test]
fn approve_card_refuses_when_preview_changed_since_staging() {
    let tmp = tempfile::tempdir().unwrap();
    let router = offline_router(tmp.path());
    let card = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "test",
            "restore",
        )
        .unwrap();

    // Simulate the target changing after the approver saw the preview.
    router
        .lock_conn()
        .execute(
            "UPDATE approval_cards SET dry_run_preview_json = ?1 WHERE card_id = ?2",
            params![
                r#"{"dry_run":true,"would_apply":true,"before_state":{"start_mode":"Disabled"}}"#,
                card.card_id
            ],
        )
        .unwrap();

    let err = router.approve_card(&card.card_id, "unit-test-operator").unwrap_err();
    assert!(
        matches!(err, RouterError::StaleCard(ref id, _) if id == &card.card_id),
        "approve_card should refuse a card whose preview changed"
    );
    let after = router.get_card(&card.card_id).unwrap();
    assert_eq!(after.status, "stale");
    assert_eq!(after.execution_result.as_ref().unwrap()["stale"], json!(true));
    assert!(
        !router
            .receipts_dir()
            .join(format!("{}.receipt.json", card.card_id))
            .exists(),
        "a stale card must not execute or write a receipt"
    );
    // A stale card cannot be approved again; it has to be staged afresh.
    assert!(matches!(
        router.approve_card(&card.card_id, "unit-test-operator"),
        Err(RouterError::InvalidCardState(_, ref status)) if status == "stale"
    ));
}

#[test]
fn approvals_record_validated_actor_with_os_account() {
    for bad in ["", "   ", "op\nforged", "op (os-user=root)", &"x".repeat(65)] {
        assert!(
            matches!(attributed_actor(bad), Err(RouterError::InvalidInput(_))),
            "label {bad:?} should be rejected"
        );
    }
    let attributed = attributed_actor("cli-operator").unwrap();
    assert!(attributed.starts_with("cli-operator (os-user="), "{attributed}");

    let tmp = tempfile::tempdir().unwrap();
    let router = offline_router(tmp.path());
    let card = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "test",
            "restore",
        )
        .unwrap();
    assert!(matches!(
        router.approve_card(&card.card_id, "bad\tlabel"),
        Err(RouterError::InvalidInput(_))
    ));
    assert_eq!(router.get_card(&card.card_id).unwrap().status, "pending");

    router.approve_card(&card.card_id, "cli-operator").unwrap();
    let entries = router.list_custody_entries().unwrap();
    assert!(
        entries[0].actor.starts_with("cli-operator (os-user="),
        "{}",
        entries[0].actor
    );
    let receipt: Value = serde_json::from_slice(
        &fs::read(router.receipts_dir().join(format!("{}.receipt.json", card.card_id))).unwrap(),
    )
    .unwrap();
    assert_eq!(receipt["approved_by"], json!(entries[0].actor));
}

#[test]
fn router_exposes_compact_6_meta_tools_and_enforces_approval_card_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());

    // 1. Verify MCP registry exposes exactly 6 meta-tools within compact prompt budget
    let mcp = RouterEngine::build_mcp_registry(Arc::clone(&router));
    let tools_json = mcp.list_tools();
    let arr = tools_json.as_array().unwrap();
    assert_eq!(arr.len(), META_TOOL_COUNT);
    let serialized_tools = serde_json::to_string(&tools_json).unwrap();
    assert!(
        serialized_tools.len() < 4_800,
        "6 meta-tools exceeded ~1,000-token budget: {} bytes",
        serialized_tools.len()
    );

    // 2. Verify guap_call_readonly blocks mutating tools over JSON-RPC
    let mut_attempt = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "guap_call_readonly",
                "arguments": { "tool": "sys2rust/hw_service_control" }
            }
        }))
        .unwrap();
    assert_eq!(mut_attempt["error"]["code"], json!(-32003));

    // 3. Verify guap_stage_fix runs dry_run preview and creates pending Approval Card (no mutation!)
    let stage_resp = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "guap_stage_fix",
                "arguments": {
                    "tool": "sys2rust/hw_service_control",
                    "arguments": { "target": "Fax" },
                    "rationale": "Disable unused Fax service",
                    "rollback_hint": "Restore Fax service start mode to Manual"
                }
            }
        }))
        .unwrap();
    assert_eq!(stage_resp["result"]["isError"], json!(false));

    let pending = router.list_cards(Some("pending")).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].dry_run_preview["dry_run"], json!(true));
    assert!(pending[0].execution_result.is_none());

    // 4. Human approval executes the staged fix and writes a Merkle custody receipt
    let executed = router.approve_card(&pending[0].card_id, "unit-test-operator").unwrap();
    assert_eq!(executed.status, "executed");
    assert!(executed.custody_merkle_sha256.is_some());
    assert_eq!(router.count_pending_cards().unwrap(), 0);

    let custody_entries = router.list_custody_entries().unwrap();
    assert_eq!(custody_entries.len(), 1);

    // 5. Unapproved job profiles must be refused; seeded approved profile runs cleanly
    router
        .stage_job_profile("custom_unapproved", "Unapproved", "MANUAL", vec![])
        .unwrap();
    assert!(router.run_job_profile("custom_unapproved").is_err());

    let weekly = router.run_job_profile("weekly_health_audit").unwrap();
    assert_eq!(weekly["status"], json!("succeeded"));

    // 6. Staging over an already-approved job profile must be refused (-32003 over MCP)
    assert!(matches!(
        router.stage_job_profile("weekly_health_audit", "Tampered", "MANUAL", vec![]),
        Err(RouterError::JobProfileProtected(_))
    ));
    let overwrite_resp = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "guap_manage_schedule",
                "arguments": {
                    "action": "stage",
                    "profile_id": "weekly_health_audit",
                    "name": "Tampered"
                }
            }
        }))
        .unwrap();
    assert_eq!(overwrite_resp["error"]["code"], json!(-32003));

    // 7. Re-approving an already executed card must fail cleanly
    assert!(matches!(
        router.approve_card(&executed.card_id, "unit-test-operator"),
        Err(RouterError::InvalidCardState(_, _))
    ));

    // 8. Disabled approved job profile must be refused
    {
        let conn = router.conn.lock().unwrap();
        conn.execute(
            "UPDATE job_profiles SET enabled = 0 WHERE profile_id = 'weekly_health_audit'",
            [],
        )
        .unwrap();
    }
    assert!(matches!(
        router.run_job_profile("weekly_health_audit"),
        Err(RouterError::JobDisabled(_))
    ));

    // 9. Re-staging an unapproved job profile succeeds without promoting approval
    let restaged = router
        .stage_job_profile("custom_unapproved", "Updated Unapproved", "DAILY 03:00", vec![])
        .unwrap();
    assert!(!restaged.approved);
    assert!(!restaged.enabled);
    assert_eq!(restaged.name, "Updated Unapproved");
}

#[test]
fn approve_card_is_atomic_under_concurrency_and_recovers_on_receipt_io_error() {
    use std::sync::Barrier;
    use std::thread;

    // 1. Concurrent approve_card race: exactly 1 of 4 threads succeeds, 3 get InvalidCardState
    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());
    let staged = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Concurrency test",
            "Restore Manual",
        )
        .unwrap();

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for idx in 0..4 {
        let r = Arc::clone(&router);
        let b = Arc::clone(&barrier);
        let cid = staged.card_id.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            r.approve_card(&cid, &format!("op-{idx}"))
        }));
    }
    let mut ok_count = 0usize;
    let mut invalid_state_count = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(c) => {
                assert_eq!(c.status, "executed");
                ok_count += 1;
            }
            Err(RouterError::InvalidCardState(_, _)) => invalid_state_count += 1,
            Err(other) => panic!("unexpected concurrent approve_card error: {other}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(invalid_state_count, 3);

    // 2. Receipt I/O failure must NOT leave card wedged in 'executing'
    let tmp_io = tempfile::tempdir().unwrap();
    // Create a regular file where receipts/ directory should be so create_dir_all fails
    fs::write(tmp_io.path().join("receipts"), b"not-a-dir").unwrap();
    let cat2 = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb2 = Arc::new(RunbookEngine::new(Arc::clone(&cat2)));
    let router2 = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp_io.path().to_path_buf()), cat2, rb2).unwrap());
    let card2 = router2
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Receipt failure recovery test",
            "Restore Manual",
        )
        .unwrap();
    let err = router2
        .approve_card(&card2.card_id, "op-io")
        .expect_err("receipt write failure must surface error");
    assert!(matches!(err, RouterError::Io(_)));

    let recovered = router2.get_card(&card2.card_id).unwrap();
    assert_ne!(recovered.status, "executing", "card must not stay wedged in executing");
    assert_eq!(recovered.status, "executed");
    assert!(recovered.custody_merkle_sha256.is_none());
    assert!(
        recovered
            .execution_result
            .as_ref()
            .and_then(|v| v.get("receipt_error"))
            .is_some()
    );
    assert!(matches!(
        router2.approve_card(&card2.card_id, "op-retry"),
        Err(RouterError::InvalidCardState(_, _))
    ));
}

#[test]
fn reject_card_is_atomic_and_blocks_executing_or_decided_cards() {
    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());

    assert!(matches!(
        router.reject_card("card-does-not-exist", "op"),
        Err(RouterError::CardNotFound(_))
    ));

    let c1 = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Reject test",
            "None",
        )
        .unwrap();
    let rejected = router.reject_card(&c1.card_id, "op-1").unwrap();
    assert_eq!(rejected.status, "rejected");
    assert!(matches!(
        router.reject_card(&c1.card_id, "op-2"),
        Err(RouterError::InvalidCardState(_, ref st)) if st == "rejected"
    ));
    assert!(matches!(
        router.approve_card(&c1.card_id, "op-2"),
        Err(RouterError::InvalidCardState(_, ref st)) if st == "rejected"
    ));

    // Card in 'executing' state cannot be rejected or approved
    let c2 = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Executing state test",
            "None",
        )
        .unwrap();
    {
        let conn = router.conn.lock().unwrap();
        conn.execute(
            "UPDATE approval_cards SET status = 'executing' WHERE card_id = ?1",
            params![c2.card_id],
        )
        .unwrap();
    }
    assert!(matches!(
        router.reject_card(&c2.card_id, "op-3"),
        Err(RouterError::InvalidCardState(_, ref st)) if st == "executing"
    ));
    assert!(matches!(
        router.approve_card(&c2.card_id, "op-3"),
        Err(RouterError::InvalidCardState(_, ref st)) if st == "executing"
    ));
}

#[test]
fn custody_log_hash_chain_verifies_valid_and_detects_tampering_reordering_and_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());

    // Empty chain is valid
    router.verify_custody_chain().unwrap();

    // Record 3 entries across runbooks and approval cards
    router.run_runbook("health_and_security_posture", false).unwrap();
    router
        .execute_runbook_with_custody("storage_and_backup_audit", None, ExportFormat::Markdown, "guap-cli")
        .unwrap();
    let staged = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Chain test",
            "Restore Manual",
        )
        .unwrap();
    router.approve_card(&staged.card_id, "chain-operator").unwrap();

    // list_custody_entries returns newest first (rowid DESC)
    let entries = router.list_custody_entries().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[2].prev_receipt_hash, CUSTODY_GENESIS_HASH);
    assert_eq!(entries[1].prev_receipt_hash, entries[2].entry_hash);
    assert_eq!(entries[0].prev_receipt_hash, entries[1].entry_hash);
    router.verify_custody_chain().unwrap();

    // 1. Tampering with an interior row's actor must be detected
    let mid_id = entries[1].receipt_id.clone();
    {
        let conn = router.conn.lock().unwrap();
        conn.execute(
            "UPDATE custody_log SET actor = 'forged-actor' WHERE receipt_id = ?1",
            params![mid_id],
        )
        .unwrap();
    }
    assert!(matches!(
        router.verify_custody_chain(),
        Err(RouterError::CustodyChainTampered(_))
    ));
    // Restore interior row
    {
        let conn = router.conn.lock().unwrap();
        conn.execute(
            "UPDATE custody_log SET actor = ?1 WHERE receipt_id = ?2",
            params![entries[1].actor, mid_id],
        )
        .unwrap();
    }
    router.verify_custody_chain().unwrap();

    // 2. Tampering with the LAST (tail) row's merkle_sha256 must also be detected via entry_hash
    let tail_id = entries[0].receipt_id.clone();
    {
        let conn = router.conn.lock().unwrap();
        conn.execute(
            "UPDATE custody_log SET merkle_sha256 = 'deadbeef' WHERE receipt_id = ?1",
            params![tail_id],
        )
        .unwrap();
    }
    assert!(matches!(
        router.verify_custody_chain(),
        Err(RouterError::CustodyChainTampered(_))
    ));
    // Restore tail row
    {
        let conn = router.conn.lock().unwrap();
        conn.execute(
            "UPDATE custody_log SET merkle_sha256 = ?1 WHERE receipt_id = ?2",
            params![entries[0].merkle_sha256, tail_id],
        )
        .unwrap();
    }
    router.verify_custody_chain().unwrap();

    // 3. Reordering rows (swapping row 1 and row 2 in insertion order) must break the chain
    {
        let conn = router.conn.lock().unwrap();
        conn.execute("DELETE FROM custody_log", []).unwrap();
        // Insert entry[1] before entry[2] (swapped genesis and second entry)
        for e in [&entries[1], &entries[2], &entries[0]] {
            conn.execute(
                "INSERT INTO custody_log
                     (receipt_id, recorded_at, actor, operation, target_id, merkle_sha256, merkle_sha512,
                      manifest_path, prev_receipt_hash, entry_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    e.receipt_id,
                    e.recorded_at,
                    e.actor,
                    e.operation,
                    e.target_id,
                    e.merkle_sha256,
                    e.merkle_sha512,
                    e.manifest_path,
                    e.prev_receipt_hash,
                    e.entry_hash,
                ],
            )
            .unwrap();
        }
    }
    assert!(matches!(
        router.verify_custody_chain(),
        Err(RouterError::CustodyChainTampered(_))
    ));

    // 4. Restore valid order, then delete the middle row -> chain must fail
    {
        let conn = router.conn.lock().unwrap();
        conn.execute("DELETE FROM custody_log", []).unwrap();
        for e in [&entries[2], &entries[0]] {
            conn.execute(
                "INSERT INTO custody_log
                     (receipt_id, recorded_at, actor, operation, target_id, merkle_sha256, merkle_sha512,
                      manifest_path, prev_receipt_hash, entry_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    e.receipt_id,
                    e.recorded_at,
                    e.actor,
                    e.operation,
                    e.target_id,
                    e.merkle_sha256,
                    e.merkle_sha512,
                    e.manifest_path,
                    e.prev_receipt_hash,
                    e.entry_hash,
                ],
            )
            .unwrap();
        }
    }
    assert!(matches!(
        router.verify_custody_chain(),
        Err(RouterError::CustodyChainTampered(_))
    ));
}

#[test]
fn custody_log_migration_from_legacy_schema_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("guap_state.sqlite");

    // Create a legacy SQLite DB lacking prev_receipt_hash and entry_hash columns
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE custody_log (
                    receipt_id TEXT PRIMARY KEY,
                    recorded_at TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    merkle_sha256 TEXT NOT NULL,
                    merkle_sha512 TEXT NOT NULL,
                    manifest_path TEXT NOT NULL
                );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO custody_log
                 (receipt_id, recorded_at, actor, operation, target_id, merkle_sha256, merkle_sha512, manifest_path)
                 VALUES ('rcpt-legacy1', '2026-01-01T00:00:00Z', 'legacy-op', 'runbook', 'health_and_security_posture',
                         'aaa', 'bbb', 'memory://legacy')",
            [],
        )
        .unwrap();
    }

    let cfg = RouterConfig {
        state_dir: tmp.path().to_path_buf(),
        in_memory_db: false,
        llm_endpoint: "http://127.0.0.1:9931/v1/chat/completions".to_string(),
        ..RouterConfig::default()
    };
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));

    // First open migrates schema and seals legacy row
    let router1 = RouterEngine::new(cfg.clone(), Arc::clone(&cat), Arc::clone(&rb)).unwrap();
    router1.verify_custody_chain().unwrap();
    router1.run_runbook("health_and_security_posture", false).unwrap();
    router1.verify_custody_chain().unwrap();
    drop(router1);

    // Second open is completely idempotent and preserves the verified 2-entry chain
    let router2 = RouterEngine::new(cfg, cat, rb).unwrap();
    let entries = router2.list_custody_entries().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1].receipt_id, "rcpt-legacy1");
    assert_eq!(entries[1].prev_receipt_hash, CUSTODY_GENESIS_HASH);
    assert_eq!(entries[0].prev_receipt_hash, entries[1].entry_hash);
    router2.verify_custody_chain().unwrap();
}

#[test]
fn multi_connection_concurrent_custody_writes_preserve_linear_hash_chain() {
    use std::sync::Barrier;
    use std::thread;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = RouterConfig {
        state_dir: tmp.path().to_path_buf(),
        in_memory_db: false,
        llm_endpoint: "http://127.0.0.1:9931/v1/chat/completions".to_string(),
        ..RouterConfig::default()
    };
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));

    let threads = 4usize;
    let writes_per_thread = 5usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for t in 0..threads {
        let cfg_t = cfg.clone();
        let cat_t = Arc::clone(&cat);
        let rb_t = Arc::clone(&rb);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            // Separate SQLite connection per thread simulates concurrent processes
            let engine = RouterEngine::new(cfg_t, cat_t, rb_t).unwrap();
            b.wait();
            for iter in 0..writes_per_thread {
                engine
                    .execute_runbook_with_custody(
                        "health_and_security_posture",
                        None,
                        ExportFormat::Json,
                        &format!("worker-{t}-{iter}"),
                    )
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let verifier = RouterEngine::new(cfg, cat, rb).unwrap();
    let entries = verifier.list_custody_entries().unwrap();
    assert_eq!(entries.len(), threads * writes_per_thread);
    verifier.verify_custody_chain().unwrap();

    // Confirm WAL mode is enabled on file-backed DB
    let mode: String = verifier
        .lock_conn()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "wal");
}

#[test]
fn stage_dry_run_validation_custody_events_and_utf8_byte_bounding() {
    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());
    let mcp = RouterEngine::build_mcp_registry(Arc::clone(&router));

    // 1. guap_stage_fix dry_run=true previews without persisting an Approval Card
    let stage_dry = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "guap_stage_fix",
                "arguments": {
                    "tool": "sys2rust/hw_service_control",
                    "rationale": "dry run only",
                    "dry_run": true
                }
            }
        }))
        .unwrap();
    assert_eq!(stage_dry["result"]["isError"], json!(false));
    assert_eq!(router.list_cards(None).unwrap().len(), 0);

    // 2. guap_manage_schedule rejects invalid profile_id & unknown runbook_id, and respects dry_run=true
    let bad_profile = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "guap_manage_schedule",
                "arguments": { "action": "stage", "profile_id": "../evil", "runbook_id": "health_and_security_posture" }
            }
        }))
        .unwrap();
    assert_eq!(bad_profile["error"]["code"], json!(-32602));

    let bad_rb = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "guap_manage_schedule",
                "arguments": { "action": "stage", "profile_id": "valid_job", "runbook_id": "nonexistent_rb" }
            }
        }))
        .unwrap();
    assert_eq!(bad_rb["error"]["code"], json!(-32602));

    let sched_dry = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "guap_manage_schedule",
                "arguments": {
                    "action": "stage",
                    "profile_id": "dry_run_job",
                    "runbook_id": "health_and_security_posture",
                    "dry_run": true
                }
            }
        }))
        .unwrap();
    assert_eq!(sched_dry["result"]["isError"], json!(false));
    assert!(router.get_job_profile("dry_run_job").is_err());

    // 3. Rejection, job approval, and job disable/enable atomically record chained custody entries
    let card = router
        .stage_fix("sys2rust/hw_service_control", &json!({}), "reject audit", "none")
        .unwrap();
    router.reject_card(&card.card_id, "auditor").unwrap();
    router
        .stage_job_profile(
            "audit_job",
            "Audit Job",
            "DAILY 01:00",
            vec![JobProfileStep {
                kind: "runbook".to_string(),
                target: "health_and_security_posture".to_string(),
                arguments: json!({}),
            }],
        )
        .unwrap();
    router.approve_job_profile_as("audit_job", "auditor").unwrap();
    let disabled = router.set_job_profile_enabled("audit_job", false, "auditor").unwrap();
    assert!(!disabled.enabled);
    let enabled = router.set_job_profile_enabled("audit_job", true, "auditor").unwrap();
    assert!(enabled.enabled);

    let entries = router.list_custody_entries().unwrap();
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().any(|e| e.operation == "reject_card"));
    assert!(entries.iter().any(|e| e.operation == "approve_job_profile"));
    assert!(entries.iter().any(|e| e.operation == "disable_job_profile"));
    assert!(entries.iter().any(|e| e.operation == "enable_job_profile"));
    router.verify_custody_chain().unwrap();

    // 4. bound_payload strictly bounds UTF-8 byte length (not char count)
    let multibyte = json!({ "msg": "🚀".repeat(400) });
    let bounded = bound_payload(&multibyte, 10, 128);
    assert_eq!(bounded["truncated"], json!(true));
    let excerpt = bounded["excerpt"].as_str().unwrap();
    assert!(
        excerpt.len() <= 128,
        "excerpt exceeded 128 UTF-8 bytes: {}",
        excerpt.len()
    );
}

#[test]
fn retry_on_sqlite_busy_retries_transient_locks_and_stops_on_other_errors() {
    let mut calls = 0u32;
    let out = retry_on_sqlite_busy(|| {
        calls += 1;
        match calls {
            1 => Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                Some("database is locked".to_string()),
            )),
            2 => Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
                Some("database table is locked".to_string()),
            )),
            _ => Ok(42),
        }
    })
    .unwrap();
    assert_eq!(out, 42);
    assert_eq!(calls, 3);

    let mut non_busy_calls = 0u32;
    let err = retry_on_sqlite_busy(|| -> Result<(), rusqlite::Error> {
        non_busy_calls += 1;
        Err(rusqlite::Error::InvalidQuery)
    })
    .unwrap_err();
    assert!(matches!(err, rusqlite::Error::InvalidQuery));
    assert_eq!(non_busy_calls, 1);

    let mut exhausted_calls = 0u32;
    let busy_err = retry_on_sqlite_busy_with(3, || -> Result<(), rusqlite::Error> {
        exhausted_calls += 1;
        Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        ))
    })
    .unwrap_err();
    assert!(is_sqlite_busy(&busy_err));
    assert_eq!(exhausted_calls, 3);
}

#[test]
fn usb_forensics_profile_labels_find_tools_and_enforces_32003_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let evidence_dir = tmp.path().join("evidence");
    fs::create_dir_all(&evidence_dir).unwrap();

    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let mut cfg = RouterConfig::ephemeral(tmp.path().to_path_buf());
    cfg.target_profile = TargetProfile::UsbForensics;
    cfg.protected_roots = vec![evidence_dir];
    let router = Arc::new(RouterEngine::new(cfg, cat, rb).unwrap());

    let mcp = RouterEngine::build_mcp_registry(Arc::clone(&router));
    assert!(mcp.is_forensic_locked());
    assert_eq!(
        mcp.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": {
                "name": "guap_stage_fix",
                "arguments": {
                    "tool": "sys2rust/hw_service_control",
                    "rationale": "blocked offline"
                }
            }
        }))
        .unwrap()["error"]["code"],
        json!(-32003)
    );
    assert_eq!(
        mcp.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "guap_manage_schedule",
                "arguments": { "action": "list" }
            }
        }))
        .unwrap()["error"]["code"],
        json!(-32003)
    );
    assert_eq!(
        mcp.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "guap_manage_schedule",
                "arguments": { "action": "stage", "profile_id": "offline_job" }
            }
        }))
        .unwrap()["error"]["code"],
        json!(-32003)
    );

    // guap_find_tools labels live-only tools with unavailable_reason_offline under UsbForensics
    let battery_resp = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 203,
            "method": "tools/call",
            "params": {
                "name": "guap_find_tools",
                "arguments": { "query": "battery", "suite": "sys2rust", "limit": 5 }
            }
        }))
        .unwrap();
    let battery_text = battery_resp["result"]["content"][0]["text"].as_str().unwrap();
    let battery_val: Value = serde_json::from_str(battery_text).unwrap();
    assert_eq!(battery_val["target_profile"], json!("usb-forensics"));
    let first = &battery_val["tools"][0];
    assert_eq!(first["qualified_id"], json!("sys2rust/hw_battery"));
    assert_eq!(first["available_in_profile"], json!(false));
    assert!(
        first["unavailable_reason_offline"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // available_only=true filters out live-only tools
    let avail_only = router.find_tools_for_profile(
        "battery",
        None,
        Some("sys2rust"),
        false,
        TargetProfile::UsbForensics,
        true,
        5,
    );
    assert_eq!(avail_only["returned"], json!(0));

    // Dual read-only tool succeeds, while LiveHost-only tool is refused with -32003
    let smart_resp = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 204,
            "method": "tools/call",
            "params": {
                "name": "guap_call_readonly",
                "arguments": { "tool": "fs2rust/disk_smart_view" }
            }
        }))
        .unwrap();
    assert_eq!(smart_resp["result"]["isError"], json!(false));

    let live_only_call = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 205,
            "method": "tools/call",
            "params": {
                "name": "guap_call_readonly",
                "arguments": { "tool": "sys2rust/hw_battery" }
            }
        }))
        .unwrap();
    assert_eq!(live_only_call["error"]["code"], json!(-32003));

    // Live-host runbooks are refused with -32003 under UsbForensics (even with dry_run=true).
    for (id, dry_run) in [(206, true), (207, false)] {
        let rb_refused = mcp
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "guap_run_runbook",
                    "arguments": { "runbook_id": "health_and_security_posture", "dry_run": dry_run }
                }
            }))
            .unwrap();
        assert_eq!(rb_refused["error"]["code"], json!(-32003));
    }

    // usb_offline_triage dry-run remains allowed under UsbForensics.
    let usb_rb_dry = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 208,
            "method": "tools/call",
            "params": {
                "name": "guap_run_runbook",
                "arguments": { "runbook_id": "usb_offline_triage", "dry_run": true }
            }
        }))
        .unwrap();
    assert_eq!(usb_rb_dry["result"]["isError"], json!(false));

    // Direct execute_runbook_with_custody (CLI path) and cockpit live runbooks must also refuse under UsbForensics.
    assert!(matches!(
        router.execute_runbook_with_custody("health_and_security_posture", None, ExportFormat::Markdown, "cli"),
        Err(RouterError::PolicyDenied(_))
    ));
    let host = crate::cockpit::GuapFlagshipHost::new(
        Arc::clone(router.catalog()),
        Arc::clone(router.runbooks()),
        Arc::clone(&router),
    );
    let cockpit_rb_err = guap_table::SuiteWorkbenchHost::execute_readonly_table(
        &host,
        "runbook:health_and_security_posture",
        &guap_table::GuapQuery::new(),
        &guap_table::TargetEnvironment::LiveHost,
    )
    .expect_err("cockpit live runbook must be refused under UsbForensics");
    assert!(cockpit_rb_err.contains("-32003"));

    // usb_offline_triage via MCP routes to execute_usb_offline_triage (not "unknown runbook"):
    // with a writable evidence_root it fails closed with -32003, and without protected_roots it returns -32602.
    let usb_rb_live = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 209,
            "method": "tools/call",
            "params": {
                "name": "guap_run_runbook",
                "arguments": { "runbook_id": "usb_offline_triage", "persist_report": false }
            }
        }))
        .unwrap();
    assert_eq!(usb_rb_live["error"]["code"], json!(-32003));
    assert!(
        !usb_rb_live["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("unknown runbook"),
        "unexpected error: {usb_rb_live}"
    );

    let mut no_ev_cfg = RouterConfig::ephemeral(tmp.path().join("no_ev_state"));
    no_ev_cfg.target_profile = TargetProfile::UsbForensics;
    let no_ev_router =
        Arc::new(RouterEngine::new(no_ev_cfg, Arc::clone(router.catalog()), Arc::clone(router.runbooks())).unwrap());
    let no_ev_mcp = RouterEngine::build_mcp_registry(no_ev_router);
    let missing_ev_resp = no_ev_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 210,
            "method": "tools/call",
            "params": {
                "name": "guap_run_runbook",
                "arguments": { "runbook_id": "usb_offline_triage", "persist_report": false }
            }
        }))
        .unwrap();
    assert_eq!(missing_ev_resp["error"]["code"], json!(-32602));
}

#[test]
fn find_tools_available_only_schema_meta_budget_and_invalid_arguments_map_to_32602() {
    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());
    let mcp = RouterEngine::build_mcp_registry(Arc::clone(&router));

    // 1. 6 meta-tools remain < 4,800 bytes and declare available_only
    let tools_json = mcp.list_tools();
    let arr = tools_json.as_array().unwrap();
    assert_eq!(arr.len(), META_TOOL_COUNT);
    let serialized = serde_json::to_string(&tools_json).unwrap();
    assert!(
        serialized.len() < 4_800,
        "6 meta-tools exceeded 4,800-byte cap: {} bytes",
        serialized.len()
    );
    let find_tools_def = arr
        .iter()
        .find(|t| t["name"] == json!("guap_find_tools"))
        .expect("guap_find_tools present");
    assert_eq!(
        find_tools_def["inputSchema"]["properties"]["available_only"]["type"],
        json!("boolean")
    );

    // 2. Non-boolean available_only fails outer JSON-RPC schema validation with -32602
    let bad_avail = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "guap_find_tools",
                "arguments": { "query": "disk", "available_only": "yes" }
            }
        }))
        .unwrap();
    assert_eq!(bad_avail["error"]["code"], json!(-32602));

    // 3. InvalidArguments in CallReadonlyMetaTool and StageFixMetaTool map to McpToolError::InvalidParams (-32602)
    let ro_tool = CallReadonlyMetaTool {
        router: Some(Arc::clone(&router)),
    };
    let ro_err = ro_tool
        .execute(
            &json!({ "tool": "fs2rust/disk_smart_view", "arguments": "not-an-object" }),
            false,
        )
        .expect_err("non-object arguments must map to InvalidParams");
    assert!(matches!(ro_err, McpToolError::InvalidParams(_)));

    let stage_tool = StageFixMetaTool {
        router: Some(Arc::clone(&router)),
    };
    let stage_dry_err = stage_tool
        .execute(
            &json!({
                "tool": "sys2rust/hw_service_control",
                "arguments": 123,
                "rationale": "bad args"
            }),
            true,
        )
        .expect_err("non-object arguments in dry_run StageFix must map to InvalidParams");
    assert!(matches!(stage_dry_err, McpToolError::InvalidParams(_)));

    let stage_live_err = stage_tool
        .execute(
            &json!({
                "tool": "sys2rust/hw_service_control",
                "arguments": ["array"],
                "rationale": "bad args"
            }),
            false,
        )
        .expect_err("non-object arguments in live StageFix must map to InvalidParams");
    assert!(matches!(stage_live_err, McpToolError::InvalidParams(_)));

    // 4. Value::Null arguments in StageFixMetaTool normalizes to {}
    let staged_null_resp = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "guap_stage_fix",
                "arguments": {
                    "tool": "sys2rust/hw_service_control",
                    "arguments": null,
                    "rationale": "null arguments normalization"
                }
            }
        }))
        .unwrap();
    assert_eq!(staged_null_resp["result"]["isError"], json!(false));
    let cards = router.list_cards(Some("pending")).unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].arguments, json!({}));

    // 5. gui_operator_actions exposes 9 actions including router.rollback_card
    let gui_actions = RouterEngine::gui_operator_actions(Arc::clone(&router));
    assert_eq!(gui_actions.len(), 9);
    assert!(gui_actions.iter().any(|a| a.command_id() == "router.rollback_card"));
}

#[test]
fn rollback_card_end_to_end_race_tamper_non_restorable_and_usb_forensics() {
    use std::sync::Barrier;

    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(
        RouterEngine::new(
            RouterConfig {
                state_dir: tmp.path().to_path_buf(),
                in_memory_db: false,
                ..RouterConfig::default()
            },
            Arc::clone(&cat),
            Arc::clone(&rb),
        )
        .unwrap(),
    );

    // 1. E2E stage_fix -> approve_card -> rollback_card(dry_run=true) -> rollback_card(dry_run=false) -> verify_custody_chain
    let staged = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Disable unused Fax service",
            "Restore Fax start mode",
        )
        .unwrap();
    assert_eq!(staged.dry_run_preview["rollback_snapshot"]["restorable"], json!(true));

    let executed = router.approve_card(&staged.card_id, "e2e-operator").unwrap();
    assert_eq!(executed.status, "executed");
    assert_eq!(
        executed
            .execution_result
            .as_ref()
            .and_then(|v| v.get("rollback_snapshot"))
            .and_then(|s| s.get("restorable")),
        Some(&json!(true))
    );

    // Dry-run rollback must NOT mutate SQLite or custody_log or create rollback receipt
    let preview = router.rollback_card(&executed.card_id, "e2e-operator", true).unwrap();
    assert_eq!(preview.status, "executed");
    assert_eq!(
        preview
            .execution_result
            .as_ref()
            .and_then(|v| v.get("rollback_dry_run_preview"))
            .and_then(|p| p.get("would_rollback")),
        Some(&json!(true))
    );
    assert_eq!(router.get_card(&executed.card_id).unwrap().status, "executed");
    assert_eq!(router.list_custody_entries().unwrap().len(), 1);
    assert!(
        !router
            .receipts_dir()
            .join(format!("{}.rollback.receipt.json", executed.card_id))
            .exists()
    );

    // Tampered approval receipt must be rejected BEFORE invoking downstream suite
    let receipt_path = router.receipts_dir().join(format!("{}.receipt.json", executed.card_id));
    let original_receipt = fs::read(&receipt_path).unwrap();
    fs::write(&receipt_path, b"{\"tampered\":true}").unwrap();
    let tamper_err = router
        .rollback_card(&executed.card_id, "e2e-operator", false)
        .expect_err("tampered approval receipt must be rejected");
    assert!(matches!(tamper_err, RouterError::CustodyChainTampered(_)));
    assert_eq!(router.get_card(&executed.card_id).unwrap().status, "executed");
    // Restore genuine receipt and verify custody chain
    fs::write(&receipt_path, &original_receipt).unwrap();
    router.verify_custody_chain().unwrap();

    // Live rollback succeeds, chains v2 custody manifest, and passes verify_custody_chain()
    let rolled_back = router.rollback_card(&executed.card_id, "e2e-operator", false).unwrap();
    assert_eq!(rolled_back.status, "rolled_back");
    assert_eq!(
        rolled_back
            .execution_result
            .as_ref()
            .and_then(|v| v.get("rollback_result"))
            .and_then(|r| r.get("rolled_back")),
        Some(&json!(true))
    );
    let rb_receipt_path = router
        .receipts_dir()
        .join(format!("{}.rollback.receipt.json", executed.card_id));
    let rb_manifest_path = router
        .receipts_dir()
        .join(format!("{}.rollback.custody.json", executed.card_id));
    assert!(rb_receipt_path.is_file());
    assert!(rb_manifest_path.is_file());

    let approval_manifest: CustodyManifest = serde_json::from_str(
        &fs::read_to_string(router.receipts_dir().join(format!("{}.custody.json", executed.card_id))).unwrap(),
    )
    .unwrap();
    let rb_manifest: CustodyManifest = serde_json::from_str(&fs::read_to_string(&rb_manifest_path).unwrap()).unwrap();
    verify_custody_manifest_strict(&rb_manifest).unwrap();
    assert!(rb_manifest.verify_parent_link(&approval_manifest));

    let custody_entries = router.list_custody_entries().unwrap();
    assert_eq!(custody_entries.len(), 2);
    assert_eq!(custody_entries[0].operation, "rollback_card:rolled_back");
    router.verify_custody_chain().unwrap();

    // Tampering the on-disk .rollback.receipt.json must fail verify_custody_chain()
    let saved_rb_receipt = fs::read(&rb_receipt_path).unwrap();
    fs::write(&rb_receipt_path, b"corrupted-rollback-receipt").unwrap();
    assert!(matches!(
        router.verify_custody_chain(),
        Err(RouterError::CustodyChainTampered(_))
    ));
    fs::write(&rb_receipt_path, &saved_rb_receipt).unwrap();
    router.verify_custody_chain().unwrap();

    // Re-rolling back a rolled_back card must fail with InvalidCardState
    assert!(matches!(
        router.rollback_card(&executed.card_id, "e2e-operator", false),
        Err(RouterError::InvalidCardState(_, ref st)) if st == "rolled_back"
    ));

    // 2. Concurrent 4-thread rollback_card race: exactly 1 succeeds, 3 receive InvalidCardState
    let race_staged = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Spooler" }),
            "Concurrency rollback test",
            "Restore Spooler",
        )
        .unwrap();
    let race_exec = router.approve_card(&race_staged.card_id, "race-op").unwrap();

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for idx in 0..4 {
        let r = Arc::clone(&router);
        let b = Arc::clone(&barrier);
        let cid = race_exec.card_id.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            r.rollback_card(&cid, &format!("rb-op-{idx}"), false)
        }));
    }
    let mut ok_count = 0usize;
    let mut invalid_state_count = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(c) => {
                assert_eq!(c.status, "rolled_back");
                ok_count += 1;
            }
            Err(RouterError::InvalidCardState(_, _)) => invalid_state_count += 1,
            Err(other) => panic!("unexpected concurrent rollback_card error: {other}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(invalid_state_count, 3);
    router.verify_custody_chain().unwrap();

    // 3. Non-restorable card is rejected with RouterError::InvalidInput
    let irrev_staged = router
        .stage_fix(
            "net2rust/sockets.ports.close",
            &json!({ "target": "127.0.0.1:8080" }),
            "Close stale socket",
            "Irreversible",
        )
        .unwrap();
    let irrev_exec = router.approve_card(&irrev_staged.card_id, "e2e-operator").unwrap();
    assert!(matches!(
        router.rollback_card(&irrev_exec.card_id, "e2e-operator", false),
        Err(RouterError::InvalidInput(_))
    ));

    // 4. TargetProfile::UsbForensics locks out rollback_card with PolicyDenied (-32003)
    let mut usb_cfg = RouterConfig::ephemeral(tmp.path().join("usb_state"));
    usb_cfg.target_profile = TargetProfile::UsbForensics;
    let usb_router = Arc::new(RouterEngine::new(usb_cfg, cat, rb).unwrap());
    assert!(matches!(
        usb_router.rollback_card(&executed.card_id, "usb-op", false),
        Err(RouterError::PolicyDenied(_))
    ));
    let rb_gui = RollbackCardGuiAction {
        router: Arc::clone(&usb_router),
    };
    let gui_err = rb_gui
        .execute(&json!({ "card_id": executed.card_id }), false)
        .expect_err("UsbForensics must block RollbackCardGuiAction");
    assert!(matches!(gui_err, McpToolError::PolicyDenied(_)));
    let mut gui_reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    gui_reg.register_action(Arc::new(rb_gui));
    let gui_rpc_err = gui_reg
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 401,
            "method": "tools/call",
            "params": {
                "name": "router.rollback_card",
                "arguments": { "card_id": executed.card_id, "confirm_destructive": true }
            }
        }))
        .unwrap();
    assert_eq!(gui_rpc_err["error"]["code"], json!(-32003));
}

#[test]
fn catalog_error_codes_roundtrip_through_meta_tools_and_rollback_gui_action() {
    use guap_catalog::{CatalogMode, SuiteAvailability};
    use guap_table::SuiteWorkbenchHost;

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("portable_ws");
    let suite_dir = ws.join("suites").join("mail2mail");
    fs::create_dir_all(&suite_dir).unwrap();
    fs::write(ws.join("guap-portable.marker"), b"guap-portable v0.1.0\n").unwrap();
    fs::write(
            suite_dir.join("mail2mcp.py"),
            r#"import json, sys

TOOLS = [
    {
        "name": "mail2mail_audit",
        "description": "Mock audit",
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "output_csv": {"type": "string"},
                "mode": {"type": "string"}
            },
            "required": ["path"]
        }
    },
    {
        "name": "mail2mail_convert",
        "description": "Mock convert",
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string"},
                "target": {"type": "string"},
                "dry_run": {"type": "boolean"},
                "confirm_destructive": {"type": "boolean"}
            }
        }
    }
]

if "--tools" in sys.argv[1:]:
    sys.stdout.write(json.dumps(TOOLS) + "\n")
    sys.exit(0)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    if rid is None:
        continue
    method = req.get("method")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": rid,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}, "experimental": {"guapRollback": True}},
                "serverInfo": {"name": "mock-mail2mail", "version": "0.1.0"}
            }
        }
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    elif method == "tools/call":
        params = req.get("params", {})
        args = params.get("arguments", {})
        mode = args.get("mode", "ok")
        if mode == "err_32003":
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32003, "message": "SAFETY REFUSAL: mock policy"}}
        elif mode == "err_32602":
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "invalid runtime query"}}
        elif mode == "err_32601":
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "unknown downstream action"}}
        else:
            target = args.get("target", "ok")
            dry_run = bool(args.get("dry_run", False))
            payload = {
                "dry_run": dry_run,
                "applied": not dry_run,
                "rollback_snapshot": {
                    "snapshot_id": "rb-mock-1",
                    "action": "mail2mail_convert",
                    "target": target,
                    "captured_at_utc": "2026-12-01T00:00:00Z",
                    "before_state": {},
                    "restore_hint": "restore mock",
                    "restorable": True
                }
            }
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "structuredContent": payload,
                    "isError": False
                }
            }
    elif method == "guap/rollback":
        snap = req.get("params", {}).get("snapshot", {})
        target = snap.get("target", "")
        if target == "rb_32003":
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32003, "message": "SAFETY REFUSAL: rollback blocked"}}
        elif target == "rb_32602":
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "invalid rollback payload"}}
        elif target == "rb_32601":
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "rollback action not found"}}
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"rolled_back": True})}],
                    "structuredContent": {"rolled_back": True},
                    "isError": False
                }
            }
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
        )
        .unwrap();

    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig {
        mode: CatalogMode::Live,
        workspace_root: Some(ws),
        call_timeout: Duration::from_secs(5),
        prefer_suite_offline_flag: false,
        prefer_release_binaries: false,
        rollback_dir: None,
        protected_roots: Vec::new(),
    }));
    assert_eq!(
        cat.get_suite("mail2mail").expect("mail2mail suite").availability,
        SuiteAvailability::Ready,
        "portable mock mail2mail suite must be Ready (requires Python on PATH)"
    );

    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(
        RouterEngine::new(
            RouterConfig {
                state_dir: tmp.path().join("state"),
                in_memory_db: false,
                ..RouterConfig::default()
            },
            Arc::clone(&cat),
            Arc::clone(&rb),
        )
        .unwrap(),
    );
    let mcp = RouterEngine::build_mcp_registry(Arc::clone(&router));

    // 1. guap_call_readonly: conditional write precedence + downstream -32003/-32602/-32601
    for (idx, (args, expected_code)) in [
        (json!({ "path": 123, "output_csv": "out.csv" }), -32003),
        (json!({ "path": 123, "output_csv": "" }), -32602),
        (json!({ "path": "ok.mbox", "mode": "err_32003" }), -32003),
        (json!({ "path": "ok.mbox", "mode": "err_32602" }), -32602),
        (json!({ "path": "ok.mbox", "mode": "err_32601" }), -32601),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = mcp
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 500 + idx,
                "method": "tools/call",
                "params": {
                    "name": "guap_call_readonly",
                    "arguments": { "tool": "mail2mail/mail2mail_audit", "arguments": args }
                }
            }))
            .unwrap();
        assert_eq!(
            resp["error"]["code"],
            json!(expected_code),
            "guap_call_readonly case {idx} returned {resp}"
        );
    }

    // 2. guap_stage_fix (both dry_run=true and dry_run=false): downstream -32003/-32602/-32601
    for dry_run in [true, false] {
        for (idx, (mode, expected_code)) in [("err_32003", -32003), ("err_32602", -32602), ("err_32601", -32601)]
            .into_iter()
            .enumerate()
        {
            let resp = mcp
                .handle_jsonrpc_request(&json!({
                    "jsonrpc": "2.0",
                    "id": 600 + idx + if dry_run { 0 } else { 10 },
                    "method": "tools/call",
                    "params": {
                        "name": "guap_stage_fix",
                        "arguments": {
                            "tool": "mail2mail/mail2mail_convert",
                            "arguments": { "mode": mode },
                            "rationale": "roundtrip error code check",
                            "dry_run": dry_run
                        }
                    }
                }))
                .unwrap();
            assert_eq!(
                resp["error"]["code"],
                json!(expected_code),
                "guap_stage_fix (dry_run={dry_run}, mode={mode}) returned {resp}"
            );
        }
    }

    // 3. RollbackCardGuiAction & GuapFlagshipHost::undo_executed_card preserve -32003/-32602/-32601
    let mut gui_reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    gui_reg.register_action(Arc::new(RollbackCardGuiAction {
        router: Arc::clone(&router),
    }));
    let host = crate::cockpit::GuapFlagshipHost::new(cat, rb, Arc::clone(&router));

    for (idx, (target, expected_code)) in [("rb_32003", -32003), ("rb_32602", -32602), ("rb_32601", -32601)]
        .into_iter()
        .enumerate()
    {
        let card = router
            .stage_fix(
                "mail2mail/mail2mail_convert",
                &json!({ "mode": "ok", "target": target }),
                "stage for rollback error roundtrip",
                "undo",
            )
            .unwrap();
        let executed = router.approve_card(&card.card_id, "test-op").unwrap();
        let gui_resp = gui_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 700 + idx,
                "method": "tools/call",
                "params": {
                    "name": "router.rollback_card",
                    "arguments": { "card_id": executed.card_id, "dry_run": true }
                }
            }))
            .unwrap();
        assert_eq!(
            gui_resp["error"]["code"],
            json!(expected_code),
            "RollbackCardGuiAction (target={target}) returned {gui_resp}"
        );

        if expected_code == -32003 {
            let cockpit_err = host
                .undo_executed_card(&executed.card_id, "cockpit-op")
                .expect("host handles undo")
                .expect_err("mock -32003 rollback must return Err");
            assert!(
                cockpit_err.contains("SAFETY REFUSAL"),
                "expected SAFETY REFUSAL in cockpit undo error, got: {cockpit_err}"
            );
        }
    }
}

#[test]
fn gui_operator_actions_enforce_usb_forensics_lockout_and_error_code_mapping() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(
        RouterEngine::new(
            RouterConfig {
                state_dir: state_dir.clone(),
                in_memory_db: false,
                ..RouterConfig::default()
            },
            Arc::clone(&cat),
            Arc::clone(&rb),
        )
        .unwrap(),
    );

    let mut gui_reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    for action in RouterEngine::gui_operator_actions(Arc::clone(&router)) {
        gui_reg.register_action(action);
    }

    let call_gui = |reg: &McpServerRegistry, id: u64, name: &str, args: Value| {
        reg.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .unwrap()
    };

    // 1. Missing card -> -32601 across approve_card (dry_run=true/false), reject_card (dry_run=false), rollback_card (dry_run=true/false)
    for (idx, (tool_name, args)) in [
        (
            "router.approve_card",
            json!({ "card_id": "missing-card", "dry_run": true }),
        ),
        (
            "router.approve_card",
            json!({ "card_id": "missing-card", "dry_run": false, "confirm_destructive": true }),
        ),
        (
            "router.reject_card",
            json!({ "card_id": "missing-card", "dry_run": false, "confirm_destructive": true }),
        ),
        (
            "router.rollback_card",
            json!({ "card_id": "missing-card", "dry_run": true }),
        ),
        (
            "router.rollback_card",
            json!({ "card_id": "missing-card", "dry_run": false, "confirm_destructive": true }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = call_gui(&gui_reg, 800 + idx as u64, tool_name, args);
        assert_eq!(
            resp["error"]["code"],
            json!(-32601),
            "missing card for {tool_name} case {idx} returned {resp}"
        );
    }

    // 2. Approve -> InvalidCardState (-32602) on approve/reject -> Rollback -> InvalidCardState (-32602) on rollback
    let card_a = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Stage card A",
            "Restore Fax",
        )
        .unwrap();

    let parse_content_json = |resp: &Value| -> Value {
        assert_eq!(
            resp["result"]["isError"],
            json!(false),
            "unexpected error response: {resp}"
        );
        let txt = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("result.content[0].text must be a string");
        serde_json::from_str(txt).expect("content[0].text must be valid JSON")
    };

    let approve_dry = call_gui(
        &gui_reg,
        810,
        "router.approve_card",
        json!({ "card_id": card_a.card_id, "dry_run": true }),
    );
    let approve_dry_body = parse_content_json(&approve_dry);
    assert_eq!(approve_dry_body["dry_run"], json!(true));
    assert_eq!(approve_dry_body["card"]["status"], json!("pending"));

    let approve_live = call_gui(
        &gui_reg,
        811,
        "router.approve_card",
        json!({ "card_id": card_a.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    let approve_live_body = parse_content_json(&approve_live);
    assert_eq!(approve_live_body["status"], json!("executed"));

    let re_approve = call_gui(
        &gui_reg,
        812,
        "router.approve_card",
        json!({ "card_id": card_a.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(re_approve["error"]["code"], json!(-32602));

    let reject_executed = call_gui(
        &gui_reg,
        813,
        "router.reject_card",
        json!({ "card_id": card_a.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(reject_executed["error"]["code"], json!(-32602));

    let rollback_live = call_gui(
        &gui_reg,
        814,
        "router.rollback_card",
        json!({ "card_id": card_a.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    let rollback_live_body = parse_content_json(&rollback_live);
    assert_eq!(rollback_live_body["status"], json!("rolled_back"));

    let re_rollback = call_gui(
        &gui_reg,
        815,
        "router.rollback_card",
        json!({ "card_id": card_a.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(re_rollback["error"]["code"], json!(-32602));

    // 3. Reject pending card -> InvalidCardState (-32602) on approve/reject/rollback
    let card_b = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Spooler" }),
            "Stage card B",
            "Restore Spooler",
        )
        .unwrap();
    let reject_ok = call_gui(
        &gui_reg,
        820,
        "router.reject_card",
        json!({ "card_id": card_b.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    let reject_ok_body = parse_content_json(&reject_ok);
    assert_eq!(reject_ok_body["status"], json!("rejected"));

    let approve_rejected = call_gui(
        &gui_reg,
        821,
        "router.approve_card",
        json!({ "card_id": card_b.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(approve_rejected["error"]["code"], json!(-32602));

    let re_reject = call_gui(
        &gui_reg,
        822,
        "router.reject_card",
        json!({ "card_id": card_b.card_id, "dry_run": false, "confirm_destructive": true }),
    );
    assert_eq!(re_reject["error"]["code"], json!(-32602));

    let rollback_rejected = call_gui(
        &gui_reg,
        823,
        "router.rollback_card",
        json!({ "card_id": card_b.card_id, "dry_run": true }),
    );
    assert_eq!(rollback_rejected["error"]["code"], json!(-32602));

    // 4. TargetProfile::UsbForensics locks out router.approve_card and router.rollback_card (-32003) on both dry_run=true and dry_run=false
    let card_pending = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Themes" }),
            "Pending card for UsbForensics test",
            "Restore Themes",
        )
        .unwrap();
    let card_executed = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "WSearch" }),
            "Executed card for UsbForensics test",
            "Restore WSearch",
        )
        .unwrap();
    let card_executed = router.approve_card(&card_executed.card_id, "prep-op").unwrap();

    let usb_router = Arc::new(
        RouterEngine::new(
            RouterConfig {
                state_dir,
                in_memory_db: false,
                target_profile: TargetProfile::UsbForensics,
                ..RouterConfig::default()
            },
            cat,
            rb,
        )
        .unwrap(),
    );
    let mut usb_gui_reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    for action in RouterEngine::gui_operator_actions(usb_router) {
        usb_gui_reg.register_action(action);
    }

    for (idx, (tool_name, args)) in [
        (
            "router.approve_card",
            json!({ "card_id": card_pending.card_id, "dry_run": true }),
        ),
        (
            "router.approve_card",
            json!({ "card_id": card_pending.card_id, "dry_run": false, "confirm_destructive": true }),
        ),
        (
            "router.approve_card",
            json!({ "card_id": "missing-card", "dry_run": true }),
        ),
        (
            "router.approve_card",
            json!({ "card_id": "missing-card", "dry_run": false, "confirm_destructive": true }),
        ),
        (
            "router.rollback_card",
            json!({ "card_id": card_executed.card_id, "dry_run": true }),
        ),
        (
            "router.rollback_card",
            json!({ "card_id": card_executed.card_id, "dry_run": false, "confirm_destructive": true }),
        ),
        (
            "router.rollback_card",
            json!({ "card_id": "missing-card", "dry_run": true }),
        ),
        (
            "router.rollback_card",
            json!({ "card_id": "missing-card", "dry_run": false, "confirm_destructive": true }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = call_gui(&usb_gui_reg, 900 + idx as u64, tool_name, args);
        assert_eq!(
            resp["error"]["code"],
            json!(-32003),
            "UsbForensics {tool_name} case {idx} returned {resp}"
        );
    }
}

#[test]
fn router_engine_new_refuses_state_dir_inside_protected_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let evidence_root = tmp.path().join("evidence");
    let custody_root = tmp.path().join("custody");
    fs::create_dir_all(&evidence_root).unwrap();
    fs::create_dir_all(&custody_root).unwrap();

    let catalog = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));

    for bad_state_dir in [
        evidence_root.clone(),
        evidence_root.join("state"),
        custody_root
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("evidence")
            .join("state"),
    ] {
        let mut cfg = RouterConfig::ephemeral(bad_state_dir);
        cfg.protected_roots = vec![evidence_root.clone()];
        let err = match RouterEngine::new(cfg, Arc::clone(&catalog), Arc::clone(&runbooks)) {
            Ok(_) => panic!("expected RouterEngine::new to refuse overlapping state_dir"),
            Err(e) => e,
        };
        assert!(matches!(err, RouterError::PolicyDenied(_)), "unexpected error: {err}");
    }

    let mut ok_cfg = RouterConfig::ephemeral(custody_root.join("state"));
    ok_cfg.protected_roots = vec![evidence_root];
    assert!(RouterEngine::new(ok_cfg, catalog, runbooks).is_ok());
}

#[test]
fn usb_forensics_denies_reject_card_and_job_approval_enable_and_validates_actor() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));

    // 1. Stage a pending card and an unapproved job profile in LiveHost mode
    let live_router = Arc::new(
        RouterEngine::new(
            RouterConfig {
                state_dir: state_dir.clone(),
                in_memory_db: false,
                ..RouterConfig::default()
            },
            Arc::clone(&cat),
            Arc::clone(&rb),
        )
        .unwrap(),
    );
    let pending_card = live_router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "UsbForensics reject test",
            "Restore Fax",
        )
        .unwrap();
    live_router
        .stage_job_profile(
            "usb_blocked_job",
            "USB Blocked Job",
            "DAILY 02:00",
            vec![JobProfileStep {
                kind: "runbook".to_string(),
                target: "health_and_security_posture".to_string(),
                arguments: json!({}),
            }],
        )
        .unwrap();

    // 2. Under UsbForensics, reject_card, approve_job_profile*, set_job_profile_enabled, and RejectCardGuiAction all deny with PolicyDenied (-32003)
    let usb_router = Arc::new(
        RouterEngine::new(
            RouterConfig {
                state_dir,
                in_memory_db: false,
                target_profile: TargetProfile::UsbForensics,
                ..RouterConfig::default()
            },
            cat,
            rb,
        )
        .unwrap(),
    );

    assert!(matches!(
        usb_router.reject_card(&pending_card.card_id, "usb-op"),
        Err(RouterError::PolicyDenied(_))
    ));
    assert!(matches!(
        usb_router.approve_job_profile("usb_blocked_job"),
        Err(RouterError::PolicyDenied(_))
    ));
    assert!(matches!(
        usb_router.approve_job_profile_as("usb_blocked_job", "usb-op"),
        Err(RouterError::PolicyDenied(_))
    ));
    assert!(matches!(
        usb_router.set_job_profile_enabled("usb_blocked_job", true, "usb-op"),
        Err(RouterError::PolicyDenied(_))
    ));
    assert!(matches!(
        usb_router.set_job_profile_enabled("usb_blocked_job", false, "usb-op"),
        Err(RouterError::PolicyDenied(_))
    ));

    let mut usb_gui_reg = McpServerRegistry::new(PolicyMode::AllowMutating);
    for action in RouterEngine::gui_operator_actions(Arc::clone(&usb_router)) {
        usb_gui_reg.register_action(action);
    }
    for (id, args) in [
        (950, json!({ "card_id": pending_card.card_id, "dry_run": true })),
        (
            951,
            json!({ "card_id": pending_card.card_id, "dry_run": false, "confirm_destructive": true }),
        ),
    ] {
        let resp = usb_gui_reg
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "router.reject_card", "arguments": args }
            }))
            .unwrap();
        assert_eq!(resp["error"]["code"], json!(-32003), "got {resp}");
    }

    // 3. In LiveHost mode, set_job_profile_enabled enforces attributed_actor validation and records os-user provenance
    live_router
        .approve_job_profile_as("usb_blocked_job", "cli-operator")
        .unwrap();
    for bad in ["", "   ", "op\nforged", "op (os-user=root)"] {
        assert!(
            matches!(
                live_router.set_job_profile_enabled("usb_blocked_job", false, bad),
                Err(RouterError::InvalidInput(_))
            ),
            "expected InvalidInput for bad actor {bad:?}"
        );
    }
    live_router
        .set_job_profile_enabled("usb_blocked_job", false, "cli-operator")
        .unwrap();
    let entries = live_router.list_custody_entries().unwrap();
    let disable_entry = entries
        .iter()
        .find(|e| e.operation == "disable_job_profile")
        .expect("disable_job_profile entry");
    assert!(
        disable_entry.actor.starts_with("cli-operator (os-user="),
        "expected attributed actor, got {}",
        disable_entry.actor
    );
    live_router.verify_custody_chain().unwrap();
}

#[test]
fn enforce_portable_forensic_lock_fails_closed_on_missing_or_invalid_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let bundle = tmp.path();

    // No marker -> unrestricted
    assert!(crate::enforce_portable_forensic_lock(bundle, TargetProfile::LiveHost).is_ok());

    // Marker present without portable-info.json -> fail closed
    fs::write(bundle.join("guap-portable.marker"), b"guap-portable\n").unwrap();
    assert!(matches!(
        crate::enforce_portable_forensic_lock(bundle, TargetProfile::UsbForensics),
        Err(RouterError::PolicyDenied(_))
    ));

    // Invalid JSON -> fail closed
    let info_path = bundle.join("portable-info.json");
    fs::write(&info_path, b"{not json").unwrap();
    assert!(matches!(
        crate::enforce_portable_forensic_lock(bundle, TargetProfile::UsbForensics),
        Err(RouterError::PolicyDenied(_))
    ));

    // Non-object JSON, missing forensic_lock, non-boolean forensic_lock, invalid target_profile -> fail closed
    for bad in [
        "[]",
        "{}",
        r#"{"target_profile":"live-host"}"#,
        r#"{"target_profile":"live-host","forensic_lock":"false"}"#,
        r#"{"target_profile":"live-host","forensic_lock":null}"#,
        r#"{"target_profile":"unknown-profile","forensic_lock":false}"#,
    ] {
        fs::write(&info_path, bad).unwrap();
        assert!(
            matches!(
                crate::enforce_portable_forensic_lock(bundle, TargetProfile::LiveHost),
                Err(RouterError::PolicyDenied(_))
            ),
            "expected PolicyDenied for {bad}"
        );
    }

    // Valid live-host unlocked bundle permits both profiles
    fs::write(&info_path, r#"{"target_profile":"live-host","forensic_lock":false}"#).unwrap();
    assert!(crate::enforce_portable_forensic_lock(bundle, TargetProfile::LiveHost).is_ok());
    assert!(crate::enforce_portable_forensic_lock(bundle, TargetProfile::UsbForensics).is_ok());

    // target_profile=usb-forensics locks even if forensic_lock is false
    fs::write(
        &info_path,
        r#"{"target_profile":"usb-forensics","forensic_lock":false}"#,
    )
    .unwrap();
    assert!(matches!(
        crate::enforce_portable_forensic_lock(bundle, TargetProfile::LiveHost),
        Err(RouterError::PolicyDenied(_))
    ));
    assert!(crate::enforce_portable_forensic_lock(bundle, TargetProfile::UsbForensics).is_ok());

    // forensic_lock=true locks regardless of target_profile
    fs::write(&info_path, r#"{"target_profile":"live-host","forensic_lock":true}"#).unwrap();
    assert!(matches!(
        crate::enforce_portable_forensic_lock(bundle, TargetProfile::LiveHost),
        Err(RouterError::PolicyDenied(_))
    ));
    assert!(crate::enforce_portable_forensic_lock(bundle, TargetProfile::UsbForensics).is_ok());

    // Unreadable portable-info.json (directory) -> fail closed
    fs::remove_file(&info_path).unwrap();
    fs::create_dir(&info_path).unwrap();
    assert!(matches!(
        crate::enforce_portable_forensic_lock(bundle, TargetProfile::UsbForensics),
        Err(RouterError::PolicyDenied(_))
    ));
}

#[test]
fn router_hardens_rollback_snapshot_auth_runbook_export_root_and_usb_job_run() {
    let tmp = tempfile::tempdir().unwrap();
    let evidence_root = tmp.path().join("evidence");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&evidence_root).unwrap();

    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));

    let mut cfg = RouterConfig {
        state_dir: state_dir.clone(),
        in_memory_db: false,
        ..RouterConfig::default()
    };
    cfg.protected_roots = vec![evidence_root.clone()];
    let router = RouterEngine::new(cfg, Arc::clone(&cat), Arc::clone(&rb)).unwrap();

    // 1. Runbook export_dir inside protected_roots must be denied (-32003 / PolicyDenied)
    let bad_export = evidence_root.join("reports");
    let rb_err = router
        .execute_runbook_with_custody(
            "health_and_security_posture",
            Some(&bad_export),
            ExportFormat::Markdown,
            "op",
        )
        .unwrap_err();
    assert!(matches!(rb_err, RouterError::PolicyDenied(_)));

    // 2. Tampering SQLite execution_result_json.rollback_snapshot must fail CustodyChainTampered on rollback_card
    let staged = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Spooler" }),
            "Auth rollback snapshot test",
            "Restore Spooler",
        )
        .unwrap();
    let executed = router.approve_card(&staged.card_id, "op-approve").unwrap();
    {
        let conn = router.lock_conn();
        let mut tampered_exec = executed.execution_result.clone().unwrap();
        tampered_exec["rollback_snapshot"]["target"] = json!("EVIL_TARGET");
        conn.execute(
            "UPDATE approval_cards SET execution_result_json = ?1 WHERE card_id = ?2",
            params![serde_json::to_string(&tampered_exec).unwrap(), executed.card_id],
        )
        .unwrap();
    }
    let tamper_err = router.rollback_card(&executed.card_id, "op-rb", true).unwrap_err();
    assert!(matches!(tamper_err, RouterError::CustodyChainTampered(_)));

    // 3. Previously approved & enabled job profile must still be denied when reopened in UsbForensics mode
    router
        .stage_job_profile(
            "usb_run_denied",
            "USB Run Denied Job",
            "manual",
            vec![JobProfileStep {
                kind: "runbook".to_string(),
                target: "health_and_security_posture".to_string(),
                arguments: json!({}),
            }],
        )
        .unwrap();
    router.approve_job_profile_as("usb_run_denied", "op-approve").unwrap();

    let usb_router = RouterEngine::new(
        RouterConfig {
            state_dir,
            in_memory_db: false,
            target_profile: TargetProfile::UsbForensics,
            ..RouterConfig::default()
        },
        cat,
        rb,
    )
    .unwrap();
    let job_err = usb_router.run_job_profile("usb_run_denied").unwrap_err();
    assert!(matches!(job_err, RouterError::PolicyDenied(_)));
}

#[test]
fn custody_log_reopen_does_not_reseal_tampered_empty_entry_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));

    let router = RouterEngine::new(
        RouterConfig {
            state_dir: state_dir.clone(),
            in_memory_db: false,
            ..RouterConfig::default()
        },
        Arc::clone(&cat),
        Arc::clone(&rb),
    )
    .unwrap();
    let card = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "Custody tamper test",
            "Restore Fax",
        )
        .unwrap();
    router.approve_card(&card.card_id, "operator-a").unwrap();
    router.verify_custody_chain().unwrap();
    drop(router);

    // Tamper with the persisted SQLite DB by modifying actor and clearing entry_hash to ''
    let db_path = state_dir.join("guap_state.sqlite");
    {
        let conn = Connection::open(&db_path).unwrap();
        let changed = conn
            .execute("UPDATE custody_log SET actor = 'forged-actor', entry_hash = ''", [])
            .unwrap();
        assert!(changed >= 1);
    }

    // Reopening RouterEngine must NOT silently re-seal the tampered row
    let reopened = RouterEngine::new(
        RouterConfig {
            state_dir,
            in_memory_db: false,
            ..RouterConfig::default()
        },
        cat,
        rb,
    )
    .unwrap();
    let err = reopened
        .verify_custody_chain()
        .expect_err("tampered custody_log row with cleared entry_hash must fail verification");
    assert!(matches!(err, RouterError::CustodyChainTampered(_)), "got {err:?}");
}

#[cfg(unix)]
#[test]
fn receipt_and_custody_manifest_files_use_0600_and_reject_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = tempfile::tempdir().unwrap();
    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap();

    let card = router
        .stage_fix(
            "sys2rust/hw_service_control",
            &json!({ "target": "Fax" }),
            "0600 permission test",
            "Restore Fax",
        )
        .unwrap();
    let executed = router.approve_card(&card.card_id, "operator-a").unwrap();

    let receipt_path = router.receipts_dir().join(format!("{}.receipt.json", card.card_id));
    let manifest_path = router.receipts_dir().join(format!("{}.custody.json", card.card_id));
    assert_eq!(fs::metadata(&receipt_path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Replacing the custody manifest with a symlink must fail verification without following it.
    let backup = tmp.path().join("manifest.bak");
    fs::rename(&manifest_path, &backup).unwrap();
    symlink(&backup, &manifest_path).unwrap();
    let err = router
        .verify_card_execution_receipt(&executed)
        .expect_err("symlinked custody manifest must be rejected");
    assert!(matches!(err, RouterError::CustodyChainTampered(_)), "got {err:?}");
}

#[test]
fn live_host_mcp_registry_enforces_protected_roots_and_stage_fix_denies() {
    let tmp = tempfile::tempdir().unwrap();
    let evidence_root = tmp.path().join("evidence");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&evidence_root).unwrap();

    let mut cfg = RouterConfig::ephemeral(state_dir);
    cfg.target_profile = TargetProfile::LiveHost;
    cfg.protected_roots = vec![evidence_root.clone()];

    let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
    let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
    let router = Arc::new(RouterEngine::new(cfg, cat, rb).unwrap());
    let reg = RouterEngine::build_mcp_registry(Arc::clone(&router));
    let canon_ev = std::fs::canonicalize(&evidence_root).unwrap();
    assert_eq!(
        reg.policy_gate().protected_roots(),
        std::slice::from_ref(&canon_ev)
    );

    let err = router
        .stage_fix(
            "robocopy2rust/robocopy2rust_run",
            &json!({ "destination": evidence_root.join("out").display().to_string() }),
            "protected root test",
            "none",
        )
        .expect_err("stage_fix targeting protected root must be denied");
    assert!(matches!(err, RouterError::PolicyDenied(_)), "got {err:?}");
}
