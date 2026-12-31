use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Component;

use super::*;

const MAX_CUSTODY_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
static RECEIPT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn read_bounded_bytes(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, RouterError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        RouterError::CustodyChainTampered(format!("missing or unreadable {label} '{}': {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(RouterError::CustodyChainTampered(format!(
            "refusing to read symlinked or non-regular {label} '{}'",
            path.display()
        )));
    }
    let file = fs::File::open(path).map_err(|e| {
        RouterError::CustodyChainTampered(format!("missing or unreadable {label} '{}': {e}", path.display()))
    })?;
    let opened_meta = file.metadata().map_err(|e| {
        RouterError::CustodyChainTampered(format!("failed inspecting {label} '{}': {e}", path.display()))
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(RouterError::CustodyChainTampered(format!(
            "refusing to read non-regular {label} '{}'",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            return Err(RouterError::CustodyChainTampered(format!(
                "{label} '{}' changed during open",
                path.display()
            )));
        }
    }
    let mut out = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| RouterError::CustodyChainTampered(format!("failed to read {label} '{}': {e}", path.display())))?;
    if out.len() as u64 > max_bytes {
        return Err(RouterError::CustodyChainTampered(format!(
            "{label} '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(out)
}

fn ensure_not_symlink(path: &Path, label: &str) -> Result<(), RouterError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(RouterError::PolicyDenied(format!(
            "refusing to write {label} through symbolic link '{}'",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(RouterError::Io(err)),
    }
}

fn write_bytes_atomic_no_symlink(
    parent_dir: &Path,
    target_path: &Path,
    bytes: &[u8],
    label: &str,
) -> Result<(), RouterError> {
    ensure_not_symlink(parent_dir, "receipts directory")?;
    fs::create_dir_all(parent_dir)?;
    ensure_not_symlink(parent_dir, "receipts directory")?;
    ensure_not_symlink(target_path, label)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| RouterError::InvalidInput(format!("invalid {label} path '{}'", target_path.display())))?;

    for _ in 0..64 {
        let seq = RECEIPT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
        let nonce = nanos
            .wrapping_mul(6364136223846793005)
            .wrapping_add(seq.wrapping_mul(1442695040888963407));
        let tmp_path = parent_dir.join(format!(".{file_name}.tmp.{}.{nonce:016x}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(mut f) => {
                let write_res = f.write_all(bytes).and_then(|()| f.sync_all());
                drop(f);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(RouterError::Io(err));
                }
                if let Err(err) = fs::rename(&tmp_path, target_path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(RouterError::Io(err));
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(RouterError::Io(err)),
        }
    }
    Err(RouterError::Io(io::Error::other(format!(
        "failed to create unique temporary file for {label} in '{}'",
        parent_dir.display()
    ))))
}

fn write_custody_manifest_atomic(
    parent_dir: &Path,
    manifest: &CustodyManifest,
    manifest_path: &Path,
    label: &str,
) -> Result<(), RouterError> {
    let manifest_bytes = if manifest.custody_version.is_some_and(|v| v >= 2) {
        let mut sealed = manifest.clone();
        sealed.seal_envelope();
        serde_json::to_vec_pretty(&sealed)?
    } else {
        serde_json::to_vec_pretty(manifest)?
    };
    write_bytes_atomic_no_symlink(parent_dir, manifest_path, &manifest_bytes, label)
}

impl RouterEngine {
    pub fn new(
        config: RouterConfig,
        catalog: Arc<SuiteCatalog>,
        runbooks: Arc<RunbookEngine>,
    ) -> Result<Self, RouterError> {
        if let Some(root) = config
            .protected_roots
            .iter()
            .find(|root| is_inside_root(&config.state_dir, root))
        {
            return Err(RouterError::PolicyDenied(format!(
                "state_dir '{}' cannot reside inside protected root '{}'",
                config.state_dir.display(),
                root.display()
            )));
        }
        fs::create_dir_all(&config.state_dir)?;
        let mut conn = if config.in_memory_db {
            Connection::open_in_memory()?
        } else {
            let db_path = config.state_dir.join("guap_state.sqlite");
            Connection::open(db_path)?
        };
        conn.busy_timeout(Duration::from_secs(10))?;
        if !config.in_memory_db {
            retry_on_sqlite_busy(|| conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;"))?;
        }
        retry_on_sqlite_busy(|| init_schema_and_defaults(&mut conn))?;
        Ok(Self {
            config,
            catalog,
            runbooks,
            conn: Mutex::new(conn),
        })
    }

    pub(super) fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| {
            tracing::warn!("recovering poisoned SQLite connection mutex in guap-router");
            poisoned.into_inner()
        })
    }

    pub fn config(&self) -> &RouterConfig {
        &self.config
    }

    pub fn target_profile(&self) -> TargetProfile {
        self.config.target_profile
    }

    pub fn catalog(&self) -> &Arc<SuiteCatalog> {
        &self.catalog
    }

    pub fn runbooks(&self) -> &Arc<RunbookEngine> {
        &self.runbooks
    }

    pub fn reports_dir(&self) -> PathBuf {
        self.config.state_dir.join("reports")
    }

    pub fn receipts_dir(&self) -> PathBuf {
        self.config.state_dir.join("receipts")
    }

    /// Meta-Tool 1: `guap_host_summary`
    pub fn host_summary(&self) -> Result<Value, RouterError> {
        let host = collect_host_summary(&self.catalog);
        let pending_cards = self.count_pending_cards()?;
        let jobs = self.list_job_profiles()?;
        let runbook_ids: Vec<&str> = CORE_RUNBOOKS.iter().map(|r| r.id).collect();
        Ok(json!({
            "host": host,
            "target_profile": self.config.target_profile,
            "llm_endpoint": self.config.llm_endpoint,
            "state_dir": self.config.state_dir.display().to_string(),
            "pending_approval_cards": pending_cards,
            "job_profiles_count": jobs.len(),
            "available_runbooks": runbook_ids,
        }))
    }

    fn validate_export_dir(&self, export_dir: Option<&Path>) -> Result<(), RouterError> {
        if let Some(dir) = export_dir
            && let Some(root) = self
                .config
                .protected_roots
                .iter()
                .find(|root| is_inside_root(dir, root))
        {
            return Err(RouterError::PolicyDenied(format!(
                "export_dir '{}' cannot reside inside protected root '{}'",
                dir.display(),
                root.display()
            )));
        }
        Ok(())
    }

    /// Execute Runbook #7 (`usb_offline_triage`) and record a chained entry in `custody_log`.
    pub fn execute_usb_offline_triage(
        &self,
        context: TargetContext,
        export_dir: Option<&Path>,
        format: ExportFormat,
        actor: &str,
    ) -> Result<RunbookReport, RouterError> {
        self.validate_export_dir(export_dir)?;
        let report = self.runbooks.execute_usb_offline_triage(context, export_dir, format)?;
        let manifest_path = report
            .exported_manifest_path
            .clone()
            .unwrap_or_else(|| format!("memory://runbooks/{}", report.runbook_id));
        self.record_custody_entry(
            actor,
            "runbook",
            &report.runbook_id,
            &report.custody.merkle_root_sha256,
            &report.custody.merkle_root_sha512,
            &manifest_path,
        )?;
        Ok(report)
    }

    /// Execute a deterministic runbook with explicit export directory, format, and actor attribution,
    /// recording a tamper-evident hash-chained custody entry in `custody_log`.
    pub fn execute_runbook_with_custody(
        &self,
        runbook_id: &str,
        export_dir: Option<&Path>,
        format: ExportFormat,
        actor: &str,
    ) -> Result<RunbookReport, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(format!(
                "runbook '{runbook_id}' targets live host state and is disabled in UsbForensics mode (only 'usb_offline_triage' is permitted)"
            )));
        }
        self.validate_export_dir(export_dir)?;
        let report = self.runbooks.execute(runbook_id, export_dir, format)?;
        let manifest_path = report
            .exported_manifest_path
            .clone()
            .unwrap_or_else(|| format!("memory://runbooks/{}", report.runbook_id));
        self.record_custody_entry(
            actor,
            "runbook",
            &report.runbook_id,
            &report.custody.merkle_root_sha256,
            &report.custody.merkle_root_sha512,
            &manifest_path,
        )?;
        Ok(report)
    }

    /// Meta-Tool 2: `guap_run_runbook`
    pub fn run_runbook(&self, runbook_id: &str, persist_report: bool) -> Result<Value, RouterError> {
        let export_dir = if persist_report { Some(self.reports_dir()) } else { None };
        let report = self.execute_runbook_with_custody(
            runbook_id,
            export_dir.as_deref(),
            ExportFormat::Markdown,
            "guap-router",
        )?;
        Ok(json!({
            "runbook_id": report.runbook_id,
            "title": report.title,
            "executed_at": report.executed_at,
            "total_duration_ms": report.total_duration_ms,
            "findings": report.findings,
            "merkle_root_sha256": report.custody.merkle_root_sha256,
            "exported_report_path": report.exported_report_path,
        }))
    }

    /// Meta-Tool 3: `guap_find_tools`
    pub fn find_tools(
        &self,
        query: &str,
        domain: Option<&str>,
        suite: Option<&str>,
        read_only_only: bool,
        limit: usize,
    ) -> Value {
        self.find_tools_for_profile(
            query,
            domain,
            suite,
            read_only_only,
            self.config.target_profile,
            false,
            limit,
        )
    }

    /// Profile-aware tool search used by `guap_find_tools`, labeling unavailable live-only tools
    /// under [`TargetProfile::UsbForensics`] and optionally filtering them when `available_only` is true.
    #[allow(clippy::too_many_arguments)]
    pub fn find_tools_for_profile(
        &self,
        query: &str,
        domain: Option<&str>,
        suite: Option<&str>,
        read_only_only: bool,
        profile: TargetProfile,
        available_only: bool,
        limit: usize,
    ) -> Value {
        let cap = limit.clamp(1, 5);
        let matches = self.catalog.search_tools_for_profile(
            query,
            domain,
            suite,
            read_only_only,
            available_only.then_some(profile),
            cap,
        );
        let items: Vec<Value> = matches
            .into_iter()
            .map(|t| {
                let available = t.target_metadata.is_available_in(profile);
                let reason = if !available && profile == TargetProfile::UsbForensics {
                    t.target_metadata
                        .unavailable_reason_offline
                        .clone()
                        .or_else(|| Some("Tool requires live host context and active OS APIs.".to_string()))
                } else {
                    None
                };
                json!({
                    "qualified_id": t.qualified_id,
                    "suite_id": t.suite_id,
                    "domain": t.domain,
                    "read_only": t.read_only,
                    "target_mode": t.target_metadata.target_mode,
                    "available_in_profile": available,
                    "unavailable_reason_offline": reason,
                    "description": t.description,
                    "input_schema": t.input_schema,
                })
            })
            .collect();
        json!({
            "query": query,
            "target_profile": profile,
            "returned": items.len(),
            "tools": items,
        })
    }

    /// Meta-Tool 4: `guap_call_readonly`
    pub fn call_readonly(
        &self,
        tool_ref: &str,
        arguments: &Value,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<Value, RouterError> {
        let resolved = self.catalog.resolve_tool(tool_ref)?;
        if !resolved.target_metadata.is_available_in(self.config.target_profile) {
            let reason = resolved
                .target_metadata
                .unavailable_reason_offline
                .clone()
                .unwrap_or_else(|| "Tool requires live host context and active OS APIs.".to_string());
            return Err(RouterError::PolicyDenied(format!(
                "tool '{}' is unavailable in {:?} profile: {reason}",
                resolved.qualified_id, self.config.target_profile
            )));
        }
        let row_cap = max_rows.clamp(1, 100);
        let byte_cap = max_bytes.clamp(512, 32_768);
        let outcome = self.catalog.call_tool(tool_ref, arguments, ToolExecMode::ReadOnly)?;
        let bounded = bound_payload(&outcome.payload, row_cap, byte_cap);
        Ok(json!({
            "qualified_id": outcome.qualified_id,
            "suite_id": outcome.suite_id,
            "simulated": outcome.simulated,
            "result": bounded,
        }))
    }

    /// Meta-Tool 5: `guap_stage_fix`
    /// Runs `DryRunPreview` first and creates a `pending` Approval Card.
    /// NEVER mutates host state without subsequent human `approve_card`.
    pub fn stage_fix(
        &self,
        tool_ref: &str,
        arguments: &Value,
        rationale: &str,
        rollback_hint: &str,
    ) -> Result<ApprovalCard, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Execution of 'guap_stage_fix' is disabled in UsbForensics mode.".to_string(),
            ));
        }
        self.enforce_protected_roots_for_args(arguments)?;
        let preview = self
            .catalog
            .call_tool(tool_ref, arguments, ToolExecMode::DryRunPreview)?;
        let now = Utc::now();
        let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let card_hash = sha256_hex(
            format!(
                "{}:{}:{}:{}",
                preview.qualified_id,
                now.timestamp_nanos_opt().unwrap_or(0),
                seq,
                rationale
            )
            .as_bytes(),
        );
        let card_id = format!("card-{}", &card_hash[..10]);
        let created_at = now.to_rfc3339();
        let clean_rationale = if rationale.trim().is_empty() {
            format!("Proposed remediation via {}", preview.qualified_id)
        } else {
            rationale.trim().to_string()
        };
        let clean_rollback = if rollback_hint.trim().is_empty() {
            "Review pre-execution parameters and restore previous setting if needed".to_string()
        } else {
            rollback_hint.trim().to_string()
        };

        let card = ApprovalCard {
            card_id: card_id.clone(),
            created_at: created_at.clone(),
            status: "pending".to_string(),
            suite_id: preview.suite_id.clone(),
            tool_id: preview.qualified_id.clone(),
            rationale: clean_rationale.clone(),
            rollback_hint: clean_rollback.clone(),
            arguments: arguments.clone(),
            dry_run_preview: preview.payload.clone(),
            execution_result: None,
            custody_merkle_sha256: None,
            decided_at: None,
        };

        let args_str = serde_json::to_string(&card.arguments)?;
        let preview_str = serde_json::to_string(&card.dry_run_preview)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO approval_cards (
                card_id, created_at, status, suite_id, tool_id, rationale, rollback_hint,
                arguments_json, dry_run_preview_json
            ) VALUES (?1, ?2, 'pending', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                card.card_id,
                card.created_at,
                card.suite_id,
                card.tool_id,
                card.rationale,
                card.rollback_hint,
                args_str,
                preview_str,
            ],
        )?;
        drop(conn);

        Ok(card)
    }

    /// Human-only action: explicitly approve and execute a `pending` Approval Card,
    /// writing a cryptographic Merkle `CustodyManifest` receipt to disk.
    pub fn approve_card(&self, card_id: &str, actor: &str) -> Result<ApprovalCard, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Approving remediation cards is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let actor = &attributed_actor(actor)?;
        // Atomically transition pending -> executing inside BEGIN IMMEDIATE so concurrent
        // threads or processes cannot double-execute the mutating downstream action.
        let mut card = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let claimed = tx.execute(
                "UPDATE approval_cards SET status = 'executing' WHERE card_id = ?1 AND status = 'pending'",
                params![card_id],
            )?;
            let row = tx
                .query_row(
                    "SELECT card_id, created_at, status, suite_id, tool_id, rationale, rollback_hint,
                            arguments_json, dry_run_preview_json, execution_result_json,
                            custody_merkle_sha256, decided_at
                     FROM approval_cards WHERE card_id = ?1",
                    params![card_id],
                    map_card_row,
                )
                .optional()?
                .ok_or_else(|| RouterError::CardNotFound(card_id.to_string()))?;
            if claimed == 0 {
                return Err(RouterError::InvalidCardState(card_id.to_string(), row.status));
            }
            tx.commit()?;
            row
        };

        let decided_at = Utc::now().to_rfc3339();

        // Defense-in-depth: re-check protected roots before executing approved mutating card.
        if let Err(err) = self.enforce_protected_roots_for_args(&card.arguments) {
            let reason = err.to_string();
            let conn = self.lock_conn();
            let _ = conn.execute(
                "UPDATE approval_cards SET status = 'failed', execution_result_json = ?2, decided_at = ?3 WHERE card_id = ?1",
                params![card_id, json!({ "error": reason }).to_string(), Utc::now().to_rfc3339()],
            );
            return Err(err);
        }

        // C21: re-run the dry-run preview and refuse to execute if the target no longer
        // matches what the approver saw when the card was staged.
        let fresh_preview = self
            .catalog
            .call_tool(&card.tool_id, &card.arguments, ToolExecMode::DryRunPreview);
        let stale_reason = match &fresh_preview {
            Err(err) => Some(format!("re-running the dry-run preview failed: {err}")),
            Ok(outcome)
                if normalize_preview_for_compare(&outcome.payload)
                    != normalize_preview_for_compare(&card.dry_run_preview) =>
            {
                Some("the dry-run preview changed since the card was staged; stage the fix again".to_string())
            }
            Ok(_) => None,
        };
        if let Some(reason) = stale_reason {
            let stale_json = json!({
                "error": reason,
                "stale": true,
                "fresh_preview": fresh_preview.as_ref().ok().map(|o| o.payload.clone()),
                "checked_by": actor,
            });
            let stale_str = serde_json::to_string(&stale_json)?;
            let conn = self.lock_conn();
            conn.execute(
                "UPDATE approval_cards SET status = 'stale', execution_result_json = ?1, decided_at = ?2
                 WHERE card_id = ?3 AND status = 'executing'",
                params![stale_str, decided_at, card.card_id],
            )?;
            return Err(RouterError::StaleCard(card.card_id, reason));
        }

        let outcome_res = self
            .catalog
            .call_tool(&card.tool_id, &card.arguments, ToolExecMode::ApprovedMutating);

        let (new_status, exec_json) = match outcome_res {
            Ok(outcome) => ("executed".to_string(), outcome.payload),
            Err(err) => ("failed".to_string(), json!({ "error": err.to_string() })),
        };

        // Persist pre/post custody receipt + Merkle manifest.
        // If receipt writing fails after execution has already occurred, transition the card
        // out of 'executing' into its terminal outcome so it is never left wedged or re-runnable.
        let receipts_dir = self.receipts_dir();
        let receipt_path = receipts_dir.join(format!("{}.receipt.json", card.card_id));
        let manifest_path = receipts_dir.join(format!("{}.custody.json", card.card_id));
        let persist_result: Result<(String, String), RouterError> = (|| {
            let receipt_bytes = serde_json::to_vec_pretty(&json!({
                "card_id": card.card_id,
                "approved_by": actor,
                "decided_at": decided_at,
                "suite_id": card.suite_id,
                "tool_id": card.tool_id,
                "rationale": card.rationale,
                "rollback_hint": card.rollback_hint,
                "arguments": card.arguments,
                "dry_run_preview": card.dry_run_preview,
                "execution_result": exec_json,
                "status": new_status,
            }))?;
            write_bytes_atomic_no_symlink(&receipts_dir, &receipt_path, &receipt_bytes, "approval receipt")?;

            let leaf = CustodyLeaf {
                index: 0,
                path: receipt_path.display().to_string(),
                size_bytes: receipt_bytes.len() as u64,
                sha256: sha256_hex(&receipt_bytes),
                sha512: sha512_hex(&receipt_bytes),
            };
            let manifest = build_custody_manifest(
                format!("guap.approval.{}", card.card_id),
                env!("CARGO_PKG_VERSION"),
                vec![leaf],
            );
            write_custody_manifest_atomic(&receipts_dir, &manifest, &manifest_path, "approval custody manifest")?;
            Ok((manifest.merkle_root_sha256, manifest.merkle_root_sha512))
        })();

        match persist_result {
            Ok((merkle_256, merkle_512)) => {
                let exec_str = serde_json::to_string(&exec_json)?;
                let manifest_path_str = manifest_path.display().to_string();
                {
                    let mut conn = self.lock_conn();
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute(
                        "UPDATE approval_cards
                         SET status = ?1, execution_result_json = ?2, custody_merkle_sha256 = ?3, decided_at = ?4
                         WHERE card_id = ?5 AND status = 'executing'",
                        params![new_status, exec_str, merkle_256, decided_at, card.card_id],
                    )?;
                    insert_custody_entry_in_tx(
                        &tx,
                        actor,
                        &format!("approve_card:{new_status}"),
                        &card.tool_id,
                        &merkle_256,
                        &merkle_512,
                        &manifest_path_str,
                    )?;
                    tx.commit()?;
                }

                card.status = new_status;
                card.execution_result = Some(exec_json);
                card.custody_merkle_sha256 = Some(merkle_256);
                card.decided_at = Some(decided_at);
                Ok(card)
            }
            Err(persist_err) => {
                let fallback_result = json!({
                    "execution_result": exec_json,
                    "receipt_error": persist_err.to_string(),
                });
                let exec_str = serde_json::to_string(&fallback_result).unwrap_or_else(|_| "{}".to_string());
                let conn = self.lock_conn();
                let _ = conn.execute(
                    "UPDATE approval_cards
                     SET status = ?1, execution_result_json = ?2, custody_merkle_sha256 = NULL, decided_at = ?3
                     WHERE card_id = ?4 AND status = 'executing'",
                    params![new_status, exec_str, decided_at, card.card_id],
                );
                Err(persist_err)
            }
        }
    }

    pub(super) fn verify_card_execution_receipt(
        &self,
        card: &ApprovalCard,
    ) -> Result<(CustodyManifest, Value), RouterError> {
        let receipts_dir = self.receipts_dir();
        let receipt_path = receipts_dir.join(format!("{}.receipt.json", card.card_id));
        let manifest_path = receipts_dir.join(format!("{}.custody.json", card.card_id));

        let manifest_bytes =
            read_bounded_bytes(&manifest_path, MAX_CUSTODY_ARTIFACT_BYTES, "approval custody manifest")?;
        let manifest: CustodyManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
            RouterError::CustodyChainTampered(format!(
                "corrupted approval custody manifest '{}': {e}",
                manifest_path.display()
            ))
        })?;
        verify_custody_manifest_strict(&manifest).map_err(|e| {
            RouterError::CustodyChainTampered(format!(
                "approval custody manifest '{}' failed strict verification: {e}",
                manifest_path.display()
            ))
        })?;

        if card.custody_merkle_sha256.as_deref() != Some(manifest.merkle_root_sha256.as_str()) {
            return Err(RouterError::CustodyChainTampered(format!(
                "card '{}' SQLite custody_merkle_sha256 ({:?}) does not match on-disk manifest '{}'",
                card.card_id, card.custody_merkle_sha256, manifest.merkle_root_sha256
            )));
        }
        if manifest.leaves.len() != 1 {
            return Err(RouterError::CustodyChainTampered(format!(
                "approval custody manifest '{}' must contain exactly 1 receipt leaf, found {}",
                manifest_path.display(),
                manifest.leaves.len()
            )));
        }

        let leaf = &manifest.leaves[0];
        let receipt_bytes = read_bounded_bytes(&receipt_path, MAX_CUSTODY_ARTIFACT_BYTES, "approval receipt")?;
        let actual_len = receipt_bytes.len() as u64;
        let actual_256 = sha256_hex(&receipt_bytes);
        let actual_512 = sha512_hex(&receipt_bytes);
        if actual_len != leaf.size_bytes || actual_256 != leaf.sha256 || actual_512 != leaf.sha512 {
            return Err(RouterError::CustodyChainTampered(format!(
                "approval receipt '{}' tampered (expected {} bytes/{}, got {} bytes/{})",
                receipt_path.display(),
                leaf.size_bytes,
                leaf.sha256,
                actual_len,
                actual_256
            )));
        }

        let receipt_json: Value = serde_json::from_slice(&receipt_bytes).map_err(|e| {
            RouterError::CustodyChainTampered(format!(
                "invalid JSON in approval receipt '{}': {e}",
                receipt_path.display()
            ))
        })?;
        if receipt_json.get("card_id").and_then(Value::as_str) != Some(card.card_id.as_str())
            || receipt_json.get("status").and_then(Value::as_str) != Some("executed")
            || receipt_json.get("tool_id").and_then(Value::as_str) != Some(card.tool_id.as_str())
            || receipt_json
                .get("suite_id")
                .and_then(Value::as_str)
                .is_some_and(|s| s != card.suite_id.as_str())
        {
            return Err(RouterError::CustodyChainTampered(format!(
                "approval receipt '{}' card_id/tool_id/suite_id/status mismatch for '{}'",
                receipt_path.display(),
                card.card_id
            )));
        }

        Ok((manifest, receipt_json))
    }

    /// Compensating rollback for an `executed` Approval Card using its captured [`RollbackSnapshot`].
    ///
    /// Enforces `TargetProfile::UsbForensics` `-32003` lockout, strict custody + on-disk receipt
    /// verification, `snapshot.restorable`, non-mutating `dry_run`, and atomic SQLite state transitions
    /// (`executed -> rolling_back -> rolled_back | rollback_failed`) with parent-chained v2 custody.
    pub fn rollback_card(&self, card_id: &str, actor: &str, dry_run: bool) -> Result<ApprovalCard, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Rolling back remediation cards is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let actor = &attributed_actor(actor)?;

        let existing = self.get_card(card_id)?;
        if existing.status != "executed" {
            return Err(RouterError::InvalidCardState(existing.card_id, existing.status));
        }

        let (approval_manifest, verified_receipt) = self.verify_card_execution_receipt(&existing)?;

        let receipt_snapshot_val = verified_receipt
            .get("execution_result")
            .and_then(|res| res.get("rollback_snapshot"))
            .ok_or_else(|| {
                RouterError::InvalidInput(format!(
                    "verified approval receipt for '{}' has no execution_result.rollback_snapshot",
                    existing.card_id
                ))
            })?;
        let sqlite_snapshot_val = existing
            .execution_result
            .as_ref()
            .and_then(|res| res.get("rollback_snapshot"));
        if sqlite_snapshot_val != Some(receipt_snapshot_val) {
            return Err(RouterError::CustodyChainTampered(format!(
                "approval card '{}' SQLite rollback_snapshot diverges from verified on-disk custody receipt",
                existing.card_id
            )));
        }
        let snapshot: RollbackSnapshot = serde_json::from_value(receipt_snapshot_val.clone()).map_err(|e| {
            RouterError::InvalidInput(format!(
                "approval card '{}' has invalid rollback_snapshot: {e}",
                existing.card_id
            ))
        })?;
        if !snapshot.restorable {
            return Err(RouterError::InvalidInput(format!(
                "approval card '{}' rollback snapshot '{}' is marked non-restorable",
                existing.card_id, snapshot.snapshot_id
            )));
        }

        if dry_run {
            let outcome = self
                .catalog
                .rollback_tool(&existing.suite_id, &snapshot, ToolExecMode::DryRunPreview)?;
            let mut preview_card = existing;
            let mut exec_obj = preview_card.execution_result.take().unwrap_or_else(|| json!({}));
            if !exec_obj.is_object() {
                exec_obj = json!({ "execution_result": exec_obj });
            }
            if let Some(map) = exec_obj.as_object_mut() {
                map.insert("rollback_dry_run_preview".to_string(), outcome.payload);
            }
            preview_card.execution_result = Some(exec_obj);
            return Ok(preview_card);
        }

        // Atomically transition executed -> rolling_back inside BEGIN IMMEDIATE so concurrent
        // callers or cockpit clicks cannot double-execute compensating rollback.
        let mut card = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let claimed = tx.execute(
                "UPDATE approval_cards SET status = 'rolling_back' WHERE card_id = ?1 AND status = 'executed'",
                params![card_id],
            )?;
            let row = tx
                .query_row(
                    "SELECT card_id, created_at, status, suite_id, tool_id, rationale, rollback_hint,
                            arguments_json, dry_run_preview_json, execution_result_json,
                            custody_merkle_sha256, decided_at
                     FROM approval_cards WHERE card_id = ?1",
                    params![card_id],
                    map_card_row,
                )
                .optional()?
                .ok_or_else(|| RouterError::CardNotFound(card_id.to_string()))?;
            if claimed == 0 {
                return Err(RouterError::InvalidCardState(card_id.to_string(), row.status));
            }
            tx.commit()?;
            row
        };

        let decided_at = Utc::now().to_rfc3339();
        let outcome_res = self
            .catalog
            .rollback_tool(&card.suite_id, &snapshot, ToolExecMode::ApprovedMutating);

        let mut updated_exec = card.execution_result.clone().unwrap_or_else(|| json!({}));
        if !updated_exec.is_object() {
            updated_exec = json!({ "execution_result": updated_exec });
        }
        let new_status = match outcome_res {
            Ok(outcome) => {
                if let Some(map) = updated_exec.as_object_mut() {
                    map.insert("rollback_result".to_string(), outcome.payload);
                    map.insert("rolled_back_by".to_string(), json!(actor));
                    map.insert("rolled_back_at".to_string(), json!(decided_at));
                }
                "rolled_back".to_string()
            }
            Err(err) => {
                if let Some(map) = updated_exec.as_object_mut() {
                    map.insert("rollback_error".to_string(), json!(err.to_string()));
                    map.insert("rollback_attempted_by".to_string(), json!(actor));
                    map.insert("rollback_attempted_at".to_string(), json!(decided_at));
                }
                "rollback_failed".to_string()
            }
        };

        let receipts_dir = self.receipts_dir();
        let rollback_receipt_path = receipts_dir.join(format!("{}.rollback.receipt.json", card.card_id));
        let rollback_manifest_path = receipts_dir.join(format!("{}.rollback.custody.json", card.card_id));
        let persist_result: Result<(String, String), RouterError> = (|| {
            let receipt_bytes = serde_json::to_vec_pretty(&json!({
                "card_id": card.card_id,
                "rolled_back_by": actor,
                "decided_at": decided_at,
                "suite_id": card.suite_id,
                "tool_id": card.tool_id,
                "snapshot_id": snapshot.snapshot_id,
                "parent_merkle_sha256": approval_manifest.merkle_root_sha256,
                "execution_result": updated_exec,
                "status": new_status,
            }))?;
            write_bytes_atomic_no_symlink(
                &receipts_dir,
                &rollback_receipt_path,
                &receipt_bytes,
                "rollback receipt",
            )?;

            let leaf = CustodyLeaf {
                index: 0,
                path: rollback_receipt_path.display().to_string(),
                size_bytes: receipt_bytes.len() as u64,
                sha256: sha256_hex(&receipt_bytes),
                sha512: sha512_hex(&receipt_bytes),
            };
            let mut manifest = build_custody_manifest(
                format!("guap.rollback.{}", card.card_id),
                env!("CARGO_PKG_VERSION"),
                vec![leaf],
            );
            manifest.chain_from_parent(&approval_manifest);
            write_custody_manifest_atomic(
                &receipts_dir,
                &manifest,
                &rollback_manifest_path,
                "rollback custody manifest",
            )?;
            Ok((manifest.merkle_root_sha256, manifest.merkle_root_sha512))
        })();

        match persist_result {
            Ok((merkle_256, merkle_512)) => {
                let exec_str = serde_json::to_string(&updated_exec)?;
                let manifest_path_str = rollback_manifest_path.display().to_string();
                {
                    let mut conn = self.lock_conn();
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    tx.execute(
                        "UPDATE approval_cards
                         SET status = ?1, execution_result_json = ?2, custody_merkle_sha256 = ?3, decided_at = ?4
                         WHERE card_id = ?5 AND status = 'rolling_back'",
                        params![new_status, exec_str, merkle_256, decided_at, card.card_id],
                    )?;
                    insert_custody_entry_in_tx(
                        &tx,
                        actor,
                        &format!("rollback_card:{new_status}"),
                        &card.tool_id,
                        &merkle_256,
                        &merkle_512,
                        &manifest_path_str,
                    )?;
                    tx.commit()?;
                }

                card.status = new_status;
                card.execution_result = Some(updated_exec);
                card.custody_merkle_sha256 = Some(merkle_256);
                card.decided_at = Some(decided_at);
                Ok(card)
            }
            Err(persist_err) => {
                if let Some(map) = updated_exec.as_object_mut() {
                    map.insert("receipt_error".to_string(), json!(persist_err.to_string()));
                }
                let exec_str = serde_json::to_string(&updated_exec).unwrap_or_else(|_| "{}".to_string());
                let conn = self.lock_conn();
                let _ = conn.execute(
                    "UPDATE approval_cards
                     SET status = ?1, execution_result_json = ?2, decided_at = ?3
                     WHERE card_id = ?4 AND status = 'rolling_back'",
                    params![new_status, exec_str, decided_at, card.card_id],
                );
                Err(persist_err)
            }
        }
    }

    pub fn reject_card(&self, card_id: &str, actor: &str) -> Result<ApprovalCard, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Rejecting remediation cards is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let actor = &attributed_actor(actor)?;
        let decided_at = Utc::now().to_rfc3339();
        let reject_note = json!({ "rejected_by": actor, "decided_at": decided_at });
        let reject_str = serde_json::to_string(&reject_note)?;
        let reject_sha256 = sha256_hex(reject_str.as_bytes());
        let reject_sha512 = sha512_hex(reject_str.as_bytes());
        let mut card = {
            let mut conn = self.lock_conn();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let changed = tx.execute(
                "UPDATE approval_cards
                 SET status = 'rejected', execution_result_json = ?1, decided_at = ?2
                 WHERE card_id = ?3 AND status = 'pending'",
                params![reject_str, decided_at, card_id],
            )?;
            let row = tx
                .query_row(
                    "SELECT card_id, created_at, status, suite_id, tool_id, rationale, rollback_hint,
                            arguments_json, dry_run_preview_json, execution_result_json,
                            custody_merkle_sha256, decided_at
                     FROM approval_cards WHERE card_id = ?1",
                    params![card_id],
                    map_card_row,
                )
                .optional()?
                .ok_or_else(|| RouterError::CardNotFound(card_id.to_string()))?;
            if changed == 0 {
                return Err(RouterError::InvalidCardState(card_id.to_string(), row.status));
            }
            insert_custody_entry_in_tx(
                &tx,
                actor,
                "reject_card",
                &row.tool_id,
                &reject_sha256,
                &reject_sha512,
                &format!("memory://approvals/{card_id}/rejected"),
            )?;
            tx.commit()?;
            row
        };
        card.status = "rejected".to_string();
        card.execution_result = Some(reject_note);
        card.decided_at = Some(decided_at);
        Ok(card)
    }

    pub fn get_card(&self, card_id: &str) -> Result<ApprovalCard, RouterError> {
        let conn = self.lock_conn();
        let row = conn
            .query_row(
                "SELECT card_id, created_at, status, suite_id, tool_id, rationale, rollback_hint,
                        arguments_json, dry_run_preview_json, execution_result_json,
                        custody_merkle_sha256, decided_at
                 FROM approval_cards WHERE card_id = ?1",
                params![card_id],
                map_card_row,
            )
            .optional()?;
        row.ok_or_else(|| RouterError::CardNotFound(card_id.to_string()))
    }

    pub fn list_cards(&self, status_filter: Option<&str>) -> Result<Vec<ApprovalCard>, RouterError> {
        let conn = self.lock_conn();
        let mut cards = Vec::new();
        if let Some(st) = status_filter {
            let mut stmt = conn.prepare(
                "SELECT card_id, created_at, status, suite_id, tool_id, rationale, rollback_hint,
                        arguments_json, dry_run_preview_json, execution_result_json,
                        custody_merkle_sha256, decided_at
                 FROM approval_cards WHERE status = ?1 ORDER BY created_at DESC",
            )?;
            let iter = stmt.query_map(params![st], map_card_row)?;
            for item in iter {
                cards.push(item?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT card_id, created_at, status, suite_id, tool_id, rationale, rollback_hint,
                        arguments_json, dry_run_preview_json, execution_result_json,
                        custody_merkle_sha256, decided_at
                 FROM approval_cards ORDER BY created_at DESC",
            )?;
            let iter = stmt.query_map([], map_card_row)?;
            for item in iter {
                cards.push(item?);
            }
        }
        Ok(cards)
    }

    pub fn count_pending_cards(&self) -> Result<usize, RouterError> {
        let conn = self.lock_conn();
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM approval_cards WHERE status = 'pending'",
            [],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(n.max(0)).unwrap_or(usize::MAX))
    }

    /// Meta-Tool 6: `guap_manage_schedule`
    pub fn list_job_profiles(&self) -> Result<Vec<JobProfile>, RouterError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT profile_id, name, schedule_hint, enabled, approved, steps_json, last_run_at, last_status
             FROM job_profiles ORDER BY profile_id ASC",
        )?;
        let iter = stmt.query_map([], map_job_row)?;
        let mut out = Vec::new();
        for r in iter {
            out.push(r?);
        }
        Ok(out)
    }

    pub(super) fn validate_job_steps(&self, steps: &[JobProfileStep]) -> Result<(), RouterError> {
        for step in steps {
            match step.kind.as_str() {
                "runbook" => {
                    if find_runbook(&step.target).is_none() {
                        return Err(RouterError::Runbook(RunbookError::UnknownRunbook(step.target.clone())));
                    }
                }
                "readonly_tool" => {
                    let tool = self.catalog.resolve_tool(&step.target)?;
                    if !tool.read_only {
                        return Err(RouterError::Catalog(CatalogError::MutatingBlocked(
                            tool.qualified_id.clone(),
                        )));
                    }
                }
                other => {
                    return Err(RouterError::InvalidInput(format!(
                        "unsupported deterministic step kind '{other}'"
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn stage_job_profile(
        &self,
        profile_id: &str,
        name: &str,
        schedule_hint: &str,
        steps: Vec<JobProfileStep>,
    ) -> Result<JobProfile, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Execution of 'guap_manage_schedule' is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let profile_id = validate_profile_id(profile_id)?;
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(RouterError::InvalidInput(
                "job profile name must not be empty".to_string(),
            ));
        }
        let clean_sched = schedule_hint.trim();
        if clean_sched.is_empty() {
            return Err(RouterError::InvalidInput("schedule_hint must not be empty".to_string()));
        }
        self.validate_job_steps(&steps)?;

        let steps_json = serde_json::to_string(&steps)?;
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_approved: Option<i64> = tx
            .query_row(
                "SELECT approved FROM job_profiles WHERE profile_id = ?1",
                params![profile_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing_approved.is_some_and(|v| v != 0) {
            return Err(RouterError::JobProfileProtected(profile_id.to_string()));
        }
        let changed = tx.execute(
            "INSERT INTO job_profiles
             (profile_id, name, schedule_hint, enabled, approved, steps_json, last_run_at, last_status)
             VALUES (?1, ?2, ?3, 0, 0, ?4, NULL, 'staged_pending_approval')
             ON CONFLICT(profile_id) DO UPDATE SET
               name = excluded.name,
               schedule_hint = excluded.schedule_hint,
               enabled = 0,
               approved = 0,
               steps_json = excluded.steps_json,
               last_run_at = NULL,
               last_status = 'staged_pending_approval'
             WHERE job_profiles.approved = 0",
            params![profile_id, clean_name, clean_sched, steps_json],
        )?;
        if changed == 0 {
            return Err(RouterError::JobProfileProtected(profile_id.to_string()));
        }
        tx.commit()?;
        Ok(JobProfile {
            profile_id: profile_id.to_string(),
            name: clean_name.to_string(),
            schedule_hint: clean_sched.to_string(),
            enabled: false,
            approved: false,
            steps,
            last_run_at: None,
            last_status: Some("staged_pending_approval".to_string()),
        })
    }

    pub fn approve_job_profile(&self, profile_id: &str) -> Result<JobProfile, RouterError> {
        self.approve_job_profile_as(profile_id, "operator")
    }

    pub fn approve_job_profile_as(&self, profile_id: &str, actor: &str) -> Result<JobProfile, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Approving job profiles is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let actor = &attributed_actor(actor)?;
        let profile_id = validate_profile_id(profile_id)?;
        let decided_at = Utc::now().to_rfc3339();
        let payload = serde_json::to_vec(&json!({
            "profile_id": profile_id,
            "approved_by": actor,
            "decided_at": decided_at,
            "action": "approve_job_profile",
        }))?;
        let m256 = sha256_hex(&payload);
        let m512 = sha512_hex(&payload);
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE job_profiles SET approved = 1, enabled = 1, last_status = 'approved' WHERE profile_id = ?1",
            params![profile_id],
        )?;
        if changed == 0 {
            return Err(RouterError::JobNotFound(profile_id.to_string()));
        }
        insert_custody_entry_in_tx(
            &tx,
            actor,
            "approve_job_profile",
            profile_id,
            &m256,
            &m512,
            &format!("memory://jobs/{profile_id}/approved"),
        )?;
        let job = tx
            .query_row(
                "SELECT profile_id, name, schedule_hint, enabled, approved, steps_json, last_run_at, last_status
                 FROM job_profiles WHERE profile_id = ?1",
                params![profile_id],
                map_job_row,
            )
            .optional()?
            .ok_or_else(|| RouterError::JobNotFound(profile_id.to_string()))?;
        tx.commit()?;
        Ok(job)
    }

    pub fn set_job_profile_enabled(
        &self,
        profile_id: &str,
        enabled: bool,
        actor: &str,
    ) -> Result<JobProfile, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Modifying job profiles is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let actor = &attributed_actor(actor)?;
        let profile_id = validate_profile_id(profile_id)?;
        let decided_at = Utc::now().to_rfc3339();
        let op = if enabled {
            "enable_job_profile"
        } else {
            "disable_job_profile"
        };
        let payload = serde_json::to_vec(&json!({
            "profile_id": profile_id,
            "actor": actor,
            "decided_at": decided_at,
            "enabled": enabled,
        }))?;
        let m256 = sha256_hex(&payload);
        let m512 = sha512_hex(&payload);
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(
                "SELECT profile_id, name, schedule_hint, enabled, approved, steps_json, last_run_at, last_status
                 FROM job_profiles WHERE profile_id = ?1",
                params![profile_id],
                map_job_row,
            )
            .optional()?
            .ok_or_else(|| RouterError::JobNotFound(profile_id.to_string()))?;
        if enabled && !existing.approved {
            return Err(RouterError::JobNotApproved(profile_id.to_string()));
        }
        let status_label = if enabled { "enabled" } else { "disabled" };
        tx.execute(
            "UPDATE job_profiles SET enabled = ?1, last_status = ?2 WHERE profile_id = ?3",
            params![i64::from(enabled), status_label, profile_id],
        )?;
        insert_custody_entry_in_tx(
            &tx,
            actor,
            op,
            profile_id,
            &m256,
            &m512,
            &format!("memory://jobs/{profile_id}/{status_label}"),
        )?;
        let updated = tx
            .query_row(
                "SELECT profile_id, name, schedule_hint, enabled, approved, steps_json, last_run_at, last_status
                 FROM job_profiles WHERE profile_id = ?1",
                params![profile_id],
                map_job_row,
            )
            .optional()?
            .ok_or_else(|| RouterError::JobNotFound(profile_id.to_string()))?;
        tx.commit()?;
        Ok(updated)
    }

    pub fn get_job_profile(&self, profile_id: &str) -> Result<JobProfile, RouterError> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT profile_id, name, schedule_hint, enabled, approved, steps_json, last_run_at, last_status
             FROM job_profiles WHERE profile_id = ?1",
            params![profile_id],
            map_job_row,
        )
        .optional()?
        .ok_or_else(|| RouterError::JobNotFound(profile_id.to_string()))
    }

    /// Deterministic unattended runner (`guap job run <profile_id>`):
    /// Refuses `UsbForensics`, unapproved, or disabled profiles and executes each step without needing an LLM.
    pub fn run_job_profile(&self, profile_id: &str) -> Result<Value, RouterError> {
        if self.config.target_profile == TargetProfile::UsbForensics {
            return Err(RouterError::PolicyDenied(
                "Running job profiles is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let job = self.get_job_profile(profile_id)?;
        if !job.approved {
            return Err(RouterError::JobNotApproved(profile_id.to_string()));
        }
        if !job.enabled {
            return Err(RouterError::JobDisabled(profile_id.to_string()));
        }
        let mut step_results = Vec::with_capacity(job.steps.len());
        let mut overall_ok = true;
        for step in &job.steps {
            match step.kind.as_str() {
                "runbook" => match self.run_runbook(&step.target, true) {
                    Ok(val) => step_results.push(json!({ "step": step.target, "status": "ok", "output": val })),
                    Err(err) => {
                        overall_ok = false;
                        step_results.push(json!({ "step": step.target, "status": "error", "error": err.to_string() }));
                    }
                },
                "readonly_tool" => match self.call_readonly(&step.target, &step.arguments, 20, 8_192) {
                    Ok(val) => step_results.push(json!({ "step": step.target, "status": "ok", "output": val })),
                    Err(err) => {
                        overall_ok = false;
                        step_results.push(json!({ "step": step.target, "status": "error", "error": err.to_string() }));
                    }
                },
                other => {
                    overall_ok = false;
                    step_results.push(json!({
                        "step": step.target,
                        "status": "error",
                        "error": format!("unsupported deterministic step kind '{other}'")
                    }));
                }
            }
        }

        let now = Utc::now().to_rfc3339();
        let status_label = if overall_ok {
            "succeeded"
        } else {
            "completed_with_errors"
        };
        {
            let conn = self.lock_conn();
            conn.execute(
                "UPDATE job_profiles SET last_run_at = ?1, last_status = ?2 WHERE profile_id = ?3",
                params![now, status_label, profile_id],
            )?;
        }

        Ok(json!({
            "profile_id": job.profile_id,
            "name": job.name,
            "ran_at": now,
            "status": status_label,
            "steps": step_results,
        }))
    }

    pub fn list_custody_entries(&self) -> Result<Vec<CustodyAuditEntry>, RouterError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT receipt_id, recorded_at, actor, operation, target_id, merkle_sha256, merkle_sha512,
                    manifest_path, prev_receipt_hash, entry_hash
             FROM custody_log ORDER BY rowid DESC",
        )?;
        let iter = stmt.query_map([], map_custody_row)?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item?);
        }
        Ok(out)
    }

    /// Verify the entire `custody_log` hash chain in insertion (`rowid ASC`) order.
    /// Detects field modification on any row (including the tail), row deletion, or row reordering.
    pub fn verify_custody_chain(&self) -> Result<(), RouterError> {
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT receipt_id, recorded_at, actor, operation, target_id, merkle_sha256, merkle_sha512,
                    manifest_path, prev_receipt_hash, entry_hash
             FROM custody_log ORDER BY rowid ASC",
        )?;
        let iter = stmt.query_map([], map_custody_row)?;
        let mut expected_prev = CUSTODY_GENESIS_HASH.to_string();
        for (idx, item) in iter.enumerate() {
            let entry = item?;
            if entry.prev_receipt_hash != expected_prev {
                return Err(RouterError::CustodyChainTampered(format!(
                    "chain link broken at entry #{idx} ('{}'): expected prev_receipt_hash '{expected_prev}', found '{}'",
                    entry.receipt_id, entry.prev_receipt_hash
                )));
            }
            let recomputed = compute_custody_entry_hash(
                &entry.receipt_id,
                &entry.recorded_at,
                &entry.actor,
                &entry.operation,
                &entry.target_id,
                &entry.merkle_sha256,
                &entry.merkle_sha512,
                &entry.manifest_path,
                &entry.prev_receipt_hash,
            );
            if entry.entry_hash.is_empty() || entry.entry_hash != recomputed {
                return Err(RouterError::CustodyChainTampered(format!(
                    "entry hash mismatch at entry #{idx} ('{}'): stored '{}', recomputed '{recomputed}'",
                    entry.receipt_id, entry.entry_hash
                )));
            }
            if !entry.manifest_path.starts_with("memory://") {
                let manifest_path = Path::new(&entry.manifest_path);
                let manifest_bytes = read_bounded_bytes(manifest_path, MAX_CUSTODY_ARTIFACT_BYTES, "custody manifest")?;
                let manifest: CustodyManifest = serde_json::from_slice(&manifest_bytes).map_err(|e| {
                    RouterError::CustodyChainTampered(format!(
                        "entry #{idx} ('{}') manifest '{}' invalid JSON: {e}",
                        entry.receipt_id, entry.manifest_path
                    ))
                })?;
                verify_custody_manifest_strict(&manifest).map_err(|e| {
                    RouterError::CustodyChainTampered(format!(
                        "entry #{idx} ('{}') manifest '{}' failed strict custody verification: {e}",
                        entry.receipt_id, entry.manifest_path
                    ))
                })?;
                if manifest.merkle_root_sha256 != entry.merkle_sha256
                    || manifest.merkle_root_sha512 != entry.merkle_sha512
                {
                    return Err(RouterError::CustodyChainTampered(format!(
                        "entry #{idx} ('{}') Merkle root mismatch against manifest '{}'",
                        entry.receipt_id, entry.manifest_path
                    )));
                }
                for leaf in &manifest.leaves {
                    if leaf.path.starts_with("memory://") {
                        continue;
                    }
                    let leaf_p = Path::new(&leaf.path);
                    let resolved_leaf = if leaf_p.is_absolute() {
                        leaf_p.to_path_buf()
                    } else {
                        if leaf_p
                            .components()
                            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
                        {
                            return Err(RouterError::CustodyChainTampered(format!(
                                "entry #{idx} ('{}') relative leaf '{}' contains forbidden traversal component",
                                entry.receipt_id, leaf.path
                            )));
                        }
                        match manifest_path.parent() {
                            Some(parent) if !parent.as_os_str().is_empty() => parent.join(leaf_p),
                            _ => leaf_p.to_path_buf(),
                        }
                    };
                    let (size_bytes, s256, s512) = hash_file_streaming(&resolved_leaf).map_err(|e| {
                        RouterError::CustodyChainTampered(format!(
                            "entry #{idx} ('{}') leaf '{}' unreadable: {e}",
                            entry.receipt_id, leaf.path
                        ))
                    })?;
                    if size_bytes != leaf.size_bytes || s256 != leaf.sha256 || s512 != leaf.sha512 {
                        return Err(RouterError::CustodyChainTampered(format!(
                            "entry #{idx} ('{}') leaf '{}' digest/size mismatch (expected {} bytes/{}, got {} bytes/{})",
                            entry.receipt_id, leaf.path, leaf.size_bytes, leaf.sha256, size_bytes, s256
                        )));
                    }
                }
            }
            expected_prev = entry.entry_hash;
        }
        Ok(())
    }

    pub(super) fn record_custody_entry(
        &self,
        actor: &str,
        operation: &str,
        target_id: &str,
        merkle_sha256: &str,
        merkle_sha512: &str,
        manifest_path: &str,
    ) -> Result<(), RouterError> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert_custody_entry_in_tx(
            &tx,
            actor,
            operation,
            target_id,
            merkle_sha256,
            merkle_sha512,
            manifest_path,
        )?;
        tx.commit()?;
        Ok(())
    }

    fn enforce_protected_roots_for_args(&self, args: &Value) -> Result<(), RouterError> {
        if self.config.protected_roots.is_empty() {
            return Ok(());
        }
        let mut paths = Vec::new();
        collect_write_target_paths_recursive(args, &mut paths);
        if paths.is_empty() {
            return Ok(());
        }
        let gate = guap_mcp::PolicyGate::new(PolicyMode::AllowMutating)
            .with_protected_roots(self.config.protected_roots.clone());
        gate.validate_write_paths(&paths)
            .map_err(|e| RouterError::PolicyDenied(e.message))
    }

    /// Build the 6-Meta-Tool MCP server registry (`PolicyMode::ReadOnlyOnly` safe by design:
    /// staging fixes creates pending Approval Cards without mutating the OS; under
    /// [`TargetProfile::UsbForensics`], forensic lock and protected evidence roots are enabled).
    pub fn build_mcp_registry(router: Arc<Self>) -> McpServerRegistry {
        let mut reg = if router.target_profile() == TargetProfile::UsbForensics {
            McpServerRegistry::new_forensic_locked(router.config.protected_roots.clone())
                .with_server_info("guap", env!("CARGO_PKG_VERSION"))
        } else {
            McpServerRegistry::new(PolicyMode::ReadOnlyOnly)
                .with_protected_roots(router.config.protected_roots.clone())
                .with_server_info("guap", env!("CARGO_PKG_VERSION"))
        };
        for tool in Self::meta_tools(router) {
            reg.register_action(tool);
        }
        reg
    }

    fn meta_tools_with(router: Option<Arc<Self>>) -> Vec<Arc<dyn ActionCommand>> {
        vec![
            Arc::new(HostSummaryMetaTool { router: router.clone() }),
            Arc::new(RunRunbookMetaTool { router: router.clone() }),
            Arc::new(FindToolsMetaTool { router: router.clone() }),
            Arc::new(CallReadonlyMetaTool { router: router.clone() }),
            Arc::new(StageFixMetaTool { router: router.clone() }),
            Arc::new(ManageScheduleMetaTool { router }),
        ]
    }

    /// Returns the 6 compact flagship MCP meta-tool schemas as JSON without opening SQLite `state_dir`.
    pub fn list_mcp_tools_readonly() -> Value {
        let mut reg =
            McpServerRegistry::new(PolicyMode::ReadOnlyOnly).with_server_info("guap", env!("CARGO_PKG_VERSION"));
        for tool in Self::meta_tools_with(None) {
            reg.register_action(tool);
        }
        reg.list_tools()
    }

    /// Returns the 6 compact flagship meta-tools (~800 prompt tokens total).
    pub fn meta_tools(router: Arc<Self>) -> Vec<Arc<dyn ActionCommand>> {
        Self::meta_tools_with(Some(router))
    }

    /// `TableProvider` views for `guap-win32` and `guap-iced`.
    pub fn table_providers(router: Arc<Self>) -> Vec<Arc<dyn TableProvider>> {
        vec![
            Arc::new(ApprovalCardsTableProvider {
                router: Arc::clone(&router),
            }),
            Arc::new(JobProfilesTableProvider {
                router: Arc::clone(&router),
            }),
            Arc::new(CustodyLogTableProvider { router }),
        ]
    }

    /// Human operator `ActionCommand`s exposed inside `guap-win32` desktop UI.
    pub fn gui_operator_actions(router: Arc<Self>) -> Vec<Arc<dyn ActionCommand>> {
        let mut actions = Self::meta_tools(Arc::clone(&router));
        actions.push(Arc::new(ApproveCardGuiAction {
            router: Arc::clone(&router),
        }));
        actions.push(Arc::new(RejectCardGuiAction {
            router: Arc::clone(&router),
        }));
        actions.push(Arc::new(RollbackCardGuiAction { router }));
        actions
    }
}

fn collect_write_target_paths_recursive(value: &Value, out: &mut Vec<PathBuf>) {
    const WRITE_KEYS: &[&str] = &[
        "output",
        "output_path",
        "output_dir",
        "output_manifest",
        "output_csv",
        "export_path",
        "extract_dir",
        "copy_out_dir",
        "custody_dir",
        "dest",
        "destination",
        "destination_dir",
        "target_path",
        "file_path",
        "report_path",
        "out",
        "out_dir",
        "targets",
        "shortcut_path",
        "shortcut_paths",
        "lnk_path",
        "root",
        "mount_point",
        "db_path",
        "store_dir",
        "checkpoint_file",
        "timeline_output",
        "log_path",
        "save_job",
        "path",
    ];
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if WRITE_KEYS.contains(&k.as_str()) {
                    match v {
                        Value::String(s) if !s.trim().is_empty() => out.push(PathBuf::from(s.trim())),
                        Value::Array(items) => {
                            for item in items {
                                if let Value::String(s) = item
                                    && !s.trim().is_empty()
                                {
                                    out.push(PathBuf::from(s.trim()));
                                }
                            }
                        }
                        _ => {}
                    }
                } else {
                    collect_write_target_paths_recursive(v, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_write_target_paths_recursive(item, out);
            }
        }
        _ => {}
    }
}
