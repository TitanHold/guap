#![forbid(unsafe_code)]

//! Six-Meta-Tool Lazy MCP Gateway (`~800` prompt tokens), Tiered Autonomy Policy Engine,
//! SQLite-backed **Approval Cards** (`dry_run` preview + human sign-off), deterministic
//! **Job Profiles**, and SHA-256/512 Merkle `CustodyManifest` audit logging.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use guap_catalog::{CatalogError, GuapToolTargetMetadata, SuiteCatalog, TargetContext, TargetProfile, ToolExecMode};
use guap_export::{
    CustodyLeaf, CustodyManifest, ExportFormat, build_custody_manifest, hash_file_streaming, is_inside_root,
    sha256_hex, sha512_hex, verify_custody_manifest_strict, write_custody_manifest_json,
};
use guap_mcp::{ActionCommand, ActionRiskLevel, McpServerRegistry, McpToolError, PolicyMode, RollbackSnapshot};
use guap_runbooks::{CORE_RUNBOOKS, RunbookEngine, RunbookError, RunbookReport, collect_host_summary, find_runbook};
use guap_table::{
    CellValue, ColumnDef, ColumnType, Row, SortDirection, TableData, TableError, TableProvider, TableQuery,
    TableSchema, apply_query,
};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub mod cockpit;

pub use cockpit::GuapFlagshipHost;

pub const META_TOOL_COUNT: usize = 6;
pub const CUSTODY_GENESIS_HASH: &str = "GENESIS";
static ID_SEQ: AtomicU64 = AtomicU64::new(1);
static SQLITE_RETRY_JITTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum RouterError {
    #[error("catalog error: {0}")]
    Catalog(#[from] CatalogError),

    #[error("runbook error: {0}")]
    Runbook(#[from] RunbookError),

    #[error("SQLite state error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("approval card '{0}' not found")]
    CardNotFound(String),

    #[error("approval card '{0}' cannot transition from status '{1}'")]
    InvalidCardState(String, String),

    #[error("job profile '{0}' not found")]
    JobNotFound(String),

    #[error("safety refusal: job profile '{0}' is not approved for execution")]
    JobNotApproved(String),

    #[error("safety refusal: job profile '{0}' is disabled")]
    JobDisabled(String),

    #[error("safety refusal: approved job profile '{0}' cannot be overwritten via stage")]
    JobProfileProtected(String),

    #[error("safety refusal: {0}")]
    PolicyDenied(String),

    #[error("custody audit chain integrity error: {0}")]
    CustodyChainTampered(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("safety refusal: approval card '{0}' is stale and was not executed: {1}")]
    StaleCard(String, String),
}

/// Builds the approver identity recorded in receipts and the custody log (C22).
///
/// `label` names the approving surface or operator (for example `cli-operator`). It must be
/// 1 to 64 characters of letters, digits, space, `-`, `_`, `.` or `@`, so a caller cannot
/// forge the `(os-user=...)` suffix. The OS account comes from the process environment
/// (`USERNAME` on Windows, `USER` elsewhere).
///
/// This is provenance, not authentication: GUAP is a single-user offline appliance, and anyone
/// who can run it as that OS account can approve. It does make every approval attributable to
/// the account that ran it, instead of a free-text string.
pub fn attributed_actor(label: &str) -> Result<String, RouterError> {
    let label = label.trim();
    let valid = !label.is_empty()
        && label.len() <= 64
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | ' '));
    if !valid {
        return Err(RouterError::InvalidInput(format!(
            "approver label {label:?} must be 1-64 characters of letters, digits, space, '-', '_', '.' or '@'"
        )));
    }
    let os_user = env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .ok()
        .map(|u| {
            u.chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '\\'))
                .take(64)
                .collect::<String>()
        })
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    Ok(format!("{label} (os-user={os_user})"))
}

/// Drops fields that legitimately change between two previews of the same action
/// (snapshot ids and capture timestamps), so a re-run preview can be compared with the
/// one shown to the approver (C21).
fn normalize_preview_for_compare(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| {
                    let k = k.as_str();
                    !(k == "snapshot_id"
                        || k == "timestamp"
                        || k == "elapsed_ms"
                        || k == "duration_ms"
                        || k.ends_with("_at")
                        || k.ends_with("_at_utc"))
                })
                .map(|(k, v)| (k.clone(), normalize_preview_for_compare(v)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(normalize_preview_for_compare).collect()),
        other => other.clone(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub card_id: String,
    pub created_at: String,
    pub status: String,
    pub suite_id: String,
    pub tool_id: String,
    pub rationale: String,
    pub rollback_hint: String,
    pub arguments: Value,
    pub dry_run_preview: Value,
    pub execution_result: Option<Value>,
    pub custody_merkle_sha256: Option<String>,
    pub decided_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobProfileStep {
    pub kind: String,
    pub target: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobProfile {
    pub profile_id: String,
    pub name: String,
    pub schedule_hint: String,
    pub enabled: bool,
    pub approved: bool,
    pub steps: Vec<JobProfileStep>,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustodyAuditEntry {
    pub receipt_id: String,
    pub recorded_at: String,
    pub actor: String,
    pub operation: String,
    pub target_id: String,
    pub merkle_sha256: String,
    pub merkle_sha512: String,
    pub manifest_path: String,
    #[serde(default)]
    pub prev_receipt_hash: String,
    #[serde(default)]
    pub entry_hash: String,
}

#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub state_dir: PathBuf,
    pub in_memory_db: bool,
    pub llm_endpoint: String,
    pub target_profile: TargetProfile,
    pub protected_roots: Vec<PathBuf>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            state_dir: default_state_dir(),
            in_memory_db: false,
            llm_endpoint: env::var("GUAP_LLM_ENDPOINT")
                .unwrap_or_else(|_| "http://127.0.0.1:9931/v1/chat/completions".to_string()),
            target_profile: TargetProfile::LiveHost,
            protected_roots: Vec::new(),
        }
    }
}

impl RouterConfig {
    pub fn ephemeral(temp_dir: PathBuf) -> Self {
        Self {
            state_dir: temp_dir,
            in_memory_db: true,
            llm_endpoint: "http://127.0.0.1:9931/v1/chat/completions".to_string(),
            target_profile: TargetProfile::LiveHost,
            protected_roots: Vec::new(),
        }
    }
}

/// Profile availability label for a tool evaluated against a [`TargetProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileToolAvailability {
    pub name: String,
    pub available_in_profile: bool,
    pub unavailable_reason_offline: Option<String>,
}

/// Evaluates a slice of `(tool_name, GuapToolTargetMetadata)` pairs against a [`TargetProfile`].
pub fn label_tools_for_profile(
    tools: &[(&str, &GuapToolTargetMetadata)],
    profile: TargetProfile,
) -> Vec<ProfileToolAvailability> {
    tools
        .iter()
        .map(|(name, meta)| {
            let available = meta.is_available_in(profile);
            let reason = if !available && profile == TargetProfile::UsbForensics {
                meta.unavailable_reason_offline
                    .clone()
                    .or_else(|| Some("Tool requires live host context and active OS APIs.".to_string()))
            } else {
                None
            };
            ProfileToolAvailability {
                name: (*name).to_string(),
                available_in_profile: available,
                unavailable_reason_offline: reason,
            }
        })
        .collect()
}

pub fn default_state_dir() -> PathBuf {
    if let Ok(explicit) = env::var("GUAP_STATE_DIR") {
        return PathBuf::from(explicit);
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
        && dir.join("guap-portable.marker").is_file()
    {
        return dir.join("state");
    }
    dirs::data_local_dir()
        .unwrap_or_else(env::temp_dir)
        .join("GUAP")
        .join("state")
}

pub struct RouterEngine {
    config: RouterConfig,
    catalog: Arc<SuiteCatalog>,
    runbooks: Arc<RunbookEngine>,
    conn: Mutex<Connection>,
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

    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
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

    /// Execute Runbook #7 (`usb_offline_triage`) and record a chained entry in `custody_log`.
    pub fn execute_usb_offline_triage(
        &self,
        context: TargetContext,
        export_dir: Option<&Path>,
        format: ExportFormat,
        actor: &str,
    ) -> Result<RunbookReport, RouterError> {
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
            fs::create_dir_all(&receipts_dir)?;
            let receipt_bytes = serde_json::to_vec_pretty(&json!({
                "card_id": card.card_id,
                "approved_by": actor,
                "decided_at": decided_at,
                "tool_id": card.tool_id,
                "rationale": card.rationale,
                "rollback_hint": card.rollback_hint,
                "arguments": card.arguments,
                "dry_run_preview": card.dry_run_preview,
                "execution_result": exec_json,
                "status": new_status,
            }))?;
            fs::write(&receipt_path, &receipt_bytes)?;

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
            write_custody_manifest_json(&manifest, &manifest_path)
                .map_err(|e| RouterError::Io(std::io::Error::other(e)))?;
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

    fn verify_card_execution_receipt(&self, card: &ApprovalCard) -> Result<CustodyManifest, RouterError> {
        let receipts_dir = self.receipts_dir();
        let receipt_path = receipts_dir.join(format!("{}.receipt.json", card.card_id));
        let manifest_path = receipts_dir.join(format!("{}.custody.json", card.card_id));

        let manifest_raw = fs::read_to_string(&manifest_path).map_err(|e| {
            RouterError::CustodyChainTampered(format!(
                "missing or unreadable approval custody manifest '{}': {e}",
                manifest_path.display()
            ))
        })?;
        let manifest: CustodyManifest = serde_json::from_str(&manifest_raw).map_err(|e| {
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
        let receipt_bytes = fs::read(&receipt_path).map_err(|e| {
            RouterError::CustodyChainTampered(format!(
                "missing or unreadable approval receipt '{}': {e}",
                receipt_path.display()
            ))
        })?;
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
        {
            return Err(RouterError::CustodyChainTampered(format!(
                "approval receipt '{}' card_id/status mismatch for '{}'",
                receipt_path.display(),
                card.card_id
            )));
        }

        Ok(manifest)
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

        let approval_manifest = self.verify_card_execution_receipt(&existing)?;

        let snapshot_val = existing
            .execution_result
            .as_ref()
            .and_then(|res| res.get("rollback_snapshot"))
            .ok_or_else(|| {
                RouterError::InvalidInput(format!(
                    "approval card '{}' has no execution_result.rollback_snapshot",
                    existing.card_id
                ))
            })?;
        let snapshot: RollbackSnapshot = serde_json::from_value(snapshot_val.clone()).map_err(|e| {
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
            fs::create_dir_all(&receipts_dir)?;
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
            fs::write(&rollback_receipt_path, &receipt_bytes)?;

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
            write_custody_manifest_json(&manifest, &rollback_manifest_path)
                .map_err(|e| RouterError::Io(std::io::Error::other(e)))?;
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
        Ok(n.max(0) as usize)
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

    fn validate_job_steps(&self, steps: &[JobProfileStep]) -> Result<(), RouterError> {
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
    /// Refuses unapproved profiles and executes each step without needing an LLM.
    pub fn run_job_profile(&self, profile_id: &str) -> Result<Value, RouterError> {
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
                let manifest_raw = fs::read_to_string(manifest_path).map_err(|e| {
                    RouterError::CustodyChainTampered(format!(
                        "entry #{idx} ('{}') manifest '{}' unreadable: {e}",
                        entry.receipt_id, entry.manifest_path
                    ))
                })?;
                let manifest: CustodyManifest = serde_json::from_str(&manifest_raw).map_err(|e| {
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
                    let resolved_leaf = if leaf_p.is_absolute() || leaf_p.exists() {
                        leaf_p.to_path_buf()
                    } else if let Some(parent) = manifest_path.parent() {
                        let joined = parent.join(leaf_p);
                        if joined.exists() { joined } else { leaf_p.to_path_buf() }
                    } else {
                        leaf_p.to_path_buf()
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

    fn record_custody_entry(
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

    /// Build the 6-Meta-Tool MCP server registry (`PolicyMode::ReadOnlyOnly` safe by design:
    /// staging fixes creates pending Approval Cards without mutating the OS; under
    /// [`TargetProfile::UsbForensics`], forensic lock and protected evidence roots are enabled).
    pub fn build_mcp_registry(router: Arc<Self>) -> McpServerRegistry {
        let mut reg = if router.target_profile() == TargetProfile::UsbForensics {
            McpServerRegistry::new_forensic_locked(router.config.protected_roots.clone())
                .with_server_info("guap", env!("CARGO_PKG_VERSION"))
        } else {
            McpServerRegistry::new(PolicyMode::ReadOnlyOnly).with_server_info("guap", env!("CARGO_PKG_VERSION"))
        };
        for tool in Self::meta_tools(router) {
            reg.register_action(tool);
        }
        reg
    }

    /// Returns the 6 compact flagship meta-tools (~800 prompt tokens total).
    pub fn meta_tools(router: Arc<Self>) -> Vec<Arc<dyn ActionCommand>> {
        vec![
            Arc::new(HostSummaryMetaTool {
                router: Arc::clone(&router),
            }),
            Arc::new(RunRunbookMetaTool {
                router: Arc::clone(&router),
            }),
            Arc::new(FindToolsMetaTool {
                router: Arc::clone(&router),
            }),
            Arc::new(CallReadonlyMetaTool {
                router: Arc::clone(&router),
            }),
            Arc::new(StageFixMetaTool {
                router: Arc::clone(&router),
            }),
            Arc::new(ManageScheduleMetaTool { router }),
        ]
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

fn validate_profile_id(profile_id: &str) -> Result<&str, RouterError> {
    let trimmed = profile_id.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(RouterError::InvalidInput(
            "profile_id must be 1..=64 ASCII characters".to_string(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RouterError::InvalidInput(format!(
            "profile_id '{trimmed}' contains invalid characters (allowed: A-Z, a-z, 0-9, '_', '-')"
        )));
    }
    Ok(trimmed)
}

fn insert_custody_entry_in_tx(
    tx: &Transaction<'_>,
    actor: &str,
    operation: &str,
    target_id: &str,
    merkle_sha256: &str,
    merkle_sha512: &str,
    manifest_path: &str,
) -> Result<(), rusqlite::Error> {
    let now = Utc::now();
    let recorded_at = now.to_rfc3339();
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let receipt_id = format!(
        "rcpt-{}",
        &sha256_hex(
            format!(
                "{}:{pid}:{seq}:{operation}:{target_id}:{merkle_sha256}",
                now.timestamp_nanos_opt().unwrap_or(0)
            )
            .as_bytes()
        )[..12]
    );
    let prev_receipt_hash = tx
        .query_row(
            "SELECT entry_hash FROM custody_log ORDER BY rowid DESC LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| CUSTODY_GENESIS_HASH.to_string());
    let entry_hash = compute_custody_entry_hash(
        &receipt_id,
        &recorded_at,
        actor,
        operation,
        target_id,
        merkle_sha256,
        merkle_sha512,
        manifest_path,
        &prev_receipt_hash,
    );
    tx.execute(
        "INSERT INTO custody_log
         (receipt_id, recorded_at, actor, operation, target_id, merkle_sha256, merkle_sha512,
          manifest_path, prev_receipt_hash, entry_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            receipt_id,
            recorded_at,
            actor,
            operation,
            target_id,
            merkle_sha256,
            merkle_sha512,
            manifest_path,
            prev_receipt_hash,
            entry_hash,
        ],
    )?;
    Ok(())
}

fn is_sqlite_busy(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(sqlite_err, _)
            if matches!(sqlite_err.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn retry_on_sqlite_busy<T, F>(op: F) -> Result<T, rusqlite::Error>
where
    F: FnMut() -> Result<T, rusqlite::Error>,
{
    retry_on_sqlite_busy_with(25, op)
}

fn retry_on_sqlite_busy_with<T, F>(max_attempts: u32, mut op: F) -> Result<T, rusqlite::Error>
where
    F: FnMut() -> Result<T, rusqlite::Error>,
{
    let limit = max_attempts.max(1);
    let mut attempt = 0u32;
    loop {
        match op() {
            Ok(value) => return Ok(value),
            Err(err) if is_sqlite_busy(&err) && attempt + 1 < limit => {
                attempt += 1;
                let base_ms = u64::from(attempt.min(20)) * 10;
                let jitter_ms = SQLITE_RETRY_JITTER.fetch_add(1, Ordering::Relaxed) % 7;
                thread::sleep(Duration::from_millis(base_ms + jitter_ms));
            }
            Err(err) => return Err(err),
        }
    }
}

fn init_schema_and_defaults(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS approval_cards (
            card_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL,
            suite_id TEXT NOT NULL,
            tool_id TEXT NOT NULL,
            rationale TEXT NOT NULL,
            rollback_hint TEXT NOT NULL,
            arguments_json TEXT NOT NULL,
            dry_run_preview_json TEXT NOT NULL,
            execution_result_json TEXT,
            custody_merkle_sha256 TEXT,
            decided_at TEXT
        );
        CREATE TABLE IF NOT EXISTS job_profiles (
            profile_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            schedule_hint TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 0,
            approved INTEGER NOT NULL DEFAULT 0,
            steps_json TEXT NOT NULL,
            last_run_at TEXT,
            last_status TEXT
        );
        CREATE TABLE IF NOT EXISTS custody_log (
            receipt_id TEXT PRIMARY KEY,
            recorded_at TEXT NOT NULL,
            actor TEXT NOT NULL,
            operation TEXT NOT NULL,
            target_id TEXT NOT NULL,
            merkle_sha256 TEXT NOT NULL,
            merkle_sha512 TEXT NOT NULL,
            manifest_path TEXT NOT NULL,
            prev_receipt_hash TEXT NOT NULL DEFAULT 'GENESIS',
            entry_hash TEXT NOT NULL DEFAULT ''
        );",
    )?;

    // Idempotent schema migration for pre-existing SQLite databases lacking hash-chain columns.
    let mut existing_cols = Vec::new();
    {
        let mut stmt = tx.prepare("PRAGMA table_info(custody_log)")?;
        let iter = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for col in iter {
            existing_cols.push(col?);
        }
    }
    let has_prev_hash = existing_cols.iter().any(|c| c == "prev_receipt_hash");
    let has_entry_hash = existing_cols.iter().any(|c| c == "entry_hash");
    if !has_prev_hash {
        tx.execute(
            "ALTER TABLE custody_log ADD COLUMN prev_receipt_hash TEXT NOT NULL DEFAULT 'GENESIS'",
            [],
        )?;
    }
    if !has_entry_hash {
        tx.execute(
            "ALTER TABLE custody_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }

    // Idempotently seal any unsealed legacy rows (empty entry_hash) in rowid ASC order
    // inside the same BEGIN IMMEDIATE transaction so concurrent openers cannot interleave.
    let unsealed_count: i64 = tx.query_row("SELECT COUNT(*) FROM custody_log WHERE entry_hash = ''", [], |r| {
        r.get(0)
    })?;
    if unsealed_count > 0 {
        let mut all_rows = Vec::new();
        {
            let mut stmt = tx.prepare(
                "SELECT rowid, receipt_id, recorded_at, actor, operation, target_id,
                        merkle_sha256, merkle_sha512, manifest_path, entry_hash
                 FROM custody_log ORDER BY rowid ASC",
            )?;
            let iter = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })?;
            for row in iter {
                all_rows.push(row?);
            }
        }
        let mut prev_hash = CUSTODY_GENESIS_HASH.to_string();
        for (rowid, receipt_id, recorded_at, actor, operation, target_id, m256, m512, mpath, cur_hash) in all_rows {
            if cur_hash.is_empty() {
                let entry_hash = compute_custody_entry_hash(
                    &receipt_id,
                    &recorded_at,
                    &actor,
                    &operation,
                    &target_id,
                    &m256,
                    &m512,
                    &mpath,
                    &prev_hash,
                );
                tx.execute(
                    "UPDATE custody_log SET prev_receipt_hash = ?1, entry_hash = ?2 WHERE rowid = ?3",
                    params![prev_hash, entry_hash, rowid],
                )?;
                prev_hash = entry_hash;
            } else {
                prev_hash = cur_hash;
            }
        }
    }

    let existing: i64 = tx.query_row("SELECT COUNT(*) FROM job_profiles", [], |r| r.get(0))?;
    if existing == 0 {
        let weekly_steps = serde_json::to_string(&vec![JobProfileStep {
            kind: "runbook".to_string(),
            target: "health_and_security_posture".to_string(),
            arguments: json!({}),
        }])
        .unwrap_or_else(|_| "[]".to_string());
        tx.execute(
            "INSERT OR IGNORE INTO job_profiles (profile_id, name, schedule_hint, enabled, approved, steps_json, last_status)
             VALUES ('weekly_health_audit', 'Weekly Endpoint Health & Security Posture', 'SUN 09:00', 1, 1, ?1, 'ready')",
            params![weekly_steps],
        )?;

        let storage_steps = serde_json::to_string(&vec![JobProfileStep {
            kind: "runbook".to_string(),
            target: "storage_and_backup_audit".to_string(),
            arguments: json!({}),
        }])
        .unwrap_or_else(|_| "[]".to_string());
        tx.execute(
            "INSERT OR IGNORE INTO job_profiles (profile_id, name, schedule_hint, enabled, approved, steps_json, last_status)
             VALUES ('nightly_storage_audit', 'Nightly Storage, SMART & Backup Readiness Audit', 'DAILY 02:00', 1, 1, ?1, 'ready')",
            params![storage_steps],
        )?;
    }
    tx.commit()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn compute_custody_entry_hash(
    receipt_id: &str,
    recorded_at: &str,
    actor: &str,
    operation: &str,
    target_id: &str,
    merkle_sha256: &str,
    merkle_sha512: &str,
    manifest_path: &str,
    prev_receipt_hash: &str,
) -> String {
    let payload = format!(
        "custody-v1|{}:{receipt_id}|{}:{recorded_at}|{}:{actor}|{}:{operation}|{}:{target_id}|{}:{merkle_sha256}|{}:{merkle_sha512}|{}:{manifest_path}|{}:{prev_receipt_hash}",
        receipt_id.len(),
        recorded_at.len(),
        actor.len(),
        operation.len(),
        target_id.len(),
        merkle_sha256.len(),
        merkle_sha512.len(),
        manifest_path.len(),
        prev_receipt_hash.len(),
    );
    sha256_hex(payload.as_bytes())
}

fn map_custody_row(r: &rusqlite::Row<'_>) -> Result<CustodyAuditEntry, rusqlite::Error> {
    Ok(CustodyAuditEntry {
        receipt_id: r.get(0)?,
        recorded_at: r.get(1)?,
        actor: r.get(2)?,
        operation: r.get(3)?,
        target_id: r.get(4)?,
        merkle_sha256: r.get(5)?,
        merkle_sha512: r.get(6)?,
        manifest_path: r.get(7)?,
        prev_receipt_hash: r.get(8)?,
        entry_hash: r.get(9)?,
    })
}

fn map_card_row(r: &rusqlite::Row<'_>) -> Result<ApprovalCard, rusqlite::Error> {
    let args_s: String = r.get(7)?;
    let prev_s: String = r.get(8)?;
    let exec_s: Option<String> = r.get(9)?;
    Ok(ApprovalCard {
        card_id: r.get(0)?,
        created_at: r.get(1)?,
        status: r.get(2)?,
        suite_id: r.get(3)?,
        tool_id: r.get(4)?,
        rationale: r.get(5)?,
        rollback_hint: r.get(6)?,
        arguments: serde_json::from_str(&args_s).unwrap_or(Value::Null),
        dry_run_preview: serde_json::from_str(&prev_s).unwrap_or(Value::Null),
        execution_result: exec_s.and_then(|s| serde_json::from_str(&s).ok()),
        custody_merkle_sha256: r.get(10)?,
        decided_at: r.get(11)?,
    })
}

fn map_job_row(r: &rusqlite::Row<'_>) -> Result<JobProfile, rusqlite::Error> {
    let enabled_i: i64 = r.get(3)?;
    let approved_i: i64 = r.get(4)?;
    let steps_s: String = r.get(5)?;
    Ok(JobProfile {
        profile_id: r.get(0)?,
        name: r.get(1)?,
        schedule_hint: r.get(2)?,
        enabled: enabled_i != 0,
        approved: approved_i != 0,
        steps: serde_json::from_str(&steps_s).unwrap_or_default(),
        last_run_at: r.get(6)?,
        last_status: r.get(7)?,
    })
}

fn bound_payload(payload: &Value, max_rows: usize, max_bytes: usize) -> Value {
    let mut candidate = payload.clone();
    if let Some(obj) = candidate.as_object_mut()
        && let Some(rows) = obj.get_mut("rows").and_then(Value::as_array_mut)
        && rows.len() > max_rows
    {
        let original_len = rows.len();
        rows.truncate(max_rows);
        obj.insert("truncated_from_rows".to_string(), json!(original_len));
        obj.insert("returned_rows".to_string(), json!(max_rows));
    }
    let encoded = serde_json::to_string(&candidate).unwrap_or_default();
    if encoded.len() <= max_bytes {
        candidate
    } else {
        let mut end = encoded.len().min(max_bytes);
        while end > 0 && !encoded.is_char_boundary(end) {
            end -= 1;
        }
        let snippet = encoded[..end].to_string();
        json!({
            "truncated": true,
            "original_bytes": encoded.len(),
            "excerpt": snippet,
        })
    }
}

// ============================================================================
// 6 Compact Flagship Meta-Tools
// ============================================================================

struct HostSummaryMetaTool {
    router: Arc<RouterEngine>,
}

impl ActionCommand for HostSummaryMetaTool {
    fn command_id(&self) -> &'static str {
        "guap_host_summary"
    }

    fn description(&self) -> &'static str {
        "Snapshot host OS/CPU, discovered GUAP suites, indexed tool counts, and pending Approval Cards"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {}
        })
    }

    fn execute(&self, _args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
        self.router
            .host_summary()
            .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))
    }
}

struct RunRunbookMetaTool {
    router: Arc<RouterEngine>,
}

impl ActionCommand for RunRunbookMetaTool {
    fn command_id(&self) -> &'static str {
        "guap_run_runbook"
    }

    fn description(&self) -> &'static str {
        "Run a deterministic IT triage runbook first and emit a <1,500-token digest + Merkle custody hash"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        let ids: Vec<&str> = CORE_RUNBOOKS.iter().map(|r| r.id).collect();
        json!({
            "type": "object",
            "properties": {
                "runbook_id": {
                    "type": "string",
                    "enum": ids,
                    "description": "Canonical runbook ID: health_and_security_posture (Defender/services/SMART), slowdown_and_startup_triage (boot/CPU/startup/IO), crash_and_event_postmortem (BSOD/WER/EVTX), storage_and_backup_audit (disk space/SMART/Robocopy backup), network_and_lan_triage (Wi-Fi/DNS/sockets/routes), mail_browser_device_rescue (Chrome/Edge profiles, PST/mail, Android ADB)"
                },
                "persist_report": {
                    "type": "boolean",
                    "default": true,
                    "description": "Write Markdown report and .custody.json Merkle manifest to state/reports/"
                }
            },
            "required": ["runbook_id"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let rb_id = args
            .get("runbook_id")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'runbook_id'".to_string()))?;
        if dry_run {
            return Ok(json!({ "dry_run": true, "would_run_runbook": rb_id }));
        }
        let persist = args.get("persist_report").and_then(Value::as_bool).unwrap_or(true);
        self.router
            .run_runbook(rb_id, persist)
            .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))
    }
}

struct FindToolsMetaTool {
    router: Arc<RouterEngine>,
}

impl ActionCommand for FindToolsMetaTool {
    fn command_id(&self) -> &'static str {
        "guap_find_tools"
    }

    fn description(&self) -> &'static str {
        "Search the 329-tool GUAP catalog by keyword/domain/suite and lazy-load 1..=5 JSON schemas"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "Keywords (e.g. 'smart disk', 'evtx logon', 'pst')" },
                "domain": { "type": "string", "description": "Optional domain filter (system, network, forensics, desktop, storage, browser, mail, mobile, backup)" },
                "suite": { "type": "string", "description": "Optional suite ID (e.g. sys2rust, net2rust, forensics2rust)" },
                "read_only_only": { "type": "boolean", "default": false },
                "available_only": { "type": "boolean", "default": false },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5, "default": 5 }
            },
            "required": ["query"]
        })
    }

    fn execute(&self, args: &Value, _dry_run: bool) -> Result<Value, McpToolError> {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'query'".to_string()))?;
        let domain = args.get("domain").and_then(Value::as_str);
        let suite = args.get("suite").and_then(Value::as_str);
        let ro_only = args.get("read_only_only").and_then(Value::as_bool).unwrap_or(false);
        let available_only = args.get("available_only").and_then(Value::as_bool).unwrap_or(false);
        let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(5) as usize;
        Ok(self.router.find_tools_for_profile(
            query,
            domain,
            suite,
            ro_only,
            self.router.target_profile(),
            available_only,
            limit,
        ))
    }
}

struct CallReadonlyMetaTool {
    router: Arc<RouterEngine>,
}

impl ActionCommand for CallReadonlyMetaTool {
    fn command_id(&self) -> &'static str {
        "guap_call_readonly"
    }

    fn description(&self) -> &'static str {
        "Execute any read-only GUAP suite tool ('<suite>/<tool>') with bounded row/byte output"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "tool": { "type": "string", "description": "Qualified tool ID (e.g. 'fs2rust/disk_smart_view')" },
                "arguments": { "type": "object", "description": "JSON arguments matching the tool's input_schema" },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 100, "default": 25 }
            },
            "required": ["tool"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let tool = args
            .get("tool")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'tool'".to_string()))?;
        if dry_run {
            let resolved = self
                .router
                .catalog
                .resolve_tool(tool)
                .map_err(|e| McpToolError::NotFound(e.to_string()))?;
            if !resolved.read_only {
                return Err(McpToolError::PolicyDenied(format!(
                    "tool '{}' is mutating; use guap_stage_fix instead",
                    resolved.qualified_id
                )));
            }
            return Ok(json!({ "dry_run": true, "qualified_id": resolved.qualified_id }));
        }
        let sub_args = args.get("arguments").unwrap_or(&Value::Null);
        let max_rows = args.get("max_rows").and_then(Value::as_u64).unwrap_or(25) as usize;
        self.router
            .call_readonly(tool, sub_args, max_rows, 12_000)
            .map_err(|e| match e {
                RouterError::Catalog(CatalogError::MutatingBlocked(msg)) => McpToolError::PolicyDenied(msg),
                RouterError::Catalog(err @ CatalogError::PolicyDenied(..)) => {
                    McpToolError::PolicyDenied(err.to_string())
                }
                RouterError::PolicyDenied(msg) => McpToolError::PolicyDenied(msg),
                RouterError::Catalog(CatalogError::ToolNotFound(msg)) => McpToolError::NotFound(msg),
                RouterError::Catalog(err @ (CatalogError::InvalidArguments(..) | CatalogError::AmbiguousTool(..))) => {
                    McpToolError::InvalidParams(err.to_string())
                }
                other => McpToolError::ExecutionFailed(other.to_string()),
            })
    }
}

struct StageFixMetaTool {
    router: Arc<RouterEngine>,
}

impl ActionCommand for StageFixMetaTool {
    fn command_id(&self) -> &'static str {
        "guap_stage_fix"
    }

    fn description(&self) -> &'static str {
        "Run a non-destructive dry_run preview of a mutating tool and stage a pending human Approval Card"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        // Staging a card never mutates the OS; human sign-off is required to execute it.
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "tool": { "type": "string", "description": "Mutating tool ID ('<suite>/<tool>')" },
                "arguments": { "type": "object", "description": "Proposed tool arguments" },
                "rationale": { "type": "string", "description": "Plain-language explanation of why this fix is needed" },
                "rollback_hint": { "type": "string", "description": "How to reverse or undo this change if needed" }
            },
            "required": ["tool", "rationale"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        if self.router.target_profile() == TargetProfile::UsbForensics {
            return Err(McpToolError::PolicyDenied(
                "SAFETY REFUSAL: Execution of 'guap_stage_fix' is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let tool = args
            .get("tool")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'tool'".to_string()))?;
        let rationale = args
            .get("rationale")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'rationale'".to_string()))?;
        let rollback_hint = args.get("rollback_hint").and_then(Value::as_str).unwrap_or("");
        let sub_args = match args.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v) => v.clone(),
        };

        if dry_run {
            let preview = self
                .router
                .catalog
                .call_tool(tool, &sub_args, ToolExecMode::DryRunPreview)
                .map_err(|e| match e {
                    CatalogError::MutatingBlocked(msg) => McpToolError::PolicyDenied(msg),
                    err @ CatalogError::PolicyDenied(..) => McpToolError::PolicyDenied(err.to_string()),
                    CatalogError::NotMutating(msg) => McpToolError::InvalidParams(msg),
                    err @ (CatalogError::InvalidArguments(..) | CatalogError::AmbiguousTool(..)) => {
                        McpToolError::InvalidParams(err.to_string())
                    }
                    CatalogError::ToolNotFound(msg) => McpToolError::NotFound(msg),
                    other => McpToolError::ExecutionFailed(other.to_string()),
                })?;
            return Ok(json!({
                "dry_run": true,
                "staged": false,
                "requires_human_approval": true,
                "tool": preview.qualified_id,
                "dry_run_preview": preview.payload,
            }));
        }

        let card = self
            .router
            .stage_fix(tool, &sub_args, rationale, rollback_hint)
            .map_err(|e| match e {
                RouterError::PolicyDenied(msg) => McpToolError::PolicyDenied(msg),
                RouterError::Catalog(CatalogError::MutatingBlocked(msg)) => McpToolError::PolicyDenied(msg),
                RouterError::Catalog(err @ CatalogError::PolicyDenied(..)) => {
                    McpToolError::PolicyDenied(err.to_string())
                }
                RouterError::Catalog(CatalogError::NotMutating(msg)) => McpToolError::InvalidParams(msg),
                RouterError::Catalog(err @ (CatalogError::InvalidArguments(..) | CatalogError::AmbiguousTool(..))) => {
                    McpToolError::InvalidParams(err.to_string())
                }
                RouterError::Catalog(CatalogError::ToolNotFound(msg)) => McpToolError::NotFound(msg),
                other => McpToolError::ExecutionFailed(other.to_string()),
            })?;
        Ok(json!({
            "staged": true,
            "requires_human_approval": true,
            "approve_cli_command": format!("guap approvals approve {}", card.card_id),
            "card": card,
        }))
    }
}

struct ManageScheduleMetaTool {
    router: Arc<RouterEngine>,
}

impl ActionCommand for ManageScheduleMetaTool {
    fn command_id(&self) -> &'static str {
        "guap_manage_schedule"
    }

    fn description(&self) -> &'static str {
        "List, inspect, or stage deterministic local maintenance Job Profiles"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::ReadOnly
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "inspect", "stage"],
                    "default": "list"
                },
                "profile_id": { "type": "string" },
                "name": { "type": "string" },
                "schedule_hint": { "type": "string", "description": "e.g. 'SUN 09:00' or 'DAILY 02:00'" },
                "runbook_id": { "type": "string", "description": "Runbook ID when action='stage'" }
            }
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        if self.router.target_profile() == TargetProfile::UsbForensics {
            return Err(McpToolError::PolicyDenied(
                "SAFETY REFUSAL: Execution of 'guap_manage_schedule' is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
        match action {
            "list" => {
                let profiles = self
                    .router
                    .list_job_profiles()
                    .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))?;
                Ok(json!({ "profiles": profiles }))
            }
            "inspect" => {
                let id = args
                    .get("profile_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| McpToolError::InvalidParams("missing 'profile_id'".to_string()))?;
                let id = validate_profile_id(id).map_err(|e| McpToolError::InvalidParams(e.to_string()))?;
                let profile = self
                    .router
                    .get_job_profile(id)
                    .map_err(|e| McpToolError::NotFound(e.to_string()))?;
                Ok(json!({ "profile": profile }))
            }
            "stage" => {
                let id = args
                    .get("profile_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| McpToolError::InvalidParams("missing 'profile_id'".to_string()))?;
                let id = validate_profile_id(id).map_err(|e| McpToolError::InvalidParams(e.to_string()))?;
                let name = args.get("name").and_then(Value::as_str).unwrap_or(id);
                let sched = args.get("schedule_hint").and_then(Value::as_str).unwrap_or("MANUAL");
                let rb = args
                    .get("runbook_id")
                    .and_then(Value::as_str)
                    .unwrap_or("health_and_security_posture");
                if find_runbook(rb).is_none() {
                    return Err(McpToolError::InvalidParams(format!("unknown runbook_id '{rb}'")));
                }
                if dry_run {
                    if let Ok(existing) = self.router.get_job_profile(id)
                        && existing.approved
                    {
                        return Err(McpToolError::PolicyDenied(format!(
                            "approved job profile '{id}' cannot be overwritten via stage"
                        )));
                    }
                    return Ok(json!({
                        "dry_run": true,
                        "staged": false,
                        "requires_human_approval": true,
                        "would_stage": {
                            "profile_id": id,
                            "name": name.trim(),
                            "schedule_hint": sched.trim(),
                            "runbook_id": rb,
                        }
                    }));
                }
                let staged = self
                    .router
                    .stage_job_profile(
                        id,
                        name,
                        sched,
                        vec![JobProfileStep {
                            kind: "runbook".to_string(),
                            target: rb.to_string(),
                            arguments: json!({}),
                        }],
                    )
                    .map_err(|e| match e {
                        RouterError::JobProfileProtected(msg) => McpToolError::PolicyDenied(format!(
                            "approved job profile '{msg}' cannot be overwritten via stage"
                        )),
                        RouterError::InvalidInput(msg) => McpToolError::InvalidParams(msg),
                        RouterError::Runbook(RunbookError::UnknownRunbook(msg)) => {
                            McpToolError::InvalidParams(format!("unknown runbook_id '{msg}'"))
                        }
                        other => McpToolError::ExecutionFailed(other.to_string()),
                    })?;
                Ok(json!({
                    "staged": true,
                    "requires_human_approval": true,
                    "profile": staged
                }))
            }
            other => Err(McpToolError::InvalidParams(format!(
                "unknown schedule action '{other}'"
            ))),
        }
    }
}

// ============================================================================
// Desktop GUI Operator Actions & TableProviders
// ============================================================================

fn map_card_router_error(err: RouterError) -> McpToolError {
    match err {
        RouterError::PolicyDenied(msg) => McpToolError::PolicyDenied(msg),
        RouterError::Catalog(cat_err @ (CatalogError::MutatingBlocked(_) | CatalogError::PolicyDenied(..))) => {
            McpToolError::PolicyDenied(cat_err.to_string())
        }
        RouterError::Catalog(CatalogError::ToolNotFound(msg)) => McpToolError::NotFound(msg),
        err @ RouterError::CardNotFound(_) => McpToolError::NotFound(err.to_string()),
        RouterError::Catalog(cat_err @ (CatalogError::InvalidArguments(..) | CatalogError::AmbiguousTool(..))) => {
            McpToolError::InvalidParams(cat_err.to_string())
        }
        err @ (RouterError::InvalidCardState(..) | RouterError::InvalidInput(..)) => {
            McpToolError::InvalidParams(err.to_string())
        }
        other => McpToolError::ExecutionFailed(other.to_string()),
    }
}

struct ApproveCardGuiAction {
    router: Arc<RouterEngine>,
}

impl ActionCommand for ApproveCardGuiAction {
    fn command_id(&self) -> &'static str {
        "router.approve_card"
    }

    fn description(&self) -> &'static str {
        "Human operator approval: execute a pending Approval Card and record Merkle custody receipt"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::PrivilegedMutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "card_id": { "type": "string" }
            },
            "required": ["card_id"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        if self.router.target_profile() == TargetProfile::UsbForensics {
            return Err(McpToolError::PolicyDenied(
                "Approving remediation cards is disabled in UsbForensics mode.".into(),
            ));
        }
        let card_id = args
            .get("card_id")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'card_id'".to_string()))?;
        if dry_run {
            let card = self.router.get_card(card_id).map_err(map_card_router_error)?;
            return Ok(json!({ "dry_run": true, "card": card }));
        }
        let updated = self
            .router
            .approve_card(card_id, "gui-operator")
            .map_err(map_card_router_error)?;
        Ok(serde_json::to_value(updated)?)
    }
}

struct RejectCardGuiAction {
    router: Arc<RouterEngine>,
}

impl ActionCommand for RejectCardGuiAction {
    fn command_id(&self) -> &'static str {
        "router.reject_card"
    }

    fn description(&self) -> &'static str {
        "Reject a pending Approval Card without making any changes"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::Mutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "card_id": { "type": "string" }
            },
            "required": ["card_id"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let card_id = args
            .get("card_id")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'card_id'".to_string()))?;
        if dry_run {
            return Ok(json!({ "dry_run": true, "would_reject": card_id }));
        }
        let updated = self
            .router
            .reject_card(card_id, "gui-operator")
            .map_err(map_card_router_error)?;
        Ok(serde_json::to_value(updated)?)
    }
}

struct RollbackCardGuiAction {
    router: Arc<RouterEngine>,
}

impl ActionCommand for RollbackCardGuiAction {
    fn command_id(&self) -> &'static str {
        "router.rollback_card"
    }

    fn description(&self) -> &'static str {
        "Human operator rollback: execute compensating rollback for an executed Approval Card and record Merkle custody receipt"
    }

    fn risk_level(&self) -> ActionRiskLevel {
        ActionRiskLevel::PrivilegedMutating
    }

    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "card_id": { "type": "string" }
            },
            "required": ["card_id"]
        })
    }

    fn execute(&self, args: &Value, dry_run: bool) -> Result<Value, McpToolError> {
        let card_id = args
            .get("card_id")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing 'card_id'".to_string()))?;
        let updated = self
            .router
            .rollback_card(card_id, "gui-operator", dry_run)
            .map_err(|e| match e {
                RouterError::PolicyDenied(msg) => McpToolError::PolicyDenied(msg),
                RouterError::Catalog(err @ (CatalogError::MutatingBlocked(_) | CatalogError::PolicyDenied(..))) => {
                    McpToolError::PolicyDenied(err.to_string())
                }
                RouterError::Catalog(CatalogError::ToolNotFound(msg)) => McpToolError::NotFound(msg),
                RouterError::Catalog(err @ (CatalogError::InvalidArguments(..) | CatalogError::AmbiguousTool(..))) => {
                    McpToolError::InvalidParams(err.to_string())
                }
                RouterError::CardNotFound(msg) => McpToolError::NotFound(msg),
                RouterError::InvalidCardState(..) | RouterError::InvalidInput(..) => {
                    McpToolError::InvalidParams(e.to_string())
                }
                other => McpToolError::ExecutionFailed(other.to_string()),
            })?;
        Ok(serde_json::to_value(updated)?)
    }
}

struct ApprovalCardsTableProvider {
    router: Arc<RouterEngine>,
}

impl TableProvider for ApprovalCardsTableProvider {
    fn tool_id(&self) -> &'static str {
        "router.approvals"
    }

    fn description(&self) -> &'static str {
        "Staged remediation Approval Cards with dry-run previews, rollback hints, and execution status"
    }

    fn schema(&self) -> TableSchema {
        TableSchema::new(
            "router.approvals",
            "Staged Approval Cards",
            vec![
                ColumnDef::new("card_id", "Card ID", ColumnType::Text).with_width_hint(140),
                ColumnDef::new("status", "Status", ColumnType::Text).with_width_hint(100),
                ColumnDef::new("tool_id", "Target Tool", ColumnType::Text).with_width_hint(220),
                ColumnDef::new("rationale", "Rationale", ColumnType::Text).with_width_hint(300),
                ColumnDef::new("rollback_hint", "Rollback Plan", ColumnType::Text).with_width_hint(240),
                ColumnDef::new("created_at", "Created At", ColumnType::Timestamp).with_width_hint(180),
            ],
        )
        .with_default_sort(5, SortDirection::Desc)
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        let schema = self.schema();
        let cards = self
            .router
            .list_cards(None)
            .map_err(|e| TableError::Provider(e.to_string()))?;
        let rows: Vec<Row> = cards
            .iter()
            .enumerate()
            .map(|(i, c)| {
                Row::new(
                    (i + 1) as u64,
                    vec![
                        CellValue::Text(c.card_id.clone()),
                        CellValue::Text(c.status.clone()),
                        CellValue::Text(c.tool_id.clone()),
                        CellValue::Text(c.rationale.clone()),
                        CellValue::Text(c.rollback_hint.clone()),
                        CellValue::Text(c.created_at.clone()),
                    ],
                )
                .with_detail_json(serde_json::to_value(c).unwrap_or(Value::Null))
            })
            .collect();
        apply_query(&schema, &rows, req)
    }
}

struct JobProfilesTableProvider {
    router: Arc<RouterEngine>,
}

impl TableProvider for JobProfilesTableProvider {
    fn tool_id(&self) -> &'static str {
        "router.jobs"
    }

    fn description(&self) -> &'static str {
        "Deterministic recurring IT maintenance Job Profiles"
    }

    fn schema(&self) -> TableSchema {
        TableSchema::new(
            "router.jobs",
            "Deterministic Job Profiles",
            vec![
                ColumnDef::new("profile_id", "Profile ID", ColumnType::Text).with_width_hint(180),
                ColumnDef::new("name", "Name", ColumnType::Text).with_width_hint(280),
                ColumnDef::new("schedule", "Schedule", ColumnType::Text).with_width_hint(120),
                ColumnDef::new("enabled", "Enabled", ColumnType::Bool).with_width_hint(85),
                ColumnDef::new("approved", "Approved", ColumnType::Bool).with_width_hint(90),
                ColumnDef::new("steps", "Steps", ColumnType::Uint).with_width_hint(70),
                ColumnDef::new("last_status", "Last Status", ColumnType::Text).with_width_hint(150),
            ],
        )
        .with_default_sort(0, SortDirection::Asc)
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        let schema = self.schema();
        let jobs = self
            .router
            .list_job_profiles()
            .map_err(|e| TableError::Provider(e.to_string()))?;
        let rows: Vec<Row> = jobs
            .iter()
            .enumerate()
            .map(|(i, j)| {
                Row::new(
                    (i + 1) as u64,
                    vec![
                        CellValue::Text(j.profile_id.clone()),
                        CellValue::Text(j.name.clone()),
                        CellValue::Text(j.schedule_hint.clone()),
                        CellValue::Bool(j.enabled),
                        CellValue::Bool(j.approved),
                        CellValue::Uint(j.steps.len() as u64),
                        CellValue::Text(j.last_status.clone().unwrap_or_else(|| "never".to_string())),
                    ],
                )
                .with_detail_json(serde_json::to_value(j).unwrap_or(Value::Null))
            })
            .collect();
        apply_query(&schema, &rows, req)
    }
}

struct CustodyLogTableProvider {
    router: Arc<RouterEngine>,
}

impl TableProvider for CustodyLogTableProvider {
    fn tool_id(&self) -> &'static str {
        "router.custody"
    }

    fn description(&self) -> &'static str {
        "Append-only SHA-256/SHA-512 Merkle custody audit ledger for runbooks and approved fixes"
    }

    fn schema(&self) -> TableSchema {
        TableSchema::new(
            "router.custody",
            "Merkle Custody Audit Ledger",
            vec![
                ColumnDef::new("receipt_id", "Receipt ID", ColumnType::Text).with_width_hint(140),
                ColumnDef::new("recorded_at", "Recorded At", ColumnType::Timestamp).with_width_hint(180),
                ColumnDef::new("actor", "Actor", ColumnType::Text).with_width_hint(120),
                ColumnDef::new("operation", "Operation", ColumnType::Text).with_width_hint(160),
                ColumnDef::new("target_id", "Target", ColumnType::Text).with_width_hint(210),
                ColumnDef::new("merkle_sha256", "Merkle SHA-256", ColumnType::Text).with_width_hint(260),
            ],
        )
        .with_default_sort(1, SortDirection::Desc)
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        let schema = self.schema();
        let entries = self
            .router
            .list_custody_entries()
            .map_err(|e| TableError::Provider(e.to_string()))?;
        let rows: Vec<Row> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                Row::new(
                    (i + 1) as u64,
                    vec![
                        CellValue::Text(e.receipt_id.clone()),
                        CellValue::Text(e.recorded_at.clone()),
                        CellValue::Text(e.actor.clone()),
                        CellValue::Text(e.operation.clone()),
                        CellValue::Text(e.target_id.clone()),
                        CellValue::Text(e.merkle_sha256.clone()),
                    ],
                )
                .with_detail_json(serde_json::to_value(e).unwrap_or(Value::Null))
            })
            .collect();
        apply_query(&schema, &rows, req)
    }
}

#[cfg(test)]
mod tests {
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
        let router2 =
            Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp_io.path().to_path_buf()), cat2, rb2).unwrap());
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
            router: Arc::clone(&router),
        };
        let ro_err = ro_tool
            .execute(
                &json!({ "tool": "fs2rust/disk_smart_view", "arguments": "not-an-object" }),
                false,
            )
            .expect_err("non-object arguments must map to InvalidParams");
        assert!(matches!(ro_err, McpToolError::InvalidParams(_)));

        let stage_tool = StageFixMetaTool {
            router: Arc::clone(&router),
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
        let rb_manifest: CustodyManifest =
            serde_json::from_str(&fs::read_to_string(&rb_manifest_path).unwrap()).unwrap();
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
}
