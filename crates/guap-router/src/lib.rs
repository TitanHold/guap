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
    sha256_hex, sha512_hex, verify_custody_manifest_strict,
};
use guap_mcp::{ActionCommand, ActionRiskLevel, McpServerRegistry, McpToolError, PolicyMode, RollbackSnapshot};
use guap_runbooks::{
    CORE_RUNBOOKS, RunbookEngine, RunbookError, RunbookReport, USB_OFFLINE_TRIAGE_RUNBOOK_ID, collect_host_summary,
    find_runbook, probe_evidence_root_readonly,
};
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

/// Enforces portable-bundle forensic lock policy when `guap-portable.marker` is present next to the binary.
///
/// Fails closed if `portable-info.json` is missing, unreadable, invalid JSON, lacks a valid boolean
/// `forensic_lock` field, or declares an invalid `target_profile` value.
pub fn enforce_portable_forensic_lock(exe_dir: &Path, requested_profile: TargetProfile) -> Result<(), RouterError> {
    if !exe_dir.join("guap-portable.marker").is_file() {
        return Ok(());
    }
    let info_path = exe_dir.join("portable-info.json");
    let raw = fs::read_to_string(&info_path).map_err(|err| {
        RouterError::PolicyDenied(format!(
            "portable bundle at '{}' contains guap-portable.marker but '{}' is missing or unreadable ({err})",
            exe_dir.display(),
            info_path.display()
        ))
    })?;
    let val: Value = serde_json::from_str(&raw).map_err(|err| {
        RouterError::PolicyDenied(format!(
            "portable bundle at '{}' has invalid JSON in '{}': {err}",
            exe_dir.display(),
            info_path.display()
        ))
    })?;
    let obj = val.as_object().ok_or_else(|| {
        RouterError::PolicyDenied(format!(
            "portable bundle at '{}' has non-object '{}' metadata",
            exe_dir.display(),
            info_path.display()
        ))
    })?;
    let forensic_lock_flag = obj.get("forensic_lock").and_then(Value::as_bool).ok_or_else(|| {
        RouterError::PolicyDenied(format!(
            "portable bundle at '{}' is missing a valid boolean 'forensic_lock' field in '{}'",
            exe_dir.display(),
            info_path.display()
        ))
    })?;
    let profile_is_usb = match obj.get("target_profile") {
        None => false,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("usb-forensics") => true,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("live-host") => false,
        Some(_) => {
            return Err(RouterError::PolicyDenied(format!(
                "portable bundle at '{}' has invalid 'target_profile' in '{}'",
                exe_dir.display(),
                info_path.display()
            )));
        }
    };
    if (forensic_lock_flag || profile_is_usb) && requested_profile != TargetProfile::UsbForensics {
        return Err(RouterError::PolicyDenied(format!(
            "portable bundle at '{}' is forensic-locked to UsbForensics and cannot be downgraded to {:?}",
            exe_dir.display(),
            requested_profile
        )));
    }
    Ok(())
}

pub struct RouterEngine {
    config: RouterConfig,
    catalog: Arc<SuiteCatalog>,
    runbooks: Arc<RunbookEngine>,
    conn: Mutex<Connection>,
}

mod engine_impl;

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

        // One-time migration: seal legacy pre-chain rows in rowid ASC order inside the same
        // BEGIN IMMEDIATE transaction. Never run on already-migrated DBs so tampered rows with
        // cleared `entry_hash = ''` are detected by `verify_custody_chain` rather than re-sealed.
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

fn require_meta_router(router: &Option<Arc<RouterEngine>>) -> Result<&Arc<RouterEngine>, McpToolError> {
    router
        .as_ref()
        .ok_or_else(|| McpToolError::ExecutionFailed("router engine is not initialized".to_string()))
}

struct HostSummaryMetaTool {
    router: Option<Arc<RouterEngine>>,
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
        require_meta_router(&self.router)?
            .host_summary()
            .map_err(|e| McpToolError::ExecutionFailed(e.to_string()))
    }
}

struct RunRunbookMetaTool {
    router: Option<Arc<RouterEngine>>,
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
        let mut ids: Vec<&str> = CORE_RUNBOOKS.iter().map(|r| r.id).collect();
        ids.push("usb_offline_triage");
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
        let router = require_meta_router(&self.router)?;
        let rb_id = args
            .get("runbook_id")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'runbook_id'".to_string()))?;
        let is_usb_triage = rb_id.eq_ignore_ascii_case(USB_OFFLINE_TRIAGE_RUNBOOK_ID);
        if router.target_profile() == TargetProfile::UsbForensics && !is_usb_triage {
            return Err(McpToolError::PolicyDenied(format!(
                "SAFETY REFUSAL: runbook '{rb_id}' targets live host state and is disabled in UsbForensics mode (only 'usb_offline_triage' is permitted)."
            )));
        }
        if dry_run {
            return Ok(json!({ "dry_run": true, "would_run_runbook": rb_id }));
        }
        let persist = args.get("persist_report").and_then(Value::as_bool).unwrap_or(true);
        if is_usb_triage {
            let Some(ev_root) = router.config().protected_roots.first().cloned() else {
                return Err(McpToolError::InvalidParams(
                    "usb_offline_triage requires --evidence-root <PATH> pointing to a verified read-only mount"
                        .to_string(),
                ));
            };
            let export_dir = if persist { Some(router.reports_dir()) } else { None };
            let custody_dir = export_dir.clone().unwrap_or_default();
            let ctx = TargetContext {
                active_profile: router.target_profile(),
                is_read_only_mount: probe_evidence_root_readonly(&ev_root),
                evidence_root: ev_root,
                custody_dir,
                elevated_privileges: false,
            };
            let report = router
                .execute_usb_offline_triage(ctx, export_dir.as_deref(), ExportFormat::Markdown, "guap-router")
                .map_err(|e| match e {
                    RouterError::PolicyDenied(msg) => McpToolError::PolicyDenied(msg),
                    RouterError::Runbook(RunbookError::Refused(msg)) => McpToolError::PolicyDenied(msg),
                    other => McpToolError::ExecutionFailed(other.to_string()),
                })?;
            return Ok(json!({
                "runbook_id": report.runbook_id,
                "title": report.title,
                "executed_at": report.executed_at,
                "total_duration_ms": report.total_duration_ms,
                "findings": report.findings,
                "merkle_root_sha256": report.custody.merkle_root_sha256,
                "exported_report_path": report.exported_report_path,
            }));
        }
        router.run_runbook(rb_id, persist).map_err(|e| match e {
            RouterError::PolicyDenied(msg) => McpToolError::PolicyDenied(msg),
            RouterError::Runbook(RunbookError::UnknownRunbook(msg)) => McpToolError::InvalidParams(msg),
            other => McpToolError::ExecutionFailed(other.to_string()),
        })
    }
}

struct FindToolsMetaTool {
    router: Option<Arc<RouterEngine>>,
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
        let router = require_meta_router(&self.router)?;
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'query'".to_string()))?;
        let domain = args.get("domain").and_then(Value::as_str);
        let suite = args.get("suite").and_then(Value::as_str);
        let ro_only = args.get("read_only_only").and_then(Value::as_bool).unwrap_or(false);
        let available_only = args.get("available_only").and_then(Value::as_bool).unwrap_or(false);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(5);
        Ok(router.find_tools_for_profile(
            query,
            domain,
            suite,
            ro_only,
            router.target_profile(),
            available_only,
            limit,
        ))
    }
}

struct CallReadonlyMetaTool {
    router: Option<Arc<RouterEngine>>,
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
        let router = require_meta_router(&self.router)?;
        let tool = args
            .get("tool")
            .and_then(Value::as_str)
            .ok_or_else(|| McpToolError::InvalidParams("missing string 'tool'".to_string()))?;
        if dry_run {
            let resolved = router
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
        let max_rows = args
            .get("max_rows")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(25);
        router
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
    router: Option<Arc<RouterEngine>>,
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
        let router = require_meta_router(&self.router)?;
        if router.target_profile() == TargetProfile::UsbForensics {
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
            let preview = router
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

        let card = router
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
    router: Option<Arc<RouterEngine>>,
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
        let router = require_meta_router(&self.router)?;
        if router.target_profile() == TargetProfile::UsbForensics {
            return Err(McpToolError::PolicyDenied(
                "SAFETY REFUSAL: Execution of 'guap_manage_schedule' is disabled in UsbForensics mode.".to_string(),
            ));
        }
        let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
        match action {
            "list" => {
                let profiles = router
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
                let profile = router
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
                    if let Ok(existing) = router.get_job_profile(id)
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
                let staged = router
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
        if self.router.target_profile() == TargetProfile::UsbForensics {
            return Err(McpToolError::PolicyDenied(
                "Rejecting remediation cards is disabled in UsbForensics mode.".into(),
            ));
        }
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
mod tests;
