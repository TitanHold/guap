use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chrono::Utc;
use guap_catalog::{SuiteCatalog, ToolExecMode};
use guap_export::custody::{
    CustodyLeaf, CustodyManifest, EdgeCaseFlag, MountVerification, sha256_hex, sha512_hex, try_build_custody_manifest,
    write_custody_manifest_json,
};
use guap_table::path_guard::{canonicalize_or_normalize, try_is_inside_root};
use guap_table::target::{TargetContext, TargetProfile};
use guap_volume::HostPlatform;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{HostSummary, RunbookError, RunbookReport, StepFinding, collect_host_summary};

pub const USB_OFFLINE_TRIAGE_RUNBOOK_ID: &str = "usb_offline_triage";

/// Result of a single deterministic step in [`UsbOfflineTriageRunbook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepResult {
    pub step_name: &'static str,
    pub success: bool,
    pub logs: Vec<String>,
}

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TRIAGE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn resolve_confined_evidence_path(evidence_root: &Path, rel_path: &Path, expect_dir: bool) -> Option<PathBuf> {
    if rel_path.is_absolute() || evidence_root.as_os_str().is_empty() {
        return None;
    }
    let root_meta = fs::symlink_metadata(evidence_root).ok()?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return None;
    }
    let mut cur = evidence_root.to_path_buf();
    for comp in rel_path.components() {
        let std::path::Component::Normal(seg) = comp else {
            return None;
        };
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
    }
    let final_meta = fs::symlink_metadata(&cur).ok()?;
    if final_meta.file_type().is_symlink() {
        return None;
    }
    if expect_dir {
        if !final_meta.file_type().is_dir() {
            return None;
        }
    } else if !final_meta.file_type().is_file() {
        return None;
    }
    if try_is_inside_root(&cur, evidence_root) != Ok(true) {
        return None;
    }
    Some(cur)
}

fn write_file_atomic_no_symlink(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let parent_dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let pmeta = fs::symlink_metadata(parent_dir)?;
    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing to write under symlink or non-directory '{}'",
                parent_dir.display()
            ),
        ));
    }
    if let Ok(existing) = fs::symlink_metadata(path)
        && (existing.file_type().is_symlink() || !existing.file_type().is_file())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink or non-regular file '{}'", path.display()),
        ));
    }
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("summary.json");
    let seq = TRIAGE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent_dir.join(format!(".{fname}.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Ok(existing) = fs::symlink_metadata(path)
        && (existing.file_type().is_symlink() || !existing.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to overwrite symlink or non-regular file '{}'", path.display()),
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Runbook #7: Non-destructive Live-Boot-USB offline DFIR triage workflow.
#[derive(Debug, Clone)]
pub struct UsbOfflineTriageRunbook {
    pub context: TargetContext,
    pub detected_flags: Vec<EdgeCaseFlag>,
    pub mount_verification: Option<MountVerification>,
    pub custody_manifest: Option<CustodyManifest>,
    pub step_results: Vec<StepResult>,
    pub parsed_payloads: BTreeMap<&'static str, Vec<Value>>,
}

impl UsbOfflineTriageRunbook {
    pub fn new(context: TargetContext) -> Self {
        Self {
            context,
            detected_flags: Vec::new(),
            mount_verification: None,
            custody_manifest: None,
            step_results: Vec::new(),
            parsed_payloads: BTreeMap::new(),
        }
    }

    fn push_flag(&mut self, flag: EdgeCaseFlag) {
        if !self.detected_flags.contains(&flag) {
            self.detected_flags.push(flag);
        }
    }

    /// Executes offline triage steps only after strict mount verification succeeds.
    pub fn execute_all(&mut self) -> Vec<StepResult> {
        let observed = read_host_mount(&self.context.evidence_root);
        self.execute_all_observed(observed, HostPlatform::current(), None)
    }

    /// Executes offline triage steps using `catalog` to invoke real suite parsers (`forensics2rust`, `chrome2rust`).
    pub fn execute_all_with_catalog(&mut self, catalog: &SuiteCatalog) -> Vec<StepResult> {
        let observed = read_host_mount(&self.context.evidence_root);
        self.execute_all_observed(observed, HostPlatform::current(), Some(catalog))
    }

    #[cfg(test)]
    fn execute_all_with_mount_table(&mut self, mount_table: Option<&str>) -> Vec<StepResult> {
        let observed = HostMount::LinuxTable(mount_table.map(str::to_string));
        self.execute_all_observed(observed, HostPlatform::Linux, None)
    }

    fn execute_all_observed(
        &mut self,
        observed: HostMount,
        platform: HostPlatform,
        catalog: Option<&SuiteCatalog>,
    ) -> Vec<StepResult> {
        let verify_mounts = self.verify_mounts_observed(observed, platform);
        if !verify_mounts.success {
            self.step_results = vec![verify_mounts.clone()];
            return self.step_results.clone();
        }

        let results = vec![
            verify_mounts,
            self.parse_sys_hives_with_catalog(catalog),
            self.audit_event_logs_with_catalog(catalog),
            self.extract_browser_with_catalog(catalog),
            self.generate_manifest(),
        ];
        self.step_results = results.clone();
        results
    }

    /// Step 1: Validate read-only mount posture and evidence/custody write separation.
    pub fn verify_mounts(&mut self) -> StepResult {
        let observed = read_host_mount(&self.context.evidence_root);
        self.verify_mounts_observed(observed, HostPlatform::current())
    }

    #[cfg(test)]
    fn verify_mounts_with_mount_table(&mut self, mount_table: Option<&str>) -> StepResult {
        let observed = HostMount::LinuxTable(mount_table.map(str::to_string));
        self.verify_mounts_observed(observed, HostPlatform::Linux)
    }

    /// Applies the per-host evidence-root policy: Linux and macOS need `ro,noatime,nodev,noexec,nosuid`;
    /// Windows needs a read-only volume on a write-protected disk (see `guap_volume`).
    fn verify_mounts_observed(&mut self, observed: HostMount, platform: HostPlatform) -> StepResult {
        let mut logs = vec![format!(
            "Step 1: Validating read-only mounts for {}...",
            self.context.evidence_root.display()
        )];

        if !self.context.evidence_root.as_os_str().is_empty()
            && !self.context.custody_dir.as_os_str().is_empty()
            && let Err(msg) = check_write_separation(&self.context.evidence_root, &self.context.custody_dir)
        {
            logs.push(format!("ERROR: {msg}"));
            return StepResult {
                step_name: "verify_mounts",
                success: false,
                logs,
            };
        }

        if !self.context.is_read_only_mount {
            self.push_flag(EdgeCaseFlag::LiveOnlySkipped);
            self.mount_verification = Some(unverified_mount_verification());
            logs.push(
                "ERROR: Target context does not confirm a read-only mount; offline triage was not started.".to_string(),
            );
            return StepResult {
                step_name: "verify_mounts",
                success: false,
                logs,
            };
        }

        let (detected_mount, platform) = match observed {
            HostMount::LinuxTable(None) => {
                self.mount_verification = Some(unverified_mount_verification());
                logs.push("ERROR: Cannot read /proc/mounts; evidence-root mount flags are unverified, so offline triage was not started.".to_string());
                return StepResult {
                    step_name: "verify_mounts",
                    success: false,
                    logs,
                };
            }
            HostMount::LinuxTable(Some(mount_table)) => {
                let Some(detected) = probe_linux_mount_info_from_table(&self.context.evidence_root, &mount_table)
                else {
                    self.mount_verification = Some(unverified_mount_verification());
                    logs.push(
                        "ERROR: No mounted filesystem could be matched to the evidence root; offline triage was not started."
                            .to_string(),
                    );
                    return StepResult {
                        step_name: "verify_mounts",
                        success: false,
                        logs,
                    };
                };
                (detected, HostPlatform::Linux)
            }
            HostMount::Native(Err(reason)) => {
                self.mount_verification = Some(unverified_mount_verification());
                logs.push(format!(
                    "ERROR: Cannot verify the evidence-root volume ({reason}); offline triage was not started."
                ));
                return StepResult {
                    step_name: "verify_mounts",
                    success: false,
                    logs,
                };
            }
            HostMount::Native(Ok(detected)) => (detected, platform),
        };

        if platform == HostPlatform::Windows {
            logs.push(
                "Windows has no noexec/nosuid/nodev mount flags; requiring a read-only volume on a write-protected disk instead."
                    .to_string(),
            );
        }
        let missing_flags = guap_volume::missing_required_flags(platform, &detected_mount);
        if !guap_volume::is_strict_for(platform, &detected_mount) {
            logs.push(format!(
                "ERROR: Evidence-root mount is not strictly verified; missing required flags: {}. Offline triage was not started.",
                missing_flags.join(",")
            ));
            self.mount_verification = Some(detected_mount);
            return StepResult {
                step_name: "verify_mounts",
                success: false,
                logs,
            };
        }

        logs.push(format!(
            "Mount verified read-only (device={}, fs={}, flags={})",
            detected_mount.block_device,
            detected_mount.fs_type,
            detected_mount.mount_flags.join(",")
        ));
        self.mount_verification = Some(detected_mount);

        StepResult {
            step_name: "verify_mounts",
            success: true,
            logs,
        }
    }

    /// Step 2: Locate offline SYSTEM / SOFTWARE / SAM / SECURITY hives and parse via `forensics2rust/hive.offline` when available.
    pub fn parse_sys_hives(&mut self) -> StepResult {
        self.parse_sys_hives_with_catalog(None)
    }

    fn parse_sys_hives_with_catalog(&mut self, catalog: Option<&SuiteCatalog>) -> StepResult {
        let rel_candidates = [
            Path::new("Windows/System32/config/SYSTEM"),
            Path::new("Windows/System32/config/system"),
            Path::new("windows/system32/config/SYSTEM"),
        ];
        let primary = self.context.evidence_root.join(rel_candidates[0]);
        let mut logs = vec![format!("Step 2: Inspecting hive at {}", primary.display())];

        let found_system = rel_candidates
            .iter()
            .find_map(|rel| resolve_confined_evidence_path(&self.context.evidence_root, rel, false).map(|p| (*rel, p)));
        let Some((system_rel, system_hive)) = found_system else {
            self.push_flag(EdgeCaseFlag::SystemHiveMissing);
            logs.push(
                "ERROR: SYSTEM hive not found at any expected path (missing hive, non-Windows volume, \
                 encrypted volume, or wrong --evidence-root). Setting SYSTEM_HIVE_MISSING."
                    .to_string(),
            );
            return StepResult {
                step_name: "parse_sys_hives",
                success: false,
                logs,
            };
        };

        let hive_size = fs::symlink_metadata(&system_hive).map(|m| m.len()).unwrap_or(0);
        logs.push(format!(
            "Located SYSTEM hive ({} bytes) at {}",
            hive_size,
            system_hive.display()
        ));

        if let Some(config_rel) = system_rel.parent() {
            for companion in ["SOFTWARE", "SAM", "SECURITY"] {
                let comp_rel = config_rel.join(companion);
                if let Some(p) = resolve_confined_evidence_path(&self.context.evidence_root, &comp_rel, false) {
                    let sz = fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                    logs.push(format!("Located {companion} hive ({sz} bytes)"));
                }
            }
        }

        let mut success = true;
        if let Some(cat) = catalog {
            let args = json!({ "source_path": system_hive.to_string_lossy() });
            success = self.invoke_parser_tool(cat, "parse_sys_hives", "forensics2rust/hive.offline", &args, &mut logs);
        }

        StepResult {
            step_name: "parse_sys_hives",
            success,
            logs,
        }
    }

    /// Step 3: Audit offline EVTX event logs via `forensics2rust/evtx.all` and detect active hibernation (`hiberfil.sys`).
    pub fn audit_event_logs(&mut self) -> StepResult {
        self.audit_event_logs_with_catalog(None)
    }

    fn audit_event_logs_with_catalog(&mut self, catalog: Option<&SuiteCatalog>) -> StepResult {
        let mut logs = vec!["Step 3: Auditing Event Logs & Hiberfil state...".to_string()];

        let hiber_candidates = [Path::new("hiberfil.sys"), Path::new("HIBERFIL.SYS")];
        if hiber_candidates
            .iter()
            .any(|rel| resolve_confined_evidence_path(&self.context.evidence_root, rel, false).is_some())
        {
            self.push_flag(EdgeCaseFlag::HibernationActive);
            logs.push("NOTICE: Active hibernation file detected. Dirty bit check advised.".to_string());
        }

        let evtx_rel = Path::new("Windows/System32/winevt/Logs");
        let evtx_dir_opt = resolve_confined_evidence_path(&self.context.evidence_root, evtx_rel, true);
        let evtx_dir_display = self.context.evidence_root.join(evtx_rel);
        let evtx_count = if let Some(ref evtx_dir) = evtx_dir_opt {
            fs::read_dir(evtx_dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| {
                    let p = entry.path();
                    fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
                        && p.extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("evtx"))
                })
                .count()
        } else {
            0
        };
        logs.push(format!(
            "Discovered {evtx_count} offline .evtx log file(s) under {}",
            evtx_dir_display.display()
        ));

        let mut success = true;
        if evtx_count > 0
            && let Some(ref evtx_dir) = evtx_dir_opt
            && let Some(cat) = catalog
        {
            let args = json!({ "source_path": evtx_dir.to_string_lossy() });
            success = self.invoke_parser_tool(cat, "audit_event_logs", "forensics2rust/evtx.all", &args, &mut logs);
        }

        StepResult {
            step_name: "audit_event_logs",
            success,
            logs,
        }
    }

    /// Step 4: Inspect offline Chromium/Edge/Firefox browser SQLite stores via `chrome2rust/chrome2rust_unified_history`.
    pub fn extract_browser(&mut self) -> StepResult {
        self.extract_browser_with_catalog(None)
    }

    fn extract_browser_with_catalog(&mut self, catalog: Option<&SuiteCatalog>) -> StepResult {
        let mut logs = vec!["Step 4: Extracting browser forensic artifacts...".to_string()];
        let mut artifacts_found = 0usize;

        let mut success = true;
        let users_rel = Path::new("Users");
        if let Some(users_dir) = resolve_confined_evidence_path(&self.context.evidence_root, users_rel, true)
            && let Ok(entries) = fs::read_dir(&users_dir)
        {
            for user in entries.flatten() {
                let user_name = user.file_name();
                let u_rel = users_rel.join(&user_name);
                if resolve_confined_evidence_path(&self.context.evidence_root, &u_rel, true).is_none() {
                    continue;
                }
                let browser_rels = [
                    u_rel.join("AppData/Local/Google/Chrome/User Data/Default/History"),
                    u_rel.join("AppData/Local/Microsoft/Edge/User Data/Default/History"),
                ];
                for db_rel in browser_rels {
                    if let Some(db) = resolve_confined_evidence_path(&self.context.evidence_root, &db_rel, false) {
                        artifacts_found += 1;
                        logs.push(format!("Indexed offline browser artifact: {}", db.display()));
                        if let Some(cat) = catalog {
                            let args = json!({ "path": db.to_string_lossy() });
                            success &= self.invoke_parser_tool(
                                cat,
                                "extract_browser",
                                "chrome2rust/chrome2rust_unified_history",
                                &args,
                                &mut logs,
                            );
                        }
                    }
                }
            }
        }

        if self.context.active_profile == TargetProfile::UsbForensics {
            logs.push(format!(
                "Completed read-only offline browser scan ({artifacts_found} artifact(s) indexed)."
            ));
        }

        StepResult {
            step_name: "extract_browser",
            success,
            logs,
        }
    }

    /// Step 5: Emit a dual SHA-256 + SHA-512 Merkle [`CustodyManifest`] with edge-case flags.
    pub fn generate_manifest(&mut self) -> StepResult {
        let mut logs = vec![format!(
            "Step 5: Writing chained manifest to {}",
            self.context.custody_dir.display()
        )];

        let summary_payload = serde_json::to_vec_pretty(&json!({
            "runbook_id": USB_OFFLINE_TRIAGE_RUNBOOK_ID,
            "generated_at": Utc::now().to_rfc3339(),
            "target_profile": self.context.active_profile,
            "evidence_root": self.context.evidence_root.display().to_string(),
            "custody_dir": self.context.custody_dir.display().to_string(),
            "mount_verification": &self.mount_verification,
            "edge_case_flags": &self.detected_flags,
        }))
        .unwrap_or_default();

        let (leaf_path, mut write_error) = if !self.context.custody_dir.as_os_str().is_empty() {
            if let Err(err) = check_write_separation(&self.context.evidence_root, &self.context.custody_dir) {
                return StepResult {
                    step_name: "generate_manifest",
                    success: false,
                    logs: vec![format!("ERROR: {err}")],
                };
            }
            if let Err(err) = fs::create_dir_all(&self.context.custody_dir) {
                (
                    format!("memory://runbooks/{USB_OFFLINE_TRIAGE_RUNBOOK_ID}"),
                    Some(format!("failed creating custody_dir: {err}")),
                )
            } else {
                let summary_path = self.context.custody_dir.join("usb_offline_triage_summary.json");
                match write_file_atomic_no_symlink(&summary_path, &summary_payload) {
                    Ok(()) => (summary_path.display().to_string(), None),
                    Err(err) => (
                        format!("memory://runbooks/{USB_OFFLINE_TRIAGE_RUNBOOK_ID}"),
                        Some(format!("failed writing triage summary: {err}")),
                    ),
                }
            }
        } else {
            (format!("memory://runbooks/{USB_OFFLINE_TRIAGE_RUNBOOK_ID}"), None)
        };

        let leaf = CustodyLeaf {
            index: 0,
            path: leaf_path,
            size_bytes: summary_payload.len() as u64,
            sha256: sha256_hex(&summary_payload),
            sha512: sha512_hex(&summary_payload),
        };

        let mut manifest = match try_build_custody_manifest(
            format!("guap.runbook.{USB_OFFLINE_TRIAGE_RUNBOOK_ID}"),
            env!("CARGO_PKG_VERSION"),
            vec![leaf],
        ) {
            Ok(m) => m,
            Err(err) => {
                logs.push(format!("ERROR: failed building custody manifest: {err}"));
                return StepResult {
                    step_name: "generate_manifest",
                    success: false,
                    logs,
                };
            }
        };
        manifest.target_profile = self.context.active_profile;
        manifest.mount_verification = self.mount_verification.clone();
        manifest.edge_case_flags = self.detected_flags.clone();
        manifest.seal_envelope();

        if write_error.is_none() && !self.context.custody_dir.as_os_str().is_empty() {
            let manifest_path = self.context.custody_dir.join("CustodyManifest.json");
            if let Err(err) = write_custody_manifest_json(&manifest, &manifest_path) {
                write_error = Some(format!("failed writing CustodyManifest.json: {err}"));
            } else {
                if let Ok(raw) = fs::read_to_string(&manifest_path)
                    && let Ok(reloaded) = serde_json::from_str::<CustodyManifest>(&raw)
                {
                    manifest = reloaded;
                }
                logs.push(format!("Wrote CustodyManifest to {}", manifest_path.display()));
            }
        }

        self.custody_manifest = Some(manifest);

        if let Some(err_msg) = write_error {
            logs.push(format!("ERROR: {err_msg}"));
            return StepResult {
                step_name: "generate_manifest",
                success: false,
                logs,
            };
        }

        StepResult {
            step_name: "generate_manifest",
            success: true,
            logs,
        }
    }

    fn invoke_parser_tool(
        &mut self,
        catalog: &SuiteCatalog,
        step_name: &'static str,
        tool_id: &str,
        args: &Value,
        logs: &mut Vec<String>,
    ) -> bool {
        if catalog.resolve_tool(tool_id).is_err() {
            logs.push(format!("Parser tool '{tool_id}' not registered in catalog; skipped."));
            return true;
        }
        match catalog.call_tool(tool_id, args, ToolExecMode::ReadOnly) {
            Ok(outcome) => {
                let tag = if outcome.simulated { "simulated" } else { "live" };
                logs.push(format!("Parsed via {} ({tag})", outcome.qualified_id));
                self.parsed_payloads.entry(step_name).or_default().push(outcome.payload);
                true
            }
            Err(err) => {
                logs.push(format!("ERROR: Parser '{tool_id}' failed (degraded): {err}"));
                false
            }
        }
    }

    /// Converts executed results into a standard [`RunbookReport`] for CLI/Router export and custody logging.
    pub fn to_runbook_report(
        &self,
        catalog: &SuiteCatalog,
        total_duration_ms: u64,
        exported_report_path: Option<String>,
        exported_manifest_path: Option<String>,
    ) -> Result<RunbookReport, RunbookError> {
        let host: HostSummary = collect_host_summary(catalog);
        let findings: Vec<StepFinding> = self
            .step_results
            .iter()
            .map(|step| {
                let mut highlights: Vec<Value> = step.logs.iter().map(|line| json!({ "log": line })).collect();
                if let Some(payloads) = self.parsed_payloads.get(step.step_name) {
                    highlights.extend(payloads.iter().cloned());
                }
                StepFinding {
                    step_id: step.step_name.to_string(),
                    title: step.step_name.to_string(),
                    suite_id: "guap".to_string(),
                    resolved_tool: Some(format!("guap/{USB_OFFLINE_TRIAGE_RUNBOOK_ID}::{}", step.step_name)),
                    status: if step.success { "ok" } else { "flagged" }.to_string(),
                    row_count: step.logs.len(),
                    duration_ms: 0,
                    highlights,
                    note: step.logs.last().cloned(),
                }
            })
            .collect();

        let custody = self.custody_manifest.clone().ok_or_else(|| {
            // Fail-closed refusals (unverified mount, write-separation violation) stop at
            // `verify_mounts`; surface that step's reason instead of a generic I/O error.
            match self.step_results.first() {
                Some(step) if step.step_name == "verify_mounts" && !step.success => RunbookError::Refused(
                    step.logs
                        .last()
                        .cloned()
                        .unwrap_or_else(|| "evidence-root mount verification failed".to_string()),
                ),
                _ => RunbookError::Io(std::io::Error::other(
                    "usb_offline_triage custody manifest was not generated",
                )),
            }
        })?;

        Ok(RunbookReport {
            runbook_id: USB_OFFLINE_TRIAGE_RUNBOOK_ID.to_string(),
            title: "USB Offline Forensic Triage".to_string(),
            domain: "forensics".to_string(),
            summary: "Non-destructive Live-Boot-USB offline DFIR triage with mount guards and chained CustodyManifest."
                .to_string(),
            executed_at: Utc::now(),
            total_duration_ms,
            host,
            findings,
            custody,
            exported_report_path,
            exported_manifest_path,
        })
    }
}

fn check_write_separation(evidence_root: &Path, custody_dir: &Path) -> Result<(), String> {
    if evidence_root.as_os_str().is_empty() || custody_dir.as_os_str().is_empty() {
        return Ok(());
    }
    if guap_export::is_inside_root(custody_dir, evidence_root) {
        return Err(format!(
            "Write separation violation: custody_dir '{}' cannot reside inside evidence_root '{}'",
            custody_dir.display(),
            evidence_root.display()
        ));
    }
    Ok(())
}

fn unescape_proc_mount_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val = ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// How the evidence-root mount was observed on this host.
enum HostMount {
    /// Linux: contents of `/proc/mounts` (`None` when it could not be read).
    LinuxTable(Option<String>),
    /// macOS and Windows: the native volume probe (`Err` fails closed, as on unsupported hosts).
    Native(Result<MountVerification, String>),
}

/// Probes whether `evidence_root` currently resides on a strictly verified read-only mount
/// using `/proc/mounts` on Linux or `guap_volume::probe_volume` on Windows/macOS.
/// Always fails closed (`false`) if probing fails or any strict platform flag is missing.
pub fn probe_evidence_root_readonly(evidence_root: &Path) -> bool {
    is_observed_mount_strict(read_host_mount(evidence_root), evidence_root, HostPlatform::current())
}

fn is_observed_mount_strict(observed: HostMount, evidence_root: &Path, platform: HostPlatform) -> bool {
    match observed {
        HostMount::LinuxTable(Some(table)) => probe_linux_mount_info_from_table(evidence_root, &table)
            .is_some_and(|mv| guap_volume::is_strict_for(HostPlatform::Linux, &mv)),
        HostMount::LinuxTable(None) | HostMount::Native(Err(_)) => false,
        HostMount::Native(Ok(mv)) => guap_volume::is_strict_for(platform, &mv),
    }
}

fn read_host_mount(evidence_root: &Path) -> HostMount {
    if cfg!(target_os = "linux") {
        HostMount::LinuxTable(fs::read_to_string("/proc/mounts").ok())
    } else {
        HostMount::Native(guap_volume::probe_volume(evidence_root).map_err(|e| e.to_string()))
    }
}

fn unverified_mount_verification() -> MountVerification {
    MountVerification {
        block_device: "unverified".to_string(),
        fs_type: "unknown".to_string(),
        mount_flags: Vec::new(),
        is_read_only_verified: false,
    }
}

fn probe_linux_mount_info_from_table(evidence_root: &Path, raw: &str) -> Option<MountVerification> {
    let target = canonicalize_or_normalize(evidence_root);
    let target_str = target.to_string_lossy();
    let mut best_match: Option<(usize, String, String, Vec<String>)> = None;

    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(dev_raw), Some(mnt_raw), Some(fs_type), Some(opts)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let dev = unescape_proc_mount_field(dev_raw);
        let mnt = unescape_proc_mount_field(mnt_raw);
        if target_str == mnt || (mnt != "/" && target_str.starts_with(&format!("{mnt}/"))) || mnt == "/" {
            let score = mnt.len();
            if best_match.as_ref().is_none_or(|(best_len, ..)| score >= *best_len) {
                let flags: Vec<String> = opts.split(',').map(|s| s.to_string()).collect();
                best_match = Some((score, dev, fs_type.to_string(), flags));
            }
        }
    }

    best_match.map(|(_, block_device, fs_type, mount_flags)| {
        let is_read_only_verified = mount_flags.iter().any(|f| f == "ro");
        MountVerification {
            block_device,
            fs_type,
            mount_flags,
            is_read_only_verified,
        }
    })
}

#[cfg(test)]
mod tests {
    use guap_export::custody::verify_custody_manifest_strict;

    use super::*;

    fn mount_table_for(evidence_root: &Path, flags: &str) -> String {
        format!(
            "/dev/test {} ext4 {flags} 0 0\n",
            canonicalize_or_normalize(evidence_root).display()
        )
    }

    #[test]
    fn usb_offline_triage_executes_5_steps_cleanly_on_valid_ro_evidence_root() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        let custody_dir = tmp.path().join("custody");
        let config_dir = evidence_root.join("Windows/System32/config");
        let evtx_dir = evidence_root.join("Windows/System32/winevt/Logs");
        fs::create_dir_all(&config_dir).unwrap();
        fs::create_dir_all(&evtx_dir).unwrap();
        fs::write(config_dir.join("SYSTEM"), b"regf-system").unwrap();
        fs::write(config_dir.join("SOFTWARE"), b"regf-software").unwrap();
        fs::write(evtx_dir.join("System.evtx"), b"ElfFile").unwrap();

        let ctx = TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root: evidence_root.clone(),
            custody_dir: custody_dir.clone(),
            is_read_only_mount: true,
            elevated_privileges: false,
        };
        let mut runbook = UsbOfflineTriageRunbook::new(ctx);
        let mount_table = mount_table_for(&evidence_root, "ro,noatime,nodev,noexec,nosuid");
        let results = runbook.execute_all_with_mount_table(Some(&mount_table));

        assert_eq!(results.len(), 5);
        assert_eq!(results[0].step_name, "verify_mounts");
        assert_eq!(results[1].step_name, "parse_sys_hives");
        assert_eq!(results[2].step_name, "audit_event_logs");
        assert_eq!(results[3].step_name, "extract_browser");
        assert_eq!(results[4].step_name, "generate_manifest");
        assert!(results.iter().all(|r| r.success));
        assert!(runbook.detected_flags.is_empty());

        let manifest = runbook.custody_manifest.as_ref().expect("manifest generated");
        assert_eq!(manifest.target_profile, TargetProfile::UsbForensics);
        verify_custody_manifest_strict(manifest).unwrap();
        assert!(custody_dir.join("CustodyManifest.json").is_file());
    }

    #[test]
    fn usb_offline_triage_reports_encrypted_and_hibernation_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence_encrypted");
        let custody_dir = tmp.path().join("custody_out");
        fs::create_dir_all(&evidence_root).unwrap();
        fs::write(evidence_root.join("hiberfil.sys"), b"HIBR").unwrap();

        let ctx = TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root: evidence_root.clone(),
            custody_dir,
            is_read_only_mount: true,
            elevated_privileges: false,
        };
        let mut runbook = UsbOfflineTriageRunbook::new(ctx);
        let mount_table = mount_table_for(&evidence_root, "ro,noatime,nodev,noexec,nosuid");
        let results = runbook.execute_all_with_mount_table(Some(&mount_table));

        assert_eq!(results.len(), 5);
        assert!(results[0].success);
        assert!(!results[1].success);
        assert!(results[2].success);
        assert!(results[4].success);

        assert!(runbook.detected_flags.contains(&EdgeCaseFlag::SystemHiveMissing));
        assert!(runbook.detected_flags.contains(&EdgeCaseFlag::HibernationActive));
        assert!(!runbook.detected_flags.contains(&EdgeCaseFlag::LiveOnlySkipped));

        let manifest = runbook.custody_manifest.as_ref().unwrap();
        assert_eq!(manifest.edge_case_flags.len(), 2);
        verify_custody_manifest_strict(manifest).unwrap();
    }

    #[test]
    fn usb_offline_triage_does_not_start_without_read_only_context() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        fs::create_dir_all(&evidence_root).unwrap();
        let mut runbook = UsbOfflineTriageRunbook::new(TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root: evidence_root.clone(),
            custody_dir: tmp.path().join("custody"),
            is_read_only_mount: false,
            elevated_privileges: false,
        });
        let mount_table = mount_table_for(&evidence_root, "ro,noatime,nodev,noexec,nosuid");

        let results = runbook.execute_all_with_mount_table(Some(&mount_table));

        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
        assert!(results[0].logs.iter().any(|log| log.contains("not started")));
        assert!(runbook.detected_flags.contains(&EdgeCaseFlag::LiveOnlySkipped));
        assert!(runbook.custody_manifest.is_none());
    }

    #[test]
    fn usb_offline_triage_refuses_custody_parent_dir_traversal_into_evidence_root() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        let custody_base = tmp.path().join("custody");
        fs::create_dir_all(&evidence_root).unwrap();
        fs::create_dir_all(&custody_base).unwrap();

        let escaping_custody = custody_base
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("evidence")
            .join("leaked_custody");
        let err = check_write_separation(&evidence_root, &escaping_custody).unwrap_err();
        assert!(err.contains("Write separation violation"), "unexpected err: {err}");

        let mut runbook = UsbOfflineTriageRunbook::new(TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root: evidence_root.clone(),
            custody_dir: escaping_custody,
            is_read_only_mount: true,
            elevated_privileges: false,
        });
        let step1 = runbook.verify_mounts();
        assert!(!step1.success);
        assert!(step1.logs.iter().any(|l| l.contains("Write separation violation")));

        // Traversal out of evidence_root into sibling custody directory is allowed.
        let safe_custody = evidence_root
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("custody")
            .join("case1");
        assert!(check_write_separation(&evidence_root, &safe_custody).is_ok());
    }

    #[test]
    fn usb_offline_triage_fails_closed_when_proc_mounts_is_unavailable() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        let custody_dir = tmp.path().join("custody");
        fs::create_dir_all(&evidence_root).unwrap();
        let mut runbook = UsbOfflineTriageRunbook::new(TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root,
            custody_dir: custody_dir.clone(),
            is_read_only_mount: true,
            elevated_privileges: false,
        });

        let results = runbook.execute_all_with_mount_table(None);

        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
        assert!(results[0].logs.iter().any(|log| log.contains("/proc/mounts")));
        assert!(!runbook.mount_verification.as_ref().unwrap().is_read_only_verified);
        assert!(runbook.custody_manifest.is_none());
        assert!(!custody_dir.exists());
    }

    #[test]
    fn usb_offline_triage_rejects_mount_missing_a_strict_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        fs::create_dir_all(&evidence_root).unwrap();
        let mut runbook = UsbOfflineTriageRunbook::new(TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root: evidence_root.clone(),
            custody_dir: tmp.path().join("custody"),
            is_read_only_mount: true,
            elevated_privileges: false,
        });
        let mount_table = mount_table_for(&evidence_root, "ro,noatime,nodev,nosuid");

        let result = runbook.verify_mounts_with_mount_table(Some(&mount_table));

        assert!(!result.success);
        assert!(result.logs.iter().any(|log| log.contains("noexec")));
    }

    #[test]
    fn usb_offline_triage_verifies_mount_matching_evidence_root() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        let custody_dir = tmp.path().join("custody");
        fs::create_dir_all(&evidence_root).unwrap();
        let mut runbook = UsbOfflineTriageRunbook::new(TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root: evidence_root.clone(),
            custody_dir,
            is_read_only_mount: true,
            elevated_privileges: false,
        });
        let mount_table = mount_table_for(&evidence_root, "ro,noatime,nodev,noexec,nosuid");

        let result = runbook.verify_mounts_with_mount_table(Some(&mount_table));

        assert!(result.success);
        assert_eq!(runbook.mount_verification.as_ref().unwrap().block_device, "/dev/test");
    }

    fn native_runbook() -> (tempfile::TempDir, UsbOfflineTriageRunbook) {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        fs::create_dir_all(&evidence_root).unwrap();
        let runbook = UsbOfflineTriageRunbook::new(TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root,
            custody_dir: tmp.path().join("custody"),
            is_read_only_mount: true,
            elevated_privileges: false,
        });
        (tmp, runbook)
    }

    fn native_mount(flags: &[&str], ro: bool) -> HostMount {
        HostMount::Native(Ok(MountVerification {
            block_device: "native-dev".to_string(),
            fs_type: "native-fs".to_string(),
            mount_flags: flags.iter().map(|f| (*f).to_string()).collect(),
            is_read_only_verified: ro,
        }))
    }

    #[test]
    fn usb_offline_triage_accepts_windows_read_only_volume_on_write_protected_disk() {
        let (_tmp, mut runbook) = native_runbook();
        let result = runbook.verify_mounts_observed(
            native_mount(&["ro", "disk-write-protected"], true),
            HostPlatform::Windows,
        );
        assert!(result.success, "{:?}", result.logs);
        assert!(result.logs.iter().any(|l| l.contains("no noexec/nosuid/nodev")));
    }

    #[test]
    fn usb_offline_triage_refuses_windows_volume_without_disk_write_protection() {
        let (_tmp, mut runbook) = native_runbook();
        let result = runbook.verify_mounts_observed(native_mount(&["ro"], true), HostPlatform::Windows);
        assert!(!result.success);
        assert!(result.logs.iter().any(|l| l.contains("disk-write-protected")));
    }

    #[test]
    fn usb_offline_triage_requires_all_five_flags_on_macos() {
        let (_tmp, mut runbook) = native_runbook();
        let partial = native_mount(&["ro", "noatime", "nodev", "noexec"], true);
        let result = runbook.verify_mounts_observed(partial, HostPlatform::MacOs);
        assert!(!result.success);
        assert!(result.logs.iter().any(|l| l.contains("nosuid")));

        let (_tmp2, mut runbook2) = native_runbook();
        let full = native_mount(&["ro", "noatime", "nodev", "noexec", "nosuid"], true);
        assert!(runbook2.verify_mounts_observed(full, HostPlatform::MacOs).success);
    }

    #[test]
    fn usb_offline_triage_fails_closed_when_native_probe_errors() {
        let (_tmp, mut runbook) = native_runbook();
        let failed = HostMount::Native(Err("volume probe unsupported: test".to_string()));
        let results = runbook.execute_all_observed(failed, HostPlatform::Other, None);
        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
        assert!(!runbook.mount_verification.as_ref().unwrap().is_read_only_verified);
    }

    #[test]
    fn linux_mount_table_unescapes_octal_spaces_and_prefers_later_stacked_mount() {
        assert_eq!(
            unescape_proc_mount_field(r"/mnt/ro\040disk\134part\011a\012b"),
            "/mnt/ro disk\\part\ta\nb"
        );
        let tmp = tempfile::tempdir().unwrap();
        let stacked_root = tmp.path().join("case evidence");
        let ro_root = tmp.path().join("ro disk");
        fs::create_dir_all(&stacked_root).unwrap();
        fs::create_dir_all(&ro_root).unwrap();

        let escape_proc = |p: &Path| {
            canonicalize_or_normalize(p)
                .to_string_lossy()
                .replace('\\', "\\134")
                .replace(' ', "\\040")
        };
        let stacked_esc = escape_proc(&stacked_root);
        let ro_esc = escape_proc(&ro_root);
        let raw = format!(
            "/dev/sda1 / ext4 rw,relatime 0 0\n\
             /dev/sdb1 {stacked_esc} ext4 ro,noatime,nodev,noexec,nosuid 0 0\n\
             /dev/sdc1 {stacked_esc} ext4 rw,relatime 0 0\n\
             /dev/sdd1 {ro_esc} ntfs3 ro,noatime,nodev,noexec,nosuid 0 0\n"
        );
        let stacked = probe_linux_mount_info_from_table(&stacked_root, &raw).expect("matched stacked mount");
        assert_eq!(stacked.block_device, "/dev/sdc1");
        assert!(
            !stacked.is_read_only_verified,
            "later rw stacked mount must override earlier ro mount"
        );

        let escaped = probe_linux_mount_info_from_table(&ro_root, &raw).expect("matched octal-escaped mount");
        assert_eq!(escaped.block_device, "/dev/sdd1");
        assert!(escaped.is_read_only_verified);
    }

    #[test]
    fn probe_evidence_root_readonly_helper_enforces_strict_platform_flags() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        fs::create_dir_all(&evidence_root).unwrap();

        // Live temp dir on any OS is writable -> fails closed.
        assert!(!probe_evidence_root_readonly(&evidence_root));

        // Linux mount table: requires all 5 strict flags.
        let strict_linux = mount_table_for(&evidence_root, "ro,noatime,nodev,noexec,nosuid");
        let loose_linux = mount_table_for(&evidence_root, "ro,noatime");
        assert!(is_observed_mount_strict(
            HostMount::LinuxTable(Some(strict_linux)),
            &evidence_root,
            HostPlatform::Linux,
        ));
        assert!(!is_observed_mount_strict(
            HostMount::LinuxTable(Some(loose_linux)),
            &evidence_root,
            HostPlatform::Linux,
        ));
        assert!(!is_observed_mount_strict(
            HostMount::LinuxTable(None),
            &evidence_root,
            HostPlatform::Linux,
        ));

        // Windows native probe: accepts ro + disk-write-protected, refuses ro alone or error.
        assert!(is_observed_mount_strict(
            native_mount(&["ro", "disk-write-protected"], true),
            &evidence_root,
            HostPlatform::Windows,
        ));
        assert!(!is_observed_mount_strict(
            native_mount(&["ro"], true),
            &evidence_root,
            HostPlatform::Windows,
        ));
        assert!(!is_observed_mount_strict(
            HostMount::Native(Err("probe failed".to_string())),
            &evidence_root,
            HostPlatform::Windows,
        ));
    }

    #[cfg(unix)]
    #[test]
    fn usb_triage_rejects_symlinked_evidence_and_custody_summary() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let evidence = tmp.path().join("evidence");
        let custody = tmp.path().join("custody");
        let host_secret = tmp.path().join("host_secret");
        fs::create_dir_all(evidence.join("Windows/System32/config")).unwrap();
        fs::create_dir_all(&custody).unwrap();
        fs::write(&host_secret, b"secret-host-data").unwrap();
        symlink(&host_secret, evidence.join("Windows/System32/config/SYSTEM")).unwrap();

        let mut rb = UsbOfflineTriageRunbook::new(TargetContext {
            active_profile: TargetProfile::UsbForensics,
            evidence_root: evidence,
            custody_dir: custody.clone(),
            is_read_only_mount: true,
            elevated_privileges: false,
        });
        let step2 = rb.parse_sys_hives();
        assert!(!step2.success);
        assert!(rb.detected_flags.contains(&EdgeCaseFlag::SystemHiveMissing));

        let summary_link = custody.join("usb_offline_triage_summary.json");
        symlink(&host_secret, &summary_link).unwrap();
        let step5 = rb.generate_manifest();
        assert!(!step5.success);
        assert_eq!(fs::read(&host_secret).unwrap(), b"secret-host-data");
    }
}
