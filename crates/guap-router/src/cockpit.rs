//! Flagship `SuiteWorkbenchHost` implementation bridging `SuiteCatalog`, `RunbookEngine`,
//! and `RouterEngine` into the unified 5-zone Win32 and Iced cockpits.

use std::sync::Arc;

use guap_catalog::{
    CatalogError, CatalogMode, KNOWN_SUITES, Mail2MailRuntimeStatus, SuiteCatalog, TargetProfile,
    probe_mail2mail_runtime,
};
use guap_export::ExportFormat;
use guap_runbooks::{CORE_RUNBOOKS, RunbookEngine};
use guap_table::{
    ApprovalCardViewModel, ApprovalStatus, DomainCategoryNode, DomainToolEntry, GuapQuery, RollbackContract,
    SuiteWorkbenchHost, TableProvider, TableSnapshot, TargetEnvironment, UiPolicyPosture,
};
use serde_json::Value;

use crate::{ApprovalCard, RouterEngine, RouterError};

/// Flagship `SuiteWorkbenchHost` backing `guap-win32` and `guap-iced`.
pub struct GuapFlagshipHost {
    catalog: Arc<SuiteCatalog>,
    runbooks: Arc<RunbookEngine>,
    router: Arc<RouterEngine>,
    providers: Vec<Arc<dyn TableProvider>>,
    mail2mail_status: Mail2MailRuntimeStatus,
}

impl GuapFlagshipHost {
    /// Constructs a new `GuapFlagshipHost` from the discovered catalog, runbooks, and router.
    pub fn new(catalog: Arc<SuiteCatalog>, runbooks: Arc<RunbookEngine>, router: Arc<RouterEngine>) -> Self {
        let offline = matches!(catalog.config().mode, CatalogMode::Offline);
        let mail2mail_status = probe_mail2mail_runtime(offline);

        let providers = SuiteCatalog::table_providers(Arc::clone(&catalog))
            .into_iter()
            .chain(RunbookEngine::table_providers(Arc::clone(&runbooks)))
            .chain(RouterEngine::table_providers(Arc::clone(&router)))
            .collect();

        Self {
            catalog,
            runbooks,
            router,
            providers,
            mail2mail_status,
        }
    }

    /// Returns the probed availability of the optional Python/`pywin32` `mail2mail` runtime.
    pub fn mail2mail_status(&self) -> &Mail2MailRuntimeStatus {
        &self.mail2mail_status
    }

    /// Returns the underlying `TableProvider` views.
    pub fn providers(&self) -> &[Arc<dyn TableProvider>] {
        &self.providers
    }

    /// Returns the underlying `SuiteCatalog`.
    pub fn catalog(&self) -> &Arc<SuiteCatalog> {
        &self.catalog
    }

    /// Returns the underlying `RouterEngine`.
    pub fn router(&self) -> &Arc<RouterEngine> {
        &self.router
    }

    fn card_to_view_model(&self, card: &ApprovalCard) -> ApprovalCardViewModel {
        let is_reversible = card
            .execution_result
            .as_ref()
            .and_then(|v| v.get("rollback_snapshot"))
            .or_else(|| card.dry_run_preview.get("rollback_snapshot"))
            .and_then(|s| s.get("restorable"))
            .and_then(Value::as_bool)
            == Some(true);

        let rollback = if is_reversible {
            RollbackContract::ReversibleSnapshot {
                snapshot_manifest_path: self
                    .router
                    .receipts_dir()
                    .join(format!("{}.custody.json", card.card_id))
                    .display()
                    .to_string(),
            }
        } else {
            RollbackContract::IrreversibleConfirmToken {
                required_token: "CONFIRM".to_string(),
            }
        };

        let mut validation_warnings = Vec::new();
        let status = match card.status.as_str() {
            "pending" => ApprovalStatus::Pending,
            "executed" => ApprovalStatus::Executed {
                custody_root_sha256: card.custody_merkle_sha256.clone().unwrap_or_default(),
                can_undo: is_reversible,
            },
            "rolled_back" => ApprovalStatus::RolledBack,
            "rejected" => ApprovalStatus::Rejected,
            "stale" => ApprovalStatus::Stale,
            "executing" => {
                validation_warnings.push(
                    "Approval card status is 'executing' (interrupted or in-flight execution); treating as stale—verify host state and stage a fresh card if needed.".to_string(),
                );
                ApprovalStatus::Stale
            }
            "rolling_back" => {
                validation_warnings.push(
                    "Approval card status is 'rolling_back' (interrupted or in-flight rollback); treating as stale—inspect rollback receipt before retrying.".to_string(),
                );
                ApprovalStatus::Stale
            }
            "failed" => {
                validation_warnings.push(
                    "Approval card status is 'failed' (execution failed); treating as stale—review execution error and stage a new card if needed.".to_string(),
                );
                ApprovalStatus::Stale
            }
            "rollback_failed" => {
                validation_warnings.push(
                    "Approval card status is 'rollback_failed' (compensating rollback failed); treating as stale—verify host state manually.".to_string(),
                );
                ApprovalStatus::Stale
            }
            other => {
                validation_warnings.push(format!(
                    "Unrecognized approval card status '{other}'; treating as stale (non-approvable)."
                ));
                ApprovalStatus::Stale
            }
        };

        ApprovalCardViewModel {
            card_id: card.card_id.clone(),
            suite: card.suite_id.clone(),
            tool_name: card.tool_id.clone(),
            cli_preview: format!("guap stage {} --args '{}'", card.tool_id, card.arguments),
            json_rpc_args: card.arguments.to_string(),
            dry_run_diff_summary: vec![card.dry_run_preview.to_string()],
            validation_warnings,
            rollback,
            status,
        }
    }
}

impl SuiteWorkbenchHost for GuapFlagshipHost {
    fn suite_id(&self) -> &'static str {
        "guap"
    }

    fn display_title(&self) -> &'static str {
        "GUAP — Flagship Offline AI & IT Appliance"
    }

    fn default_posture(&self) -> UiPolicyPosture {
        UiPolicyPosture::DryRunOnly
    }

    fn domain_tree(&self) -> Vec<DomainCategoryNode> {
        let runbook_entries = CORE_RUNBOOKS
            .iter()
            .map(|rb| DomainToolEntry {
                tool_id: format!("runbook:{}", rb.id),
                label: rb.title.to_string(),
                is_mutating: false,
                target_mode_label: "Dual".to_string(),
            })
            .collect();

        let control_entries = self
            .providers
            .iter()
            .map(|p| DomainToolEntry {
                tool_id: p.tool_id().to_string(),
                label: p.schema().title,
                is_mutating: !p.is_read_only(),
                target_mode_label: "Dual".to_string(),
            })
            .collect();

        let suite_entries = KNOWN_SUITES
            .iter()
            .map(|spec| {
                let mode_label = if spec.suite_id == "mail2mail" && !self.mail2mail_status.pywin32_available {
                    "Optional/Unavailable -> mail2rust".to_string()
                } else {
                    format!("{} tools", spec.expected_tools_hint)
                };
                DomainToolEntry {
                    tool_id: "catalog.suites".to_string(),
                    label: spec.suite_id.to_string(),
                    is_mutating: spec.supports_allow_mutating_flag,
                    target_mode_label: mode_label,
                }
            })
            .collect();

        vec![
            DomainCategoryNode {
                category_id: "runbooks".to_string(),
                label: "Runbooks (6)".to_string(),
                tools: runbook_entries,
            },
            DomainCategoryNode {
                category_id: "control_plane".to_string(),
                label: "Control Plane".to_string(),
                tools: control_entries,
            },
            DomainCategoryNode {
                category_id: "suites".to_string(),
                label: "Suites (10)".to_string(),
                tools: suite_entries,
            },
        ]
    }

    fn execute_readonly_table(
        &self,
        tool_id: &str,
        query: &GuapQuery,
        target: &TargetEnvironment,
    ) -> Result<TableSnapshot, String> {
        if let Some(rb_id) = tool_id.strip_prefix("runbook:") {
            if self.router.target_profile() == TargetProfile::UsbForensics {
                return Err(format!(
                    "-32003 SAFETY REFUSAL: runbook '{rb_id}' targets live host state and is disabled in UsbForensics mode."
                ));
            }
            let report = self
                .runbooks
                .execute(rb_id, None, ExportFormat::Markdown)
                .map_err(|e| e.to_string())?;
            let raw_table = report.to_table_data();
            let filtered = query.execute(&raw_table).map_err(|e| e.to_string())?;
            return Ok(TableSnapshot {
                tool_id: tool_id.to_string(),
                data: filtered,
                cli_preview: self.build_cli_preview(tool_id, query, target),
                custody_root_sha256: Some(report.custody.merkle_root_sha256),
            });
        }

        let provider = self
            .providers
            .iter()
            .find(|p| p.tool_id() == tool_id)
            .ok_or_else(|| format!("unknown flagship table tool '{tool_id}'"))?;
        let data = query.execute_provider(provider.as_ref()).map_err(|e| e.to_string())?;

        Ok(TableSnapshot {
            tool_id: tool_id.to_string(),
            data,
            cli_preview: self.build_cli_preview(tool_id, query, target),
            custody_root_sha256: None,
        })
    }

    fn build_cli_preview(&self, tool_id: &str, query: &GuapQuery, target: &TargetEnvironment) -> String {
        let mut cmd = if let Some(rb_id) = tool_id.strip_prefix("runbook:") {
            format!("guap runbook run {rb_id}")
        } else {
            format!("guap status --table {tool_id}")
        };
        if let Some(expr) = &query.filter_expr
            && !expr.trim().is_empty()
        {
            cmd.push_str(&format!(" --filter \"{}\"", escape_cli_arg(expr)));
        }
        if let TargetEnvironment::UsbForensics {
            evidence_root,
            custody_dir,
        } = target
        {
            cmd.push_str(&format!(
                " --profile usb-forensics --evidence-root \"{}\" --custody-dir \"{}\"",
                escape_cli_arg(evidence_root),
                escape_cli_arg(custody_dir),
            ));
        }
        cmd
    }

    fn parse_cli_into_state(&mut self, raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
        let trimmed = raw_cli.trim();
        if trimmed.is_empty() {
            return Err("empty CLI command".to_string());
        }
        let tokens = tokenize_cli(trimmed)?;
        let mut query = GuapQuery::new();
        let mut warnings = Vec::new();
        let mut explicit_table: Option<String> = None;
        let mut positional: Vec<String> = Vec::with_capacity(tokens.len());

        let mut idx = 0;
        while idx < tokens.len() {
            let tok = &tokens[idx];
            if tok == "--filter" {
                if let Some(expr) = tokens.get(idx + 1) {
                    query.filter_expr = Some(expr.clone());
                    idx += 2;
                    continue;
                }
            } else if let Some(expr) = tok.strip_prefix("--filter=") {
                query.filter_expr = Some(expr.to_string());
                idx += 1;
                continue;
            } else if tok == "--table" {
                if let Some(table_id) = tokens.get(idx + 1) {
                    if !table_id.is_empty() {
                        explicit_table = Some(table_id.clone());
                    }
                    idx += 2;
                    continue;
                }
            } else if let Some(table_id) = tok.strip_prefix("--table=") {
                if !table_id.is_empty() {
                    explicit_table = Some(table_id.to_string());
                }
                idx += 1;
                continue;
            } else if matches!(
                tok.as_str(),
                "--profile"
                    | "--evidence-root"
                    | "--custody-dir"
                    | "--workspace-root"
                    | "--state-dir"
                    | "--format"
                    | "--out-dir"
            ) {
                idx += if idx + 1 < tokens.len() { 2 } else { 1 };
                continue;
            } else if tok.starts_with("--") {
                idx += 1;
                continue;
            }
            positional.push(tok.clone());
            idx += 1;
        }

        let tool_id = if let Some(pos) = positional.iter().position(|t| t == "run")
            && let Some(rb_id) = positional.get(pos + 1)
            && !rb_id.is_empty()
        {
            format!("runbook:{rb_id}")
        } else if let Some(table_id) = explicit_table {
            table_id
        } else if let Some(rb_tok) = positional.iter().find(|t| {
            t.strip_prefix("runbook:")
                .is_some_and(|id| CORE_RUNBOOKS.iter().any(|rb| rb.id == id))
        }) {
            rb_tok.clone()
        } else if let Some(provider_id) = positional
            .iter()
            .find(|t| self.providers.iter().any(|p| p.tool_id() == t.as_str()))
        {
            provider_id.clone()
        } else if positional.iter().any(|t| t == "approvals") {
            "router.approvals".to_string()
        } else if positional.iter().any(|t| t == "jobs") {
            "router.jobs".to_string()
        } else if positional.iter().any(|t| t == "custody") {
            "router.custody".to_string()
        } else if positional.iter().any(|t| t == "tools") {
            "catalog.tools".to_string()
        } else if positional.iter().any(|t| t == "runbooks") {
            "runbooks.catalog".to_string()
        } else {
            if !positional.iter().any(|t| t == "status" || t == "suites") {
                warnings.push("Mapped command to default catalog.suites view".to_string());
            }
            "catalog.suites".to_string()
        };

        Ok((tool_id, query, warnings))
    }

    fn stage_mutating_action(&self, tool_id: &str, args_json: &str) -> Result<ApprovalCardViewModel, String> {
        let args: Value = if args_json.trim().is_empty() {
            Value::Object(Default::default())
        } else {
            serde_json::from_str(args_json).map_err(|e| format!("invalid args JSON: {e}"))?
        };
        let card = self
            .router
            .stage_fix(
                tool_id,
                &args,
                "Staged from GUAP Cockpit UI",
                "Restore previous state via CustodyManifest",
            )
            .map_err(|e| e.to_string())?;

        Ok(self.card_to_view_model(&card))
    }

    fn approve_mutating_card(&self, card_id: &str, actor: &str) -> Option<Result<ApprovalCardViewModel, String>> {
        match self.router.approve_card(card_id, actor) {
            Ok(card) => {
                if card.status == "failed" {
                    let err_msg = card
                        .execution_result
                        .as_ref()
                        .and_then(|v| v.get("error"))
                        .and_then(Value::as_str)
                        .unwrap_or("mutating action execution failed")
                        .to_string();
                    Some(Err(err_msg))
                } else {
                    Some(Ok(self.card_to_view_model(&card)))
                }
            }
            Err(RouterError::PolicyDenied(msg)) => Some(Err(format!("-32003 SAFETY REFUSAL: {msg}"))),
            Err(RouterError::Catalog(err @ (CatalogError::MutatingBlocked(_) | CatalogError::PolicyDenied(..)))) => {
                Some(Err(format!("-32003 SAFETY REFUSAL: {err}")))
            }
            Err(err) => Some(Err(err.to_string())),
        }
    }

    fn undo_executed_card(&self, card_id: &str, actor: &str) -> Option<Result<ApprovalCardViewModel, String>> {
        match self.router.rollback_card(card_id, actor, false) {
            Ok(card) => {
                if card.status == "rollback_failed" {
                    let err_msg = card
                        .execution_result
                        .as_ref()
                        .and_then(|v| v.get("rollback_error"))
                        .and_then(Value::as_str)
                        .unwrap_or("compensating rollback failed")
                        .to_string();
                    Some(Err(err_msg))
                } else {
                    Some(Ok(self.card_to_view_model(&card)))
                }
            }
            Err(RouterError::PolicyDenied(msg)) => Some(Err(format!("-32003 SAFETY REFUSAL: {msg}"))),
            Err(RouterError::Catalog(err @ (CatalogError::MutatingBlocked(_) | CatalogError::PolicyDenied(..)))) => {
                Some(Err(format!("-32003 SAFETY REFUSAL: {err}")))
            }
            Err(err) => Some(Err(err.to_string())),
        }
    }
}

fn escape_cli_arg(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

fn tokenize_cli(raw: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\' {
                    if let Some(&next) = chars.peek() {
                        if next == q || next == '\\' {
                            current.push(next);
                            chars.next();
                        } else {
                            current.push(c);
                        }
                    } else {
                        current.push(c);
                    }
                } else {
                    current.push(c);
                }
            }
            None => {
                if c.is_whitespace() {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                } else if c == '"' || c == '\'' {
                    quote = Some(c);
                    in_token = true;
                } else if c == '\\' {
                    in_token = true;
                    if let Some(&next) = chars.peek() {
                        if next.is_whitespace() || next == '"' || next == '\'' || next == '\\' {
                            current.push(next);
                            chars.next();
                        } else {
                            current.push(c);
                        }
                    } else {
                        current.push(c);
                    }
                } else {
                    current.push(c);
                    in_token = true;
                }
            }
        }
    }

    if quote.is_some() {
        return Err("unterminated quote in CLI command".to_string());
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use guap_catalog::CatalogConfig;
    use guap_table::{GuapShellMode, GuapShellState};

    use super::*;
    use crate::RouterConfig;

    #[test]
    fn flagship_host_executes_runbooks_and_control_plane_tables_offline() {
        let tmp = tempfile::tempdir().unwrap();
        let catalog = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));
        let router_cfg = RouterConfig {
            state_dir: tmp.path().to_path_buf(),
            ..RouterConfig::default()
        };
        let router = Arc::new(RouterEngine::new(router_cfg, Arc::clone(&catalog), Arc::clone(&runbooks)).unwrap());

        let host = GuapFlagshipHost::new(catalog, runbooks, router);
        assert_eq!(host.suite_id(), "guap");
        assert_eq!(host.mail2mail_status().fallback_suite, "mail2rust");
        assert!(!host.mail2mail_status().python_available);

        let tree = host.domain_tree();
        assert_eq!(tree.len(), 3);
        assert_eq!(tree[0].tools.len(), 6);

        let rb_snap = host
            .execute_readonly_table(
                "runbook:health_and_security_posture",
                &GuapQuery::new(),
                &TargetEnvironment::LiveHost,
            )
            .expect("runbook snapshot");
        assert!(!rb_snap.data.rows.is_empty());

        let suites_snap = host
            .execute_readonly_table("catalog.suites", &GuapQuery::new(), &TargetEnvironment::LiveHost)
            .expect("suites snapshot");
        assert_eq!(suites_snap.data.rows.len(), 10);

        let shell = GuapShellState::new(
            GuapShellMode::FlagshipAppliance,
            host.suite_id(),
            host.default_posture(),
        );
        assert!(shell.ai_drawer_open);
    }

    #[test]
    fn flagship_host_approves_and_undoes_executed_cards_from_rollback_snapshot_contract() {
        let tmp = tempfile::tempdir().unwrap();
        let catalog = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));
        let router_cfg = RouterConfig {
            state_dir: tmp.path().to_path_buf(),
            ..RouterConfig::default()
        };
        let router = Arc::new(RouterEngine::new(router_cfg, Arc::clone(&catalog), Arc::clone(&runbooks)).unwrap());
        let host = GuapFlagshipHost::new(catalog, runbooks, Arc::clone(&router));

        // 1. Reversible tool derives ReversibleSnapshot from preview rollback_snapshot, approves to Executed{can_undo:true}, and undoes to RolledBack
        let rev_staged = host
            .stage_mutating_action("sys2rust/hw_service_control", r#"{"target":"Fax"}"#)
            .expect("stage reversible action");
        assert!(matches!(rev_staged.status, ApprovalStatus::Pending));
        assert!(matches!(
            rev_staged.rollback,
            RollbackContract::ReversibleSnapshot { .. }
        ));

        let rev_executed = host
            .approve_mutating_card(&rev_staged.card_id, "cockpit-op")
            .expect("host handles approve")
            .expect("approve succeeds");
        assert!(matches!(
            rev_executed.status,
            ApprovalStatus::Executed {
                can_undo: true,
                ref custody_root_sha256,
            } if !custody_root_sha256.is_empty()
        ));

        let rev_undone = host
            .undo_executed_card(&rev_staged.card_id, "cockpit-op")
            .expect("host handles undo")
            .expect("undo succeeds");
        assert_eq!(rev_undone.status, ApprovalStatus::RolledBack);
        router.verify_custody_chain().unwrap();

        // 2. Irreversible tool derives IrreversibleConfirmToken from preview rollback_snapshot, approves to Executed{can_undo:false}, and rejects undo
        let irrev_staged = host
            .stage_mutating_action("net2rust/sockets.ports.close", r#"{"target":"127.0.0.1:8080"}"#)
            .expect("stage irreversible action");
        assert_eq!(
            irrev_staged.rollback,
            RollbackContract::IrreversibleConfirmToken {
                required_token: "CONFIRM".to_string()
            }
        );

        let irrev_executed = host
            .approve_mutating_card(&irrev_staged.card_id, "cockpit-op")
            .expect("host handles approve")
            .expect("approve succeeds");
        assert!(matches!(
            irrev_executed.status,
            ApprovalStatus::Executed { can_undo: false, .. }
        ));

        let undo_err = host
            .undo_executed_card(&irrev_staged.card_id, "cockpit-op")
            .expect("host handles undo")
            .expect_err("non-restorable card must refuse undo");
        assert!(undo_err.contains("non-restorable"));
    }

    #[test]
    fn card_to_view_model_maps_non_pending_inflight_failed_and_unknown_statuses_to_stale_with_warning() {
        let tmp = tempfile::tempdir().unwrap();
        let catalog = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));
        let router =
            Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), catalog, runbooks).unwrap());
        let host = GuapFlagshipHost::new(Arc::clone(router.catalog()), Arc::clone(router.runbooks()), router);

        let base_card = ApprovalCard {
            card_id: "card-status-test".to_string(),
            created_at: "2026-12-01T00:00:00Z".to_string(),
            status: "pending".to_string(),
            suite_id: "sys2rust".to_string(),
            tool_id: "sys2rust/hw_service_control".to_string(),
            rationale: "test".to_string(),
            rollback_hint: "restore".to_string(),
            arguments: serde_json::json!({ "target": "Fax" }),
            dry_run_preview: serde_json::json!({ "dry_run": true }),
            execution_result: None,
            custody_merkle_sha256: None,
            decided_at: None,
        };

        let pending_vm = host.card_to_view_model(&base_card);
        assert_eq!(pending_vm.status, ApprovalStatus::Pending);
        assert!(pending_vm.validation_warnings.is_empty());

        for non_pending in [
            "executing",
            "rolling_back",
            "failed",
            "rollback_failed",
            "corrupted_unknown",
        ] {
            let mut card = base_card.clone();
            card.status = non_pending.to_string();
            let vm = host.card_to_view_model(&card);
            assert_eq!(
                vm.status,
                ApprovalStatus::Stale,
                "status '{non_pending}' must map to Stale"
            );
            assert!(
                !vm.validation_warnings.is_empty() && vm.validation_warnings[0].contains(non_pending),
                "expected descriptive warning for '{non_pending}', got {:?}",
                vm.validation_warnings
            );
        }
    }

    #[test]
    fn parse_cli_into_state_handles_quoted_filters_and_preserves_valid_selections_without_table_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let catalog = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));
        let router =
            Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), catalog, runbooks).unwrap());
        let mut host = GuapFlagshipHost::new(Arc::clone(router.catalog()), Arc::clone(router.runbooks()), router);

        // 1. Double-quoted filter stays intact (spaces preserved, quotes stripped)
        let (tool, q, warnings) = host
            .parse_cli_into_state(r#"guap status --filter "pid > 1000""#)
            .unwrap();
        assert_eq!(tool, "catalog.suites");
        assert_eq!(q.filter_expr.as_deref(), Some("pid > 1000"));
        assert!(warnings.is_empty());

        // 2. Single-quoted and escaped-quote filters stay intact
        let (tool, q, _) = host
            .parse_cli_into_state(r#"guap status --filter 'name == "foo bar"'"#)
            .unwrap();
        assert_eq!(tool, "catalog.suites");
        assert_eq!(q.filter_expr.as_deref(), Some(r#"name == "foo bar""#));

        let (_, q, _) = host
            .parse_cli_into_state(r#"guap status --filter="msg == \"ok\"""#)
            .unwrap();
        assert_eq!(q.filter_expr.as_deref(), Some(r#"msg == "ok""#));

        let (_, q, _) = host
            .parse_cli_into_state(r#"guap status --filter 'it\'s > 0'"#)
            .unwrap();
        assert_eq!(q.filter_expr.as_deref(), Some("it's > 0"));

        // 3. Valid tool_id and runbook: selections are preserved when --table is omitted
        let (tool, q, warnings) = host
            .parse_cli_into_state(r#"router.approvals --filter "status == pending""#)
            .unwrap();
        assert_eq!(tool, "router.approvals");
        assert_eq!(q.filter_expr.as_deref(), Some("status == pending"));
        assert!(warnings.is_empty());

        let (tool, q, warnings) = host
            .parse_cli_into_state(r#"runbook:health_and_security_posture --filter "status == ok""#)
            .unwrap();
        assert_eq!(tool, "runbook:health_and_security_posture");
        assert_eq!(q.filter_expr.as_deref(), Some("status == ok"));
        assert!(warnings.is_empty());

        let (tool, q, warnings) = host
            .parse_cli_into_state(r#"guap runbook run network_and_lan_triage --filter "pid > 10""#)
            .unwrap();
        assert_eq!(tool, "runbook:network_and_lan_triage");
        assert_eq!(q.filter_expr.as_deref(), Some("pid > 10"));
        assert!(warnings.is_empty());

        // 4. Filter text containing a tool name must not hijack selection
        let (tool, q, warnings) = host
            .parse_cli_into_state(r#"guap status --filter "router.approvals""#)
            .unwrap();
        assert_eq!(tool, "catalog.suites");
        assert_eq!(q.filter_expr.as_deref(), Some("router.approvals"));
        assert!(warnings.is_empty());

        // 5. Unterminated quote returns a parse error
        assert!(
            host.parse_cli_into_state(r#"guap status --filter "pid > 1000"#)
                .is_err()
        );
    }

    #[test]
    fn build_cli_preview_escapes_backslashes_and_quotes_and_roundtrips_filter() {
        let tmp = tempfile::tempdir().unwrap();
        let catalog = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));
        let router =
            Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), catalog, runbooks).unwrap());
        let mut host = GuapFlagshipHost::new(Arc::clone(router.catalog()), Arc::clone(router.runbooks()), router);

        let filter = r#"path contains "C:\Evidence\CASE""#;
        let query = GuapQuery {
            filter_expr: Some(filter.to_string()),
            ..GuapQuery::new()
        };
        let target = TargetEnvironment::UsbForensics {
            evidence_root: r#"E:\Case "Alpha""#.to_string(),
            custody_dir: r#"F:\Custody\Out"#.to_string(),
        };
        let preview = host.build_cli_preview("catalog.suites", &query, &target);
        assert!(preview.contains(r#"--filter "path contains \"C:\\Evidence\\CASE\"""#));
        assert!(preview.contains(r#"--evidence-root "E:\\Case \"Alpha\"""#));
        assert!(preview.contains(r#"--custody-dir "F:\\Custody\\Out""#));

        let (_, parsed_query, _) = host.parse_cli_into_state(&preview).unwrap();
        assert_eq!(parsed_query.filter_expr.as_deref(), Some(filter));
    }
}
