//! Flagship `SuiteWorkbenchHost` implementation bridging `SuiteCatalog`, `RunbookEngine`,
//! and `RouterEngine` into the unified 5-zone Win32 and Iced cockpits.

use std::sync::Arc;

use guap_catalog::{CatalogMode, KNOWN_SUITES, Mail2MailRuntimeStatus, SuiteCatalog, probe_mail2mail_runtime};
use guap_export::ExportFormat;
use guap_runbooks::{CORE_RUNBOOKS, RunbookEngine};
use guap_table::{
    ApprovalCardViewModel, ApprovalStatus, DomainCategoryNode, DomainToolEntry, GuapQuery, RollbackContract,
    SuiteWorkbenchHost, TableProvider, TableSnapshot, TargetEnvironment, UiPolicyPosture,
};
use serde_json::Value;

use crate::RouterEngine;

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
            cmd.push_str(&format!(" --filter \"{}\"", expr.replace('"', "\\\"")));
        }
        if let TargetEnvironment::UsbForensics {
            evidence_root,
            custody_dir,
        } = target
        {
            cmd.push_str(&format!(
                " --profile usb-forensics --evidence-root \"{evidence_root}\" --custody-dir \"{custody_dir}\""
            ));
        }
        cmd
    }

    fn parse_cli_into_state(&mut self, raw_cli: &str) -> Result<(String, GuapQuery, Vec<String>), String> {
        let trimmed = raw_cli.trim();
        if trimmed.is_empty() {
            return Err("empty CLI command".to_string());
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let mut query = GuapQuery::new();
        let mut warnings = Vec::new();

        if let Some(pos) = tokens.iter().position(|t| *t == "--filter")
            && let Some(expr) = tokens.get(pos + 1)
        {
            query.filter_expr = Some(expr.trim_matches('"').to_string());
        }

        let tool_id = if let Some(pos) = tokens.iter().position(|t| *t == "run")
            && let Some(rb_id) = tokens.get(pos + 1)
        {
            format!("runbook:{rb_id}")
        } else if let Some(pos) = tokens.iter().position(|t| *t == "--table")
            && let Some(table_id) = tokens.get(pos + 1)
        {
            (*table_id).to_string()
        } else if tokens.contains(&"approvals") {
            "router.approvals".to_string()
        } else if tokens.contains(&"tools") {
            "catalog.tools".to_string()
        } else {
            if !tokens.contains(&"status") && !tokens.contains(&"suites") {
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

        let lower = tool_id.to_ascii_lowercase();
        let rollback = if lower.contains("flash") || lower.contains("mirror") {
            RollbackContract::IrreversibleConfirmToken {
                required_token: "CONFIRM".to_string(),
            }
        } else {
            RollbackContract::ReversibleSnapshot {
                snapshot_manifest_path: format!("custody/{}.json", card.card_id),
            }
        };

        Ok(ApprovalCardViewModel {
            card_id: card.card_id,
            suite: card.suite_id,
            tool_name: card.tool_id,
            cli_preview: format!("guap stage {tool_id} --args '{args}'"),
            json_rpc_args: args.to_string(),
            dry_run_diff_summary: vec![card.dry_run_preview.to_string()],
            validation_warnings: Vec::new(),
            rollback,
            status: ApprovalStatus::Pending,
        })
    }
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
}
