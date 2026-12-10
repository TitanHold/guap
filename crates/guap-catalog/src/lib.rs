#![forbid(unsafe_code)]

//! Federated suite discovery, MCP tool schema indexing, `TableProvider` views,
//! and bounded-timeout JSON-RPC 2.0 `stdio` client for the 10 GUAP domain suites.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

const MAX_STDIO_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_STDERR_CAPTURE_BYTES: usize = 16 * 1024;
const CHILD_EOF_GRACE: Duration = Duration::from_millis(250);

use guap_mcp::MCP_PROTOCOL_VERSION;
use guap_table::{
    CellValue, ColumnDef, ColumnType, Row, SortDirection, TableData, TableError, TableProvider, TableQuery,
    TableSchema, apply_query,
};
pub use guap_table::{GuapToolTargetMetadata, OperatingSystem, TargetContext, TargetMode, TargetProfile};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

/// Canonical metadata for each of the 10 federated GUAP suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuiteSpec {
    pub suite_id: &'static str,
    pub repo_dir: &'static str,
    pub portal: &'static str,
    pub domain: &'static str,
    pub mcp_bin: &'static str,
    pub mcp_prefix_args: &'static [&'static str],
    pub python_script_fallback: Option<&'static str>,
    pub supports_allow_mutating_flag: bool,
    pub supports_offline_flag: bool,
    pub expected_tools_hint: usize,
}

pub const KNOWN_SUITES: &[SuiteSpec] = &[
    SuiteSpec {
        suite_id: "sys2rust",
        repo_dir: "sys2rust",
        portal: "sys2rust",
        domain: "system",
        mcp_bin: "sys2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: true,
        expected_tools_hint: 70,
    },
    SuiteSpec {
        suite_id: "net2rust",
        repo_dir: "net2rust",
        portal: "net2rust",
        domain: "network",
        mcp_bin: "net2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: true,
        expected_tools_hint: 68,
    },
    SuiteSpec {
        suite_id: "forensics2rust",
        repo_dir: "forensics2rust",
        portal: "forensics2rust",
        domain: "forensics",
        mcp_bin: "forensics2rust",
        mcp_prefix_args: &["mcp"],
        python_script_fallback: None,
        supports_allow_mutating_flag: false,
        supports_offline_flag: false,
        expected_tools_hint: 45,
    },
    SuiteSpec {
        suite_id: "winctl2rust",
        repo_dir: "winctl2rust",
        portal: "winctl2rust",
        domain: "desktop",
        mcp_bin: "winctl2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        expected_tools_hint: 40,
    },
    SuiteSpec {
        suite_id: "fs2rust",
        repo_dir: "fs2rust",
        portal: "fs2rust",
        domain: "storage",
        mcp_bin: "fs2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: true,
        expected_tools_hint: 32,
    },
    SuiteSpec {
        suite_id: "chrome2rust",
        repo_dir: "chrome2rust",
        portal: "chrome2rust",
        domain: "browser",
        mcp_bin: "chrome2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        expected_tools_hint: 29,
    },
    SuiteSpec {
        suite_id: "mail2rust",
        repo_dir: "mail2rust",
        portal: "mail2rust",
        domain: "mail",
        mcp_bin: "mail2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        expected_tools_hint: 15,
    },
    SuiteSpec {
        suite_id: "android2rust",
        repo_dir: "android2rust",
        portal: "android2rust",
        domain: "mobile",
        mcp_bin: "android2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        expected_tools_hint: 13,
    },
    SuiteSpec {
        suite_id: "robocopy2rust",
        repo_dir: "robocopy2rust",
        portal: "robocopy2rust",
        domain: "backup",
        mcp_bin: "robocopy2rust-mcp",
        mcp_prefix_args: &[],
        python_script_fallback: None,
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        expected_tools_hint: 9,
    },
    SuiteSpec {
        suite_id: "mail2mail",
        repo_dir: "mail2mail",
        portal: "mail2mail",
        domain: "mail",
        mcp_bin: "mail2mcp",
        mcp_prefix_args: &[],
        python_script_fallback: Some("mail2mcp.py"),
        supports_allow_mutating_flag: true,
        supports_offline_flag: false,
        expected_tools_hint: 5,
    },
];

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("suite '{0}' not found in GUAP catalog")]
    SuiteNotFound(String),

    #[error("tool '{0}' not found in GUAP catalog")]
    ToolNotFound(String),

    #[error("tool '{0}' is ambiguous across suites ({1}); qualify as '<suite>/<tool>'")]
    AmbiguousTool(String, String),

    #[error("suite '{0}' has no discovered MCP executable on this host")]
    SuiteBinaryUnavailable(String),

    #[error("safety refusal: tool '{0}' is mutating and cannot be invoked through read-only gateway")]
    MutatingBlocked(String),

    #[error("safety refusal for '{0}': {1}")]
    PolicyDenied(String, String),

    #[error("safety refusal: tool '{0}' is read-only and does not require staging a fix")]
    NotMutating(String),

    #[error("invalid arguments for '{0}': {1}")]
    InvalidArguments(String, String),

    #[error("downstream MCP timeout after {1}ms calling '{0}'")]
    Timeout(String, u64),

    #[error("downstream MCP execution failed for '{0}': {1}")]
    Execution(String, String),
}

/// Runtime availability status for the optional Python/`pywin32` `mail2mail` suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mail2MailRuntimeStatus {
    pub python_available: bool,
    pub pywin32_available: bool,
    pub status_label: String,
    pub fallback_suite: &'static str,
}

/// Evaluates `mail2mail` availability from probed interpreter/COM flags, degrading cleanly to `mail2rust`.
pub fn evaluate_mail2mail_runtime(python_available: bool, pywin32_available: bool) -> Mail2MailRuntimeStatus {
    let status_label = match (python_available, pywin32_available) {
        (true, true) => "available (Python + Outlook pywin32 COM ready)".to_string(),
        (true, false) => {
            "optional/unavailable (Python found without pywin32/Outlook COM — route .pst to mail2rust)".to_string()
        }
        (false, _) => "optional/unavailable (Python runtime absent — route .pst tasks to mail2rust)".to_string(),
    };
    Mail2MailRuntimeStatus {
        python_available,
        pywin32_available,
        status_label,
        fallback_suite: "mail2rust",
    }
}

/// Probes host availability for the optional Python/`pywin32` `mail2mail` suite without failing portable deployments.
pub fn probe_mail2mail_runtime(offline: bool) -> Mail2MailRuntimeStatus {
    if offline {
        return Mail2MailRuntimeStatus {
            python_available: false,
            pywin32_available: false,
            status_label: "optional/unavailable (offline mode — route .pst tasks to mail2rust)".to_string(),
            fallback_suite: "mail2rust",
        };
    }

    let python_bin = find_on_path("python3")
        .or_else(|| find_on_path("python"))
        .or_else(|| find_on_path("python.exe"));
    let Some(py_path) = python_bin else {
        return evaluate_mail2mail_runtime(false, false);
    };

    let pywin32_available = if cfg!(windows) {
        Command::new(&py_path)
            .args(["-c", "import win32com.client"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    } else {
        false
    };
    evaluate_mail2mail_runtime(true, pywin32_available)
}

/// Execution mode for catalog discovery and downstream calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CatalogMode {
    #[default]
    Live,
    Offline,
}

/// Configuration for `SuiteCatalog` discovery.
#[derive(Debug, Clone)]
pub struct CatalogConfig {
    pub mode: CatalogMode,
    /// Optional GUAP workspace or portable bundle root containing sibling suites.
    pub workspace_root: Option<PathBuf>,
    /// Per-call timeout for downstream `*-mcp` invocations.
    pub call_timeout: Duration,
    /// Pass `--offline` to downstream suites that support deterministic fixture mode.
    pub prefer_suite_offline_flag: bool,
    /// Prefer `target/release` suite MCP binaries over `target/debug` when both exist.
    pub prefer_release_binaries: bool,
}

impl Default for CatalogConfig {
    fn default() -> Self {
        Self {
            mode: CatalogMode::Live,
            workspace_root: detect_default_workspace_root(),
            call_timeout: Duration::from_secs(15),
            prefer_suite_offline_flag: false,
            prefer_release_binaries: cfg!(not(debug_assertions)),
        }
    }
}

impl CatalogConfig {
    pub fn offline() -> Self {
        Self {
            mode: CatalogMode::Offline,
            workspace_root: None,
            call_timeout: Duration::from_secs(5),
            prefer_suite_offline_flag: true,
            prefer_release_binaries: false,
        }
    }
}

/// How to launch a discovered suite's MCP stdio server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpLaunchSpec {
    pub program: PathBuf,
    pub prefix_args: Vec<String>,
}

impl McpLaunchSpec {
    pub fn display_command(&self) -> String {
        if self.prefix_args.is_empty() {
            self.program.display().to_string()
        } else {
            format!("{} {}", self.program.display(), self.prefix_args.join(" "))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiteAvailability {
    Ready,
    MetadataOnly,
    SyntheticOffline,
    Missing,
}

impl SuiteAvailability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::MetadataOnly => "metadata_only",
            Self::SyntheticOffline => "synthetic_offline",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredSuite {
    pub suite_id: String,
    pub portal: String,
    pub domain: String,
    pub version: String,
    pub description: String,
    pub availability: SuiteAvailability,
    pub launch: Option<McpLaunchSpec>,
    pub supports_allow_mutating_flag: bool,
    pub supports_offline_flag: bool,
    pub readonly_count: usize,
    pub mutating_count: usize,
}

impl DiscoveredSuite {
    pub fn total_tools(&self) -> usize {
        self.readonly_count + self.mutating_count
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexedTool {
    pub suite_id: String,
    pub portal: String,
    pub domain: String,
    pub tool_name: String,
    pub qualified_id: String,
    pub description: String,
    pub read_only: bool,
    pub destructive: bool,
    pub supports_dry_run_arg: bool,
    pub input_schema: Value,
    pub keywords: Vec<String>,
    #[serde(default)]
    pub target_metadata: GuapToolTargetMetadata,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolExecMode {
    ReadOnly,
    DryRunPreview,
    ApprovedMutating,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallOutcome {
    pub suite_id: String,
    pub tool_name: String,
    pub qualified_id: String,
    pub exec_mode: String,
    pub simulated: bool,
    pub payload: Value,
}

#[derive(Debug, Clone)]
pub struct SuiteCatalog {
    config: CatalogConfig,
    suites: Vec<DiscoveredSuite>,
    tools: Vec<IndexedTool>,
    by_qualified: BTreeMap<String, usize>,
    by_bare_name: BTreeMap<String, Vec<usize>>,
}

impl SuiteCatalog {
    pub fn discover(config: CatalogConfig) -> Self {
        match config.mode {
            CatalogMode::Offline => Self::build_offline(config),
            CatalogMode::Live => Self::build_live(config),
        }
    }

    pub fn config(&self) -> &CatalogConfig {
        &self.config
    }

    pub fn is_offline(&self) -> bool {
        self.config.mode == CatalogMode::Offline
    }

    pub fn suites(&self) -> &[DiscoveredSuite] {
        &self.suites
    }

    pub fn tools(&self) -> &[IndexedTool] {
        &self.tools
    }

    /// Returns all indexed tools permitted under the requested [`TargetProfile`].
    pub fn tools_for_profile(&self, profile: TargetProfile) -> Vec<&IndexedTool> {
        self.tools
            .iter()
            .filter(|tool| tool.target_metadata.is_available_in(profile))
            .collect()
    }

    pub fn total_readonly_tools(&self) -> usize {
        self.tools.iter().filter(|t| t.read_only).count()
    }

    pub fn total_mutating_tools(&self) -> usize {
        self.tools.iter().filter(|t| !t.read_only).count()
    }

    pub fn ready_suite_count(&self) -> usize {
        self.suites
            .iter()
            .filter(|s| {
                matches!(
                    s.availability,
                    SuiteAvailability::Ready | SuiteAvailability::SyntheticOffline
                )
            })
            .count()
    }

    pub fn get_suite(&self, suite_id: &str) -> Option<&DiscoveredSuite> {
        self.suites
            .iter()
            .find(|s| s.suite_id.eq_ignore_ascii_case(suite_id) || s.portal.eq_ignore_ascii_case(suite_id))
    }

    /// Resolve either `<suite>/<tool>` or an unambiguous `<tool>` name.
    pub fn resolve_tool(&self, tool_ref: &str) -> Result<&IndexedTool, CatalogError> {
        let trimmed = tool_ref.trim();
        if let Some((suite_part, tool_part)) = trimmed.split_once('/') {
            let key = format!("{}/{}", suite_part.to_ascii_lowercase(), tool_part);
            if let Some(&idx) = self.by_qualified.get(&key) {
                return Ok(&self.tools[idx]);
            }
            // Case-insensitive fallback
            if let Some(found) = self.tools.iter().find(|t| {
                (t.suite_id.eq_ignore_ascii_case(suite_part) || t.portal.eq_ignore_ascii_case(suite_part))
                    && t.tool_name.eq_ignore_ascii_case(tool_part)
            }) {
                return Ok(found);
            }
            return Err(CatalogError::ToolNotFound(trimmed.to_string()));
        }

        if let Some(indices) = self.by_bare_name.get(trimmed) {
            if indices.len() == 1 {
                return Ok(&self.tools[indices[0]]);
            }
            let suites: Vec<String> = indices
                .iter()
                .map(|&i| format!("{}/{}", self.tools[i].suite_id, self.tools[i].tool_name))
                .collect();
            return Err(CatalogError::AmbiguousTool(trimmed.to_string(), suites.join(", ")));
        }

        // Case-insensitive bare match
        let matches: Vec<&IndexedTool> = self
            .tools
            .iter()
            .filter(|t| t.tool_name.eq_ignore_ascii_case(trimmed))
            .collect();
        match matches.len() {
            0 => Err(CatalogError::ToolNotFound(trimmed.to_string())),
            1 => Ok(matches[0]),
            _ => {
                let suites: Vec<String> = matches.iter().map(|t| t.qualified_id.clone()).collect();
                Err(CatalogError::AmbiguousTool(trimmed.to_string(), suites.join(", ")))
            }
        }
    }

    /// Ranked lazy schema search capped at `1..=10` tools so agents never blow prompt context.
    pub fn search_tools(
        &self,
        query: &str,
        domain_filter: Option<&str>,
        suite_filter: Option<&str>,
        read_only_only: bool,
        max_results: usize,
    ) -> Vec<&IndexedTool> {
        self.search_tools_for_profile(query, domain_filter, suite_filter, read_only_only, None, max_results)
    }

    /// Ranked lazy schema search optionally filtered to tools available in `profile`.
    pub fn search_tools_for_profile(
        &self,
        query: &str,
        domain_filter: Option<&str>,
        suite_filter: Option<&str>,
        read_only_only: bool,
        profile: Option<TargetProfile>,
        max_results: usize,
    ) -> Vec<&IndexedTool> {
        let cap = max_results.clamp(1, 10);
        let q_lower = query.trim().to_ascii_lowercase();
        let tokens: Vec<&str> = q_lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-')
            .filter(|t| !t.is_empty())
            .collect();

        let mut scored: Vec<(i64, usize)> = Vec::new();
        for (idx, tool) in self.tools.iter().enumerate() {
            if read_only_only && !tool.read_only {
                continue;
            }
            if let Some(prof) = profile
                && !tool.target_metadata.is_available_in(prof)
            {
                continue;
            }
            if let Some(dom) = domain_filter
                && !dom.trim().is_empty()
                && !tool.domain.eq_ignore_ascii_case(dom.trim())
            {
                continue;
            }
            if let Some(sf) = suite_filter
                && !sf.trim().is_empty()
                && !tool.suite_id.eq_ignore_ascii_case(sf.trim())
                && !tool.portal.eq_ignore_ascii_case(sf.trim())
            {
                continue;
            }

            if tokens.is_empty() {
                scored.push((1, idx));
                continue;
            }

            let name_l = tool.tool_name.to_ascii_lowercase();
            let qual_l = tool.qualified_id.to_ascii_lowercase();
            let desc_l = tool.description.to_ascii_lowercase();
            let suite_l = tool.suite_id.to_ascii_lowercase();
            let dom_l = tool.domain.to_ascii_lowercase();

            let mut score = 0i64;
            if name_l == q_lower || qual_l == q_lower {
                score += 500;
            } else if name_l.starts_with(&q_lower) {
                score += 200;
            } else if name_l.contains(&q_lower) {
                score += 120;
            }

            for tok in &tokens {
                if name_l == *tok {
                    score += 150;
                } else if name_l.contains(tok) {
                    score += 60;
                }
                if suite_l == *tok || dom_l == *tok {
                    score += 45;
                }
                if tool.keywords.iter().any(|k| k == tok) {
                    score += 40;
                } else if tool.keywords.iter().any(|k| k.contains(tok)) {
                    score += 20;
                }
                if desc_l.contains(tok) {
                    score += 15;
                }
            }

            if score > 0 {
                scored.push((score, idx));
            }
        }

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        scored.into_iter().take(cap).map(|(_, idx)| &self.tools[idx]).collect()
    }

    /// Execute a downstream tool respecting `ToolExecMode` safety gates.
    pub fn call_tool(
        &self,
        tool_ref: &str,
        args: &Value,
        exec_mode: ToolExecMode,
    ) -> Result<ToolCallOutcome, CatalogError> {
        let tool = self.resolve_tool(tool_ref)?;
        match exec_mode {
            ToolExecMode::ReadOnly => {
                if !tool.read_only {
                    return Err(CatalogError::MutatingBlocked(tool.qualified_id.clone()));
                }
            }
            ToolExecMode::DryRunPreview | ToolExecMode::ApprovedMutating => {
                if tool.read_only {
                    return Err(CatalogError::NotMutating(tool.qualified_id.clone()));
                }
            }
        }

        let mut arg_obj: Map<String, Value> = match args {
            Value::Null => Map::new(),
            Value::Object(m) => m.clone(),
            _ => {
                return Err(CatalogError::InvalidArguments(
                    tool.qualified_id.clone(),
                    "arguments must be a JSON object".to_string(),
                ));
            }
        };

        if exec_mode == ToolExecMode::ReadOnly
            && let Some(write_arg) = conditional_write_arg_present(tool, &arg_obj)
        {
            return Err(CatalogError::PolicyDenied(
                tool.qualified_id.clone(),
                format!(
                    "SAFETY REFUSAL: conditional write argument '{write_arg}' writes to disk and is blocked under ReadOnlyOnly policy"
                ),
            ));
        }

        // Strip any caller-supplied confirmation flags on read-only or preview calls
        // before schema validation so dry-run previews never trip additionalProperties: false.
        if matches!(exec_mode, ToolExecMode::ReadOnly | ToolExecMode::DryRunPreview) {
            arg_obj.remove("confirm_destructive");
        }

        let suite = self
            .get_suite(&tool.suite_id)
            .ok_or_else(|| CatalogError::SuiteNotFound(tool.suite_id.clone()))?;

        // Enforce pre-execution JSON Schema validation ONLY on live Ready suites
        // BEFORE injecting bridge flags (`dry_run` / `confirm_destructive`) and BEFORE
        // the `!supports_dry_run_arg` preview synthesis so invalid arguments fail with
        // `-32602` without ever spawning a downstream child process.
        if self.config.mode != CatalogMode::Offline && suite.availability == SuiteAvailability::Ready {
            let validation_instance = Value::Object(arg_obj.clone());
            guap_mcp::validate_against_schema(&tool.input_schema, &validation_instance)
                .map_err(|e| CatalogError::InvalidArguments(tool.qualified_id.clone(), e.to_string()))?;
        }

        match exec_mode {
            ToolExecMode::ReadOnly => {}
            ToolExecMode::DryRunPreview => {
                arg_obj.insert("dry_run".to_string(), Value::Bool(true));
            }
            ToolExecMode::ApprovedMutating => {
                arg_obj.insert("dry_run".to_string(), Value::Bool(false));
                arg_obj.insert("confirm_destructive".to_string(), Value::Bool(true));
            }
        }

        let exec_mode_label = match exec_mode {
            ToolExecMode::ReadOnly => "read_only",
            ToolExecMode::DryRunPreview => "dry_run_preview",
            ToolExecMode::ApprovedMutating => "approved_mutating",
        }
        .to_string();

        if self.config.mode == CatalogMode::Offline {
            return Ok(ToolCallOutcome {
                suite_id: tool.suite_id.clone(),
                tool_name: tool.tool_name.clone(),
                qualified_id: tool.qualified_id.clone(),
                exec_mode: exec_mode_label,
                simulated: true,
                payload: build_synthetic_call_payload(tool, &Value::Object(arg_obj), exec_mode),
            });
        }

        // CRITICAL SAFETY INVARIANT:
        // If staging a mutating fix (`DryRunPreview`) on a standalone suite tool whose inputSchema
        // does NOT advertise a native `dry_run` boolean property, NEVER spawn the child binary during
        // preview; return a deterministic non-executing preview plan instead!
        if exec_mode == ToolExecMode::DryRunPreview && !tool.supports_dry_run_arg {
            return Ok(ToolCallOutcome {
                suite_id: tool.suite_id.clone(),
                tool_name: tool.tool_name.clone(),
                qualified_id: tool.qualified_id.clone(),
                exec_mode: exec_mode_label,
                simulated: true,
                payload: json!({
                    "dry_run": true,
                    "simulated_preview": true,
                    "reason": "Downstream tool schema does not advertise native dry_run boolean; synthesized non-executing preview plan.",
                    "target_tool": tool.qualified_id,
                    "planned_arguments": arg_obj,
                }),
            });
        }

        let launch = suite
            .launch
            .as_ref()
            .ok_or_else(|| CatalogError::SuiteBinaryUnavailable(suite.suite_id.clone()))?;

        let extra_flags = build_downstream_extra_flags(suite, self.config.prefer_suite_offline_flag, exec_mode);

        let payload_res = invoke_mcp_stdio_call(
            launch,
            &extra_flags,
            &tool.tool_name,
            &Value::Object(arg_obj.clone()),
            self.config.call_timeout,
        );

        let payload = match payload_res {
            Ok(val) => val,
            Err(StdioCallError::Other(msg))
                if exec_mode == ToolExecMode::DryRunPreview
                    && extra_flags.iter().any(|f| f == "--dry-run-only")
                    && is_unrecognized_dry_run_only_error(&msg) =>
            {
                // A suite binary that predates `--dry-run-only` must never be re-launched with
                // `--allow-mutating` just to produce a preview (C23). Return a non-executing plan.
                return Ok(ToolCallOutcome {
                    suite_id: tool.suite_id.clone(),
                    tool_name: tool.tool_name.clone(),
                    qualified_id: tool.qualified_id.clone(),
                    exec_mode: exec_mode_label,
                    simulated: true,
                    payload: json!({
                        "dry_run": true,
                        "simulated_preview": true,
                        "reason": "Suite binary does not support --dry-run-only; refusing to escalate a preview to --allow-mutating. Synthesized non-executing preview plan.",
                        "target_tool": tool.qualified_id,
                        "planned_arguments": arg_obj,
                    }),
                });
            }
            Err(err) => return Err(map_stdio_call_error(&tool.qualified_id, err)),
        };

        Ok(ToolCallOutcome {
            suite_id: tool.suite_id.clone(),
            tool_name: tool.tool_name.clone(),
            qualified_id: tool.qualified_id.clone(),
            exec_mode: exec_mode_label,
            simulated: false,
            payload,
        })
    }

    /// Invoke downstream JSON-RPC `"guap/rollback"` using a captured [`guap_mcp::RollbackSnapshot`].
    pub fn rollback_tool(
        &self,
        suite_id: &str,
        snapshot: &guap_mcp::RollbackSnapshot,
        exec_mode: ToolExecMode,
    ) -> Result<ToolCallOutcome, CatalogError> {
        let qualified_id = format!("{suite_id}/{}", snapshot.action);
        if exec_mode == ToolExecMode::ReadOnly {
            return Err(CatalogError::MutatingBlocked(qualified_id));
        }
        if !snapshot.restorable {
            return Err(CatalogError::InvalidArguments(
                qualified_id,
                format!("rollback snapshot '{}' is marked non-restorable", snapshot.snapshot_id),
            ));
        }

        let suite = self
            .get_suite(suite_id)
            .ok_or_else(|| CatalogError::SuiteNotFound(suite_id.to_string()))?;

        let exec_mode_label = match exec_mode {
            ToolExecMode::ReadOnly => unreachable!(),
            ToolExecMode::DryRunPreview => "dry_run_preview",
            ToolExecMode::ApprovedMutating => "approved_mutating",
        }
        .to_string();

        if self.config.mode == CatalogMode::Offline {
            let payload = match exec_mode {
                ToolExecMode::DryRunPreview => json!({
                    "dry_run": true,
                    "would_rollback": true,
                    "rolled_back": false,
                    "snapshot_id": snapshot.snapshot_id,
                    "action": snapshot.action,
                    "target": snapshot.target,
                    "restore_hint": snapshot.restore_hint,
                    "before_state": snapshot.before_state,
                }),
                ToolExecMode::ApprovedMutating => json!({
                    "dry_run": false,
                    "applied": true,
                    "rolled_back": true,
                    "snapshot_id": snapshot.snapshot_id,
                    "action": snapshot.action,
                    "target": snapshot.target,
                    "restore_hint": snapshot.restore_hint,
                    "restored_state": snapshot.before_state,
                }),
                ToolExecMode::ReadOnly => unreachable!(),
            };
            return Ok(ToolCallOutcome {
                suite_id: suite.suite_id.clone(),
                tool_name: snapshot.action.clone(),
                qualified_id,
                exec_mode: exec_mode_label,
                simulated: true,
                payload,
            });
        }

        let launch = suite
            .launch
            .as_ref()
            .ok_or_else(|| CatalogError::SuiteBinaryUnavailable(suite.suite_id.clone()))?;
        let extra_flags = build_downstream_extra_flags(suite, self.config.prefer_suite_offline_flag, exec_mode);
        let params = match exec_mode {
            ToolExecMode::DryRunPreview => json!({
                "snapshot": snapshot,
                "dry_run": true,
            }),
            ToolExecMode::ApprovedMutating => json!({
                "snapshot": snapshot,
                "dry_run": false,
                "confirm_destructive": true,
            }),
            ToolExecMode::ReadOnly => unreachable!(),
        };

        let payload_res =
            invoke_mcp_stdio_method(launch, &extra_flags, "guap/rollback", params, self.config.call_timeout);

        let payload = match payload_res {
            Ok(val) => val,
            Err(StdioCallError::Other(msg))
                if exec_mode == ToolExecMode::DryRunPreview
                    && extra_flags.iter().any(|f| f == "--dry-run-only")
                    && is_unrecognized_dry_run_only_error(&msg) =>
            {
                // Never escalate a rollback preview to `--allow-mutating` (C23).
                return Ok(ToolCallOutcome {
                    suite_id: suite.suite_id.clone(),
                    tool_name: snapshot.action.clone(),
                    qualified_id,
                    exec_mode: exec_mode_label,
                    simulated: true,
                    payload: json!({
                        "dry_run": true,
                        "simulated_preview": true,
                        "would_rollback": true,
                        "rolled_back": false,
                        "reason": "Suite binary does not support --dry-run-only; refusing to escalate a rollback preview to --allow-mutating.",
                        "snapshot_id": snapshot.snapshot_id,
                        "action": snapshot.action,
                        "target": snapshot.target,
                        "restore_hint": snapshot.restore_hint,
                        "before_state": snapshot.before_state,
                    }),
                });
            }
            Err(err) => return Err(map_stdio_call_error(&qualified_id, err)),
        };

        Ok(ToolCallOutcome {
            suite_id: suite.suite_id.clone(),
            tool_name: snapshot.action.clone(),
            qualified_id,
            exec_mode: exec_mode_label,
            simulated: false,
            payload,
        })
    }

    pub fn table_providers(catalog: Arc<Self>) -> Vec<Arc<dyn TableProvider>> {
        vec![
            Arc::new(SuitesTableProvider {
                catalog: Arc::clone(&catalog),
            }),
            Arc::new(ToolsTableProvider { catalog }),
        ]
    }

    fn finalize_indexes(mut suites: Vec<DiscoveredSuite>, tools: Vec<IndexedTool>, config: CatalogConfig) -> Self {
        let mut by_qualified = BTreeMap::new();
        let mut by_bare_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, tool) in tools.iter().enumerate() {
            by_qualified.insert(tool.qualified_id.to_ascii_lowercase(), idx);
            by_bare_name.entry(tool.tool_name.clone()).or_default().push(idx);
        }
        for suite in &mut suites {
            suite.readonly_count = tools
                .iter()
                .filter(|t| t.suite_id == suite.suite_id && t.read_only)
                .count();
            suite.mutating_count = tools
                .iter()
                .filter(|t| t.suite_id == suite.suite_id && !t.read_only)
                .count();
        }
        Self {
            config,
            suites,
            tools,
            by_qualified,
            by_bare_name,
        }
    }

    fn build_live(config: CatalogConfig) -> Self {
        let mut suites = Vec::with_capacity(KNOWN_SUITES.len());
        let mut all_tools = Vec::new();

        for spec in KNOWN_SUITES {
            let meta = read_suite_metadata(config.workspace_root.as_deref(), spec);
            let version = meta
                .as_ref()
                .and_then(|m| m.get("version").and_then(Value::as_str))
                .unwrap_or("0.1.0")
                .to_string();
            let description = meta
                .as_ref()
                .and_then(|m| m.get("description").and_then(Value::as_str))
                .unwrap_or(spec.domain)
                .to_string();

            let launch =
                locate_suite_mcp_binary(config.workspace_root.as_deref(), spec, config.prefer_release_binaries);
            let mut discovered_tools: Vec<IndexedTool> = Vec::new();
            let mut availability = SuiteAvailability::Missing;

            if let Some(ref launch_spec) = launch
                && let Ok(raw_tools) = probe_suite_tools(launch_spec)
            {
                for raw in raw_tools {
                    if let Some(indexed) = parse_raw_tool(spec, &raw) {
                        discovered_tools.push(indexed);
                    }
                }
                if let Some(ref meta_val) = meta {
                    enrich_probed_tools_with_metadata(spec, &mut discovered_tools, meta_val);
                }
                availability = SuiteAvailability::Ready;
            }

            if discovered_tools.is_empty()
                && let Some(ref meta_val) = meta
            {
                discovered_tools = parse_metadata_v2_tools(spec, meta_val);
                if availability == SuiteAvailability::Missing {
                    availability = SuiteAvailability::MetadataOnly;
                }
            }

            all_tools.extend(discovered_tools);
            suites.push(DiscoveredSuite {
                suite_id: spec.suite_id.to_string(),
                portal: spec.portal.to_string(),
                domain: spec.domain.to_string(),
                version,
                description,
                availability,
                launch,
                supports_allow_mutating_flag: spec.supports_allow_mutating_flag,
                supports_offline_flag: spec.supports_offline_flag,
                readonly_count: 0,
                mutating_count: 0,
            });
        }

        Self::finalize_indexes(suites, all_tools, config)
    }

    fn build_offline(config: CatalogConfig) -> Self {
        let mut suites = Vec::with_capacity(KNOWN_SUITES.len());
        let mut tools = Vec::new();

        for spec in KNOWN_SUITES {
            suites.push(DiscoveredSuite {
                suite_id: spec.suite_id.to_string(),
                portal: spec.portal.to_string(),
                domain: spec.domain.to_string(),
                version: if spec.suite_id == "mail2rust" {
                    "3.5.0".to_string()
                } else if spec.suite_id == "mail2mail" {
                    "2.3.0".to_string()
                } else if spec.suite_id == "chrome2rust" {
                    "0.2.2".to_string()
                } else {
                    "0.1.0".to_string()
                },
                description: format!("Synthetic offline fixture for {} ({})", spec.suite_id, spec.domain),
                availability: SuiteAvailability::SyntheticOffline,
                launch: None,
                supports_allow_mutating_flag: spec.supports_allow_mutating_flag,
                supports_offline_flag: spec.supports_offline_flag,
                readonly_count: 0,
                mutating_count: 0,
            });
            tools.extend(synthetic_tools_for_suite(spec));
        }

        Self::finalize_indexes(suites, tools, config)
    }
}

fn detect_default_workspace_root() -> Option<PathBuf> {
    if let Ok(explicit) = env::var("GUAP_WORKSPACE_ROOT") {
        let p = PathBuf::from(explicit);
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(exe_dir) = exe.parent()
            && exe_dir.join("guap-portable.marker").is_file()
        {
            return Some(exe_dir.to_path_buf());
        }
        for ancestor in exe.ancestors().skip(1) {
            if ancestor.join("guap-kit").is_dir() || ancestor.join("sys2rust").is_dir() {
                return Some(ancestor.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        for ancestor in cwd.ancestors() {
            if ancestor.join("guap-kit").is_dir() || ancestor.join("sys2rust").is_dir() {
                return Some(ancestor.to_path_buf());
            }
        }
    }
    None
}

fn exe_filename(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

fn file_mtime(path: &Path) -> SystemTime {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH)
}

fn repo_dir_candidates(spec: &SuiteSpec) -> Vec<&'static str> {
    if spec.suite_id == "mail2mail" {
        vec![spec.repo_dir, "all2pst"]
    } else {
        vec![spec.repo_dir]
    }
}

fn locate_portable_in_dir(
    base_dir: &Path,
    spec: &SuiteSpec,
    bin_file: &str,
    prefix_args: &[String],
) -> Option<McpLaunchSpec> {
    let mut bin_candidates = vec![
        base_dir.join(bin_file),
        base_dir.join("suites").join(spec.suite_id).join(bin_file),
    ];
    for dir_name in repo_dir_candidates(spec) {
        bin_candidates.push(base_dir.join("suites").join(dir_name).join(bin_file));
    }
    for candidate in bin_candidates {
        if candidate.is_file() {
            return Some(McpLaunchSpec {
                program: candidate,
                prefix_args: prefix_args.to_vec(),
            });
        }
    }

    if let Some(py_script) = spec.python_script_fallback {
        let mut script_candidates = vec![base_dir.join("suites").join(spec.suite_id).join(py_script)];
        for dir_name in repo_dir_candidates(spec) {
            script_candidates.push(base_dir.join("suites").join(dir_name).join(py_script));
        }
        for script_candidate in script_candidates {
            if script_candidate.is_file()
                && let Some(py_exe) = find_on_path(if cfg!(windows) { "python.exe" } else { "python3" })
                    .or_else(|| find_on_path("python"))
            {
                return Some(McpLaunchSpec {
                    program: py_exe,
                    prefix_args: vec![script_candidate.display().to_string()],
                });
            }
        }
    }

    None
}

fn locate_suite_mcp_binary(
    workspace_root: Option<&Path>,
    spec: &SuiteSpec,
    prefer_release: bool,
) -> Option<McpLaunchSpec> {
    let bin_file = exe_filename(spec.mcp_bin);
    let prefix_args: Vec<String> = spec.mcp_prefix_args.iter().map(|s| (*s).to_string()).collect();

    // 1. Portable sibling directory next to running `guap` binary
    if let Ok(current_exe) = env::current_exe()
        && let Some(exe_dir) = current_exe.parent()
    {
        if let Some(found) = locate_portable_in_dir(exe_dir, spec, &bin_file, &prefix_args) {
            return Some(found);
        }
        if exe_dir.join("guap-portable.marker").is_file() && workspace_root.map(|w| w == exe_dir).unwrap_or(true) {
            return None;
        }
    }

    // 2. Portable bundle layout under explicit workspace_root, or sibling dev workspace build outputs
    if let Some(root) = workspace_root {
        if root.join("guap-portable.marker").is_file() {
            return locate_portable_in_dir(root, spec, &bin_file, &prefix_args);
        }

        for dir_name in repo_dir_candidates(spec) {
            let repo_path = root.join(dir_name);
            let debug_bin = repo_path.join("target").join("debug").join(&bin_file);
            let release_bin = repo_path.join("target").join("release").join(&bin_file);
            let chosen = match (debug_bin.is_file(), release_bin.is_file()) {
                (true, true) => {
                    if prefer_release || file_mtime(&release_bin) > file_mtime(&debug_bin) {
                        Some(release_bin)
                    } else {
                        Some(debug_bin)
                    }
                }
                (true, false) => Some(debug_bin),
                (false, true) => Some(release_bin),
                (false, false) => None,
            };
            if let Some(program) = chosen {
                return Some(McpLaunchSpec { program, prefix_args });
            }

            // Python fallback for `mail2mail` (`mail2mcp.py`, legacy `all2pst`)
            if let Some(py_script) = spec.python_script_fallback {
                let script_path = repo_path.join(py_script);
                if script_path.is_file()
                    && let Some(py_exe) = find_on_path(if cfg!(windows) { "python.exe" } else { "python3" })
                        .or_else(|| find_on_path("python"))
                {
                    return Some(McpLaunchSpec {
                        program: py_exe,
                        prefix_args: vec![script_path.display().to_string()],
                    });
                }
            }
        }
    }

    // 3. Installed binary on PATH
    if let Some(path_bin) = find_on_path(&bin_file) {
        return Some(McpLaunchSpec {
            program: path_bin,
            prefix_args,
        });
    }

    None
}

fn find_on_path(file_name: &str) -> Option<PathBuf> {
    let path_os = env::var_os("PATH")?;
    for dir in env::split_paths(&path_os) {
        let candidate = dir.join(file_name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn read_suite_metadata(workspace_root: Option<&Path>, spec: &SuiteSpec) -> Option<Value> {
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("suites").join(spec.suite_id).join("metadata.json"));
    }
    if let Some(root) = workspace_root {
        candidates.push(root.join("suites").join(spec.suite_id).join("metadata.json"));
        for dir_name in repo_dir_candidates(spec) {
            candidates.push(root.join(dir_name).join("metadata.json"));
        }
    }
    for meta_path in candidates {
        if let Ok(raw) = fs::read_to_string(meta_path)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
        {
            return Some(val);
        }
    }
    None
}

fn probe_suite_tools(launch: &McpLaunchSpec) -> Result<Vec<Value>, String> {
    if let Ok(tools) = probe_suite_tools_cli(launch, Duration::from_millis(2500)) {
        return Ok(tools);
    }
    probe_suite_tools_stdio(launch, Duration::from_secs(4))
}

fn spawn_stderr_drain(stderr: Option<ChildStderr>) -> Option<thread::JoinHandle<String>> {
    let mut pipe = stderr?;
    Some(thread::spawn(move || {
        let mut captured = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if captured.len() < MAX_STDERR_CAPTURE_BYTES {
                        let avail = MAX_STDERR_CAPTURE_BYTES - captured.len();
                        captured.extend_from_slice(&chunk[..n.min(avail)]);
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&captured).trim().to_string()
    }))
}

fn collect_stderr_snippet(handle: Option<thread::JoinHandle<String>>) -> String {
    handle.and_then(|h| h.join().ok()).unwrap_or_default()
}

fn reap_child_gracefully(child: &mut Child, grace: Duration) {
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    total_read: &mut usize,
    max_total: usize,
) -> Result<bool, String> {
    line_buf.clear();
    loop {
        let avail = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("stdout read error: {e}")),
        };
        if avail.is_empty() {
            return Ok(!line_buf.is_empty());
        }
        let (consume, found_nl) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (avail.len(), false),
        };
        let next_total = total_read.saturating_add(consume);
        if next_total > max_total {
            return Err(format!("downstream MCP stdout exceeded {max_total} byte safety cap"));
        }
        line_buf.extend_from_slice(&avail[..consume]);
        *total_read = next_total;
        reader.consume(consume);
        if found_nl {
            return Ok(true);
        }
    }
}

fn is_unrecognized_dry_run_only_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("--dry-run-only")
        || lower.contains("unexpected argument")
        || lower.contains("unrecognized option")
        || lower.contains("unknown option")
}

fn probe_suite_tools_stdio(launch: &McpLaunchSpec, timeout: Duration) -> Result<Vec<Value>, String> {
    let mut cmd = Command::new(&launch.program);
    cmd.args(&launch.prefix_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn failed ({}): {e}", launch.display_command()))?;
    let mut stdin = child.stdin.take().ok_or_else(|| "missing child stdin".to_string())?;
    let stdout = child.stdout.take().ok_or_else(|| "missing child stdout".to_string())?;
    let stderr_handle = spawn_stderr_drain(child.stderr.take());

    // Start stdout reader BEFORE writing stdin so a fast/large reply cannot deadlock pipe buffers.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line_buf = Vec::new();
        let mut total_read = 0usize;
        loop {
            match read_bounded_line(&mut reader, &mut line_buf, &mut total_read, MAX_STDIO_OUTPUT_BYTES) {
                Ok(false) => break,
                Ok(true) => {
                    let line = String::from_utf8_lossy(&line_buf);
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                        && val.get("id") == Some(&json!(2))
                    {
                        let _ = tx.send(Ok(val));
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                    return;
                }
            }
        }
        let _ = tx.send(Err("EOF before tools/list response".to_string()));
    });

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "guap-catalog", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} });
    let lines = format!("{init_req}\n{notif}\n{list_req}\n");
    thread::spawn(move || {
        let _ = stdin.write_all(lines.as_bytes()).and_then(|_| stdin.flush());
        drop(stdin);
    });

    let res = rx.recv_timeout(timeout);
    match res {
        Ok(Ok(resp)) => {
            reap_child_gracefully(&mut child, CHILD_EOF_GRACE);
            let _ = collect_stderr_snippet(stderr_handle);
            resp.get("result")
                .and_then(|r| r.get("tools"))
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| "missing result.tools array in JSON-RPC response".to_string())
        }
        Ok(Err(e)) => {
            reap_child_gracefully(&mut child, CHILD_EOF_GRACE);
            let stderr_snip = collect_stderr_snippet(stderr_handle);
            if stderr_snip.is_empty() {
                Err(format!("tools/list failed on {}: {e}", launch.display_command()))
            } else {
                Err(format!(
                    "tools/list failed on {}: {e} (stderr: {stderr_snip})",
                    launch.display_command()
                ))
            }
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = collect_stderr_snippet(stderr_handle);
            Err(format!("timed out probing tools/list on {}", launch.display_command()))
        }
    }
}

fn probe_suite_tools_cli(launch: &McpLaunchSpec, timeout: Duration) -> Result<Vec<Value>, String> {
    let deadline = Instant::now() + timeout;
    let launch_clone = launch.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut cmd = Command::new(&launch_clone.program);
        cmd.args(&launch_clone.prefix_args)
            .arg("--tools")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child_res = cmd.spawn();
        if let Err(mpsc::SendError(Ok(mut orphan))) = tx.send(child_res) {
            // Receiver timed out before spawn completed; reap child immediately so it never leaks.
            let _ = orphan.kill();
            let _ = orphan.wait();
        }
    });

    let mut child = rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| format!("timed out spawning --tools on {}", launch.display_command()))?
        .map_err(|e| format!("failed spawning {}: {e}", launch.display_command()))?;

    let stderr_handle = spawn_stderr_drain(child.stderr.take());
    let (out_tx, out_rx) = mpsc::channel();
    let stdout = child.stdout.take().ok_or_else(|| "missing stdout".to_string())?;
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout.take((MAX_STDIO_OUTPUT_BYTES + 1) as u64);
        let read_res = limited.read_to_end(&mut buf);
        match read_res {
            Ok(_) if buf.len() > MAX_STDIO_OUTPUT_BYTES => {
                let _ = out_tx.send(Err(format!(
                    "--tools stdout exceeded {MAX_STDIO_OUTPUT_BYTES} byte safety cap"
                )));
            }
            Ok(_) => {
                let _ = out_tx.send(Ok(buf));
            }
            Err(e) => {
                let _ = out_tx.send(Err(format!("failed reading --tools stdout: {e}")));
            }
        }
    });

    let remaining = deadline.saturating_duration_since(Instant::now());
    let stdout_bytes = match out_rx.recv_timeout(remaining) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err_msg)) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = collect_stderr_snippet(stderr_handle);
            return Err(err_msg);
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = collect_stderr_snippet(stderr_handle);
            return Err(format!("timed out reading --tools on {}", launch.display_command()));
        }
    };

    let wait_deadline = deadline.max(Instant::now() + CHILD_EOF_GRACE);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= wait_deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = collect_stderr_snippet(stderr_handle);
                    return Err(format!(
                        "timed out waiting for --tools exit on {}",
                        launch.display_command()
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = collect_stderr_snippet(stderr_handle);
                return Err(e.to_string());
            }
        }
    };
    let _ = collect_stderr_snippet(stderr_handle);
    if !status.success() {
        return Err("non-zero exit from --tools".to_string());
    }

    let parsed: Value = serde_json::from_slice(&stdout_bytes)
        .map_err(|e| format!("invalid JSON from --tools on {}: {e}", launch.display_command()))?;

    if let Some(arr) = parsed.as_array() {
        return Ok(arr.clone());
    }
    if let Some(arr) = parsed.get("tools").and_then(Value::as_array) {
        return Ok(arr.clone());
    }
    Err("expected JSON array or { tools: [...] }".to_string())
}

fn build_downstream_extra_flags(
    suite: &DiscoveredSuite,
    prefer_suite_offline_flag: bool,
    exec_mode: ToolExecMode,
) -> Vec<String> {
    let mut extra_flags: Vec<String> = Vec::new();
    if prefer_suite_offline_flag && suite.supports_offline_flag {
        extra_flags.push("--offline".to_string());
    }
    if suite.supports_allow_mutating_flag {
        match exec_mode {
            ToolExecMode::ReadOnly => {}
            ToolExecMode::DryRunPreview => {
                // Least-privilege `--dry-run-only` (`PolicyMode::DryRunOnly`). If a legacy suite
                // binary rejects it, `call_tool` returns a non-executing preview instead.
                extra_flags.push("--dry-run-only".to_string());
            }
            ToolExecMode::ApprovedMutating => {
                extra_flags.push("--allow-mutating".to_string());
            }
        }
    }
    extra_flags
}

fn infer_read_only(spec: &SuiteSpec, tool_name: &str, raw: &Value) -> (bool, bool) {
    if let Some(ann) = raw.get("annotations").and_then(Value::as_object) {
        let ro = ann.get("readOnlyHint").and_then(Value::as_bool);
        let destr = ann.get("destructiveHint").and_then(Value::as_bool);
        if destr == Some(true) {
            return (false, true);
        }
        if let Some(r) = ro {
            return (r, destr.unwrap_or(!r));
        }
        if let Some(d) = destr {
            return (!d, d);
        }
    }
    if let Some(props) = raw
        .get("inputSchema")
        .and_then(|s| s.get("properties"))
        .and_then(Value::as_object)
        && props.contains_key("confirm_destructive")
    {
        return (false, true);
    }
    if spec.suite_id == "forensics2rust" {
        return (true, false);
    }

    let lower = tool_name.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let has_non_dry_run = tokens
        .iter()
        .enumerate()
        .any(|(i, &t)| t == "run" && !(i > 0 && tokens[i - 1] == "dry"));
    let mutating_verbs = [
        "convert",
        "split",
        "merge",
        "execute",
        "exec",
        "shell",
        "edit",
        "strip",
        "toggle",
        "kill",
        "terminate",
        "delete",
        "remove",
        "update",
        "changer",
        "set",
        "write",
        "extract",
        "wol",
        "wake",
        "restart",
        "stop",
        "start",
        "disable",
        "enable",
        "flush",
        "restore",
        "move",
        "save",
        "push",
        "pull",
        "install",
        "uninstall",
        "flash",
        "reboot",
        "sideload",
        "backup",
        "apply",
        "close",
        "add",
        "modify",
        "create",
        "schedule",
        "approve",
        "reject",
        "export",
        "copy",
        "clear",
        "purge",
        "wipe",
        "patch",
        "rename",
        "format",
        "carve",
        "reset",
        "revert",
        "rollback",
        "sync",
        "mirror",
        "revoke",
        "grant",
        "block",
        "quarantine",
        "clean",
        "prune",
        "repair",
        "fix",
        "remediate",
    ];
    let has_mutating_verb = has_non_dry_run
        || lower.contains("run_job")
        || mutating_verbs
            .iter()
            .any(|v| tokens.contains(v) || (v.len() >= 5 && lower.contains(v)));
    if has_mutating_verb {
        return (false, true);
    }

    let read_only_hints = [
        "sniff",
        "validate",
        "audit",
        "inspect",
        "list",
        "view",
        "status",
        "environment",
        "presets",
        "parse",
        "decode",
        "preview",
        "info",
        "classify",
        "analyze",
        "search",
        "find",
        "get",
        "show",
        "check",
    ];
    let is_dry_run_bigram = tokens.windows(2).any(|w| w == ["dry", "run"]);
    if is_dry_run_bigram || read_only_hints.iter().any(|h| tokens.contains(h)) {
        return (true, false);
    }

    // Fail closed: unknown unannotated tools must require approval rather than running in ReadOnly mode
    (false, true)
}

fn parse_suite_target_defaults(meta: &Value) -> GuapToolTargetMetadata {
    serde_json::from_value::<GuapToolTargetMetadata>(meta.clone()).unwrap_or_default()
}

fn parse_tool_target_metadata(
    item: &Value,
    suite_defaults: Option<&GuapToolTargetMetadata>,
    read_only: bool,
) -> GuapToolTargetMetadata {
    let target_mode = item
        .get("target_mode")
        .and_then(|v| serde_json::from_value::<TargetMode>(v.clone()).ok())
        .unwrap_or_else(|| suite_defaults.map(|d| d.target_mode).unwrap_or_default());

    let is_mutating = item.get("is_mutating").and_then(Value::as_bool).unwrap_or(!read_only);

    let offline_args = item
        .get("offline_args")
        .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
        .unwrap_or_else(|| {
            if target_mode == TargetMode::LiveHost {
                Vec::new()
            } else {
                suite_defaults.map(|d| d.offline_args.clone()).unwrap_or_default()
            }
        });

    let supported_os = item
        .get("supported_os")
        .and_then(|v| serde_json::from_value::<Vec<OperatingSystem>>(v.clone()).ok())
        .unwrap_or_else(|| suite_defaults.map(|d| d.supported_os.clone()).unwrap_or_default());

    let requires_elevation_live = item
        .get("requires_elevation_live")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| suite_defaults.map(|d| d.requires_elevation_live).unwrap_or(false));

    let unavailable_reason_offline = match item.get("unavailable_reason_offline") {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        Some(Value::Null) | Some(Value::String(_)) => None,
        _ if target_mode == TargetMode::LiveHost => suite_defaults.and_then(|d| d.unavailable_reason_offline.clone()),
        _ => None,
    };

    GuapToolTargetMetadata {
        target_mode,
        is_mutating,
        offline_args,
        supported_os,
        requires_elevation_live,
        unavailable_reason_offline,
    }
}

fn enrich_probed_tools_with_metadata(spec: &SuiteSpec, probed: &mut [IndexedTool], meta: &Value) {
    let suite_defaults = parse_suite_target_defaults(meta);
    let meta_tools = parse_metadata_v2_tools(spec, meta);
    let mut by_name: BTreeMap<String, GuapToolTargetMetadata> = BTreeMap::new();
    for entry in meta_tools {
        by_name.insert(entry.tool_name, entry.target_metadata);
    }
    for tool in probed {
        if let Some(meta_target) = by_name.get(&tool.tool_name) {
            let mut merged = meta_target.clone();
            merged.is_mutating = !tool.read_only;
            tool.target_metadata = merged;
        } else {
            let mut fallback = suite_defaults.clone();
            fallback.is_mutating = !tool.read_only;
            tool.target_metadata = fallback;
        }
    }
}

fn parse_raw_tool(spec: &SuiteSpec, raw: &Value) -> Option<IndexedTool> {
    let obj = raw.as_object()?;
    let tool_name = obj.get("name")?.as_str()?.trim().to_string();
    if tool_name.is_empty() {
        return None;
    }
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let input_schema = obj
        .get("inputSchema")
        .cloned()
        .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
    let supports_dry_run_arg = input_schema
        .get("properties")
        .and_then(Value::as_object)
        .and_then(|p| p.get("dry_run"))
        .and_then(Value::as_object)
        .is_some_and(|prop| prop.get("type").and_then(Value::as_str) == Some("boolean"));
    let (read_only, destructive) = infer_read_only(spec, &tool_name, raw);
    let keywords = extract_keywords(&tool_name, &description, spec.domain);
    let target_metadata = parse_tool_target_metadata(raw, None, read_only);

    Some(IndexedTool {
        suite_id: spec.suite_id.to_string(),
        portal: spec.portal.to_string(),
        domain: spec.domain.to_string(),
        qualified_id: format!("{}/{tool_name}", spec.suite_id),
        tool_name,
        description,
        read_only,
        destructive,
        supports_dry_run_arg,
        input_schema,
        keywords,
        target_metadata,
    })
}

fn parse_metadata_v2_tools(spec: &SuiteSpec, meta: &Value) -> Vec<IndexedTool> {
    let mut out = Vec::new();
    let suite_defaults = parse_suite_target_defaults(meta);
    let has_actions = meta
        .get("actions")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    if let Some(tools) = meta.get("tools").and_then(Value::as_array) {
        for item in tools {
            let Some(id) = item.get("id").or_else(|| item.get("name")).and_then(Value::as_str) else {
                continue;
            };
            let desc = item
                .get("summary")
                .or_else(|| item.get("description"))
                .or_else(|| item.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let read_only = item.get("readOnly").and_then(Value::as_bool).unwrap_or_else(|| {
                if let Some(mutating) = item.get("mutatingAction").and_then(Value::as_bool) {
                    !mutating
                } else if let Some(mutating) = item.get("is_mutating").and_then(Value::as_bool) {
                    !mutating
                } else if has_actions {
                    true
                } else {
                    infer_read_only(spec, id, item).0
                }
            });
            let keywords = extract_keywords(id, &desc, spec.domain);
            let target_metadata = parse_tool_target_metadata(item, Some(&suite_defaults), read_only);
            out.push(IndexedTool {
                suite_id: spec.suite_id.to_string(),
                portal: spec.portal.to_string(),
                domain: spec.domain.to_string(),
                qualified_id: format!("{}/{id}", spec.suite_id),
                tool_name: id.to_string(),
                description: desc,
                read_only,
                destructive: !read_only,
                supports_dry_run_arg: item.get("supportsDryRun").and_then(Value::as_bool).unwrap_or(false),
                input_schema: json!({ "type": "object", "properties": {} }),
                keywords,
                target_metadata,
            });
        }
    }
    if let Some(actions) = meta.get("actions").and_then(Value::as_array) {
        for item in actions {
            let Some(id) = item.get("id").or_else(|| item.get("name")).and_then(Value::as_str) else {
                continue;
            };
            let desc = item
                .get("summary")
                .or_else(|| item.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let supports_dry_run = item.get("supportsDryRun").and_then(Value::as_bool).unwrap_or(false);
            let mut props = Map::new();
            if supports_dry_run {
                props.insert("dry_run".to_string(), json!({ "type": "boolean", "default": false }));
            }
            props.insert(
                "confirm_destructive".to_string(),
                json!({ "type": "boolean", "default": false }),
            );
            let keywords = extract_keywords(id, &desc, spec.domain);
            let target_metadata = parse_tool_target_metadata(item, Some(&suite_defaults), false);
            out.push(IndexedTool {
                suite_id: spec.suite_id.to_string(),
                portal: spec.portal.to_string(),
                domain: spec.domain.to_string(),
                qualified_id: format!("{}/{id}", spec.suite_id),
                tool_name: id.to_string(),
                description: desc,
                read_only: false,
                destructive: true,
                supports_dry_run_arg: supports_dry_run,
                input_schema: json!({
                    "type": "object",
                    "properties": Value::Object(props),
                }),
                keywords,
                target_metadata,
            });
        }
    }
    out
}

fn extract_keywords(tool_name: &str, description: &str, domain: &str) -> Vec<String> {
    let mut kws = Vec::new();
    kws.push(domain.to_ascii_lowercase());
    for part in tool_name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.len() >= 2 {
            let p = part.to_ascii_lowercase();
            if !kws.contains(&p) {
                kws.push(p);
            }
        }
    }
    for word in description.split(|c: char| !c.is_ascii_alphanumeric()) {
        if word.len() >= 4 {
            let w = word.to_ascii_lowercase();
            if !kws.contains(&w) && kws.len() < 16 {
                kws.push(w);
            }
        }
    }
    kws
}

enum StdioCallError {
    Timeout(u64),
    JsonRpc { code: i64, message: String },
    Other(String),
}

fn conditional_write_arg_present(tool: &IndexedTool, arg_obj: &Map<String, Value>) -> Option<&'static str> {
    let keys: &[&'static str] = match (tool.suite_id.as_str(), tool.tool_name.as_str()) {
        ("chrome2rust", "chrome2rust_custody") => &["output_manifest"],
        ("chrome2rust", "chrome2rust_carve_images") | ("chrome2rust", "chrome2rust_carve_video") => &["extract_dir"],
        ("mail2rust", "mail2rust_audit") | ("mail2mail", "mail2mail_audit") => &["output_csv"],
        ("android2rust", "android2rust_mobile_file_search") => &["copy_out_dir", "export_path"],
        _ => return None,
    };
    keys.iter().copied().find(|&key| {
        arg_obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    })
}

fn map_stdio_call_error(qualified_id: &str, err: StdioCallError) -> CatalogError {
    match err {
        StdioCallError::Timeout(ms) => CatalogError::Timeout(qualified_id.to_string(), ms),
        StdioCallError::JsonRpc { code, message } => match code {
            -32003 => CatalogError::PolicyDenied(qualified_id.to_string(), message),
            -32602 => CatalogError::InvalidArguments(qualified_id.to_string(), message),
            -32601 => CatalogError::ToolNotFound(format!("{qualified_id}: {message}")),
            _ => CatalogError::Execution(qualified_id.to_string(), message),
        },
        StdioCallError::Other(msg) => CatalogError::Execution(qualified_id.to_string(), msg),
    }
}

fn invoke_mcp_stdio_call(
    launch: &McpLaunchSpec,
    extra_flags: &[String],
    tool_name: &str,
    arguments: &Value,
    timeout: Duration,
) -> Result<Value, StdioCallError> {
    invoke_mcp_stdio_method(
        launch,
        extra_flags,
        "tools/call",
        json!({
            "name": tool_name,
            "arguments": arguments
        }),
        timeout,
    )
}

fn invoke_mcp_stdio_method(
    launch: &McpLaunchSpec,
    extra_flags: &[String],
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value, StdioCallError> {
    let mut cmd = Command::new(&launch.program);
    cmd.args(&launch.prefix_args)
        .args(extra_flags)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| StdioCallError::Other(format!("spawn failed ({}): {e}", launch.display_command())))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| StdioCallError::Other("missing child stdin".to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| StdioCallError::Other("missing child stdout".to_string()))?;
    let stderr_handle = spawn_stderr_drain(child.stderr.take());

    // Start bounded stdout reader BEFORE writing stdin so large arguments or eager stdout replies
    // cannot deadlock OS pipe buffers.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line_buf = Vec::new();
        let mut total_read = 0usize;
        loop {
            match read_bounded_line(&mut reader, &mut line_buf, &mut total_read, MAX_STDIO_OUTPUT_BYTES) {
                Ok(false) => break,
                Ok(true) => {
                    let line = String::from_utf8_lossy(&line_buf);
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                        && val.get("id") == Some(&json!(2))
                    {
                        let _ = tx.send(Ok(val));
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e));
                    return;
                }
            }
        }
        let _ = tx.send(Err("EOF before receiving JSON-RPC response id=2".to_string()));
    });

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "guap-appliance", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let call_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": method,
        "params": params
    });

    let payload_lines = format!("{init_req}\n{notif}\n{call_req}\n");
    // Write stdin asynchronously and close it so single-session stdio servers exit cleanly
    // after replying to id=2, without blocking the caller if the child exits early or stalls.
    thread::spawn(move || {
        let _ = stdin.write_all(payload_lines.as_bytes()).and_then(|_| stdin.flush());
        drop(stdin);
    });

    match rx.recv_timeout(timeout) {
        Ok(Ok(resp)) => {
            reap_child_gracefully(&mut child, CHILD_EOF_GRACE);
            let _ = collect_stderr_snippet(stderr_handle);
            if let Some(err_obj) = resp.get("error") {
                let msg = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown JSON-RPC error")
                    .to_string();
                if let Some(code) = err_obj.get("code").and_then(Value::as_i64) {
                    return Err(StdioCallError::JsonRpc { code, message: msg });
                }
                return Err(StdioCallError::Other(msg));
            }
            let result = resp.get("result").cloned().unwrap_or(Value::Null);
            if result.get("isError").and_then(Value::as_bool) == Some(true) {
                let text = extract_mcp_text_content(&result).unwrap_or_else(|| result.to_string());
                return Err(StdioCallError::Other(text));
            }
            if let Some(structured) = result.get("structuredContent").filter(|v| !v.is_null()) {
                return Ok(structured.clone());
            }
            if let Some(text) = extract_mcp_text_content(&result)
                && let Ok(parsed_json) = serde_json::from_str::<Value>(&text)
            {
                return Ok(parsed_json);
            }
            Ok(result)
        }
        Ok(Err(msg)) => {
            reap_child_gracefully(&mut child, CHILD_EOF_GRACE);
            let stderr_snip = collect_stderr_snippet(stderr_handle);
            if stderr_snip.is_empty() {
                Err(StdioCallError::Other(msg))
            } else {
                Err(StdioCallError::Other(format!("{msg} (stderr: {stderr_snip})")))
            }
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = collect_stderr_snippet(stderr_handle);
            Err(StdioCallError::Timeout(timeout.as_millis() as u64))
        }
    }
}

fn extract_mcp_text_content(result: &Value) -> Option<String> {
    let arr = result.get("content")?.as_array()?;
    for item in arr {
        if item.get("type").and_then(Value::as_str) == Some("text")
            && let Some(text) = item.get("text").and_then(Value::as_str)
        {
            return Some(text.to_string());
        }
    }
    None
}

fn synthetic_tools_for_suite(spec: &SuiteSpec) -> Vec<IndexedTool> {
    let entries: &[(&str, &str, bool)] = match spec.suite_id {
        // Every name here must be a real tool in the suite's metadata.json. The
        // `synthetic_catalog_names_match_suite_metadata` test checks this.
        "sys2rust" => &[
            (
                "hw_services",
                "Inspect Windows services, startup mode, and binary paths",
                true,
            ),
            ("hw_drivers", "Enumerate loaded kernel and filesystem drivers", true),
            ("hw_tasks", "Inspect OS scheduled tasks and triggers", true),
            ("hw_battery", "Read battery health, wear level, and power state", true),
            (
                "shell_startup",
                "Audit Run keys, StartupApproved state, and Startup folders",
                true,
            ),
            (
                "proc_list",
                "Inspect running processes, CPU time, and working set memory",
                true,
            ),
            (
                "hw_service_control",
                "Start, stop, or change the start mode of a service",
                false,
            ),
        ],
        "net2rust" => &[
            ("sockets.ports", "List active TCP/UDP sockets and owning PIDs", true),
            (
                "sockets.proc-tcp",
                "Summarize TCP/UDP connection state per process",
                true,
            ),
            ("sockets.routes", "Inspect IPv4/IPv6 routing table and gateways", true),
            (
                "sockets.neighbors",
                "Inspect the IPv4 ARP and IPv6 neighbor cache",
                true,
            ),
            (
                "capture.dns",
                "Inspect recent DNS resolution latency and NXDOMAIN responses",
                true,
            ),
            ("lan.connect-log", "Log LAN device connect and disconnect events", true),
            (
                "sockets.ports.close",
                "Close an established TCP socket (requires confirmation)",
                false,
            ),
        ],
        "forensics2rust" => &[
            (
                "posture.defender_status",
                "Inspect Microsoft Defender status and preferences",
                true,
            ),
            (
                "posture.security_center",
                "Decode Security Center antivirus and firewall product state",
                true,
            ),
            (
                "evtx.uptime",
                "Analyze boot, shutdown, and unexpected restart events",
                true,
            ),
            (
                "evtx.legacy",
                "Query the Application, System, and Security event logs",
                true,
            ),
            ("crash.wer", "Parse Windows Error Reporting crash records", true),
            ("crash.bsod", "Analyze kernel crash minidumps", true),
            (
                "artifacts.prefetch",
                "Inspect recent application execution Prefetch timeline",
                true,
            ),
            ("artifacts.executed", "List evidence of executed programs", true),
        ],
        "fs2rust" => &[
            (
                "drive_letter_view",
                "Inspect mounted volumes, free capacity, and filesystems",
                true,
            ),
            (
                "disk_smart_view",
                "Read ATA/NVMe SMART temperature and health attributes",
                true,
            ),
            (
                "folders_report",
                "Summarize largest directories and storage growth",
                true,
            ),
            ("alternate_stream_view", "List NTFS alternate data streams", true),
            ("disk_counters_view", "Read per-disk I/O counters", true),
            ("app_read_write_counter", "Read per-application disk I/O counters", true),
            ("bulk_file_time_apply", "Batch-update file timestamps", false),
        ],
        "winctl2rust" => &[
            (
                "audio_view",
                "List CoreAudio playback/capture endpoints and mute state",
                true,
            ),
            ("desktop_hotkeys", "Audit registered global desktop hotkeys", true),
            ("cmd_atnow", "Schedule or manage local maintenance task entries", false),
        ],
        "chrome2rust" => &[
            (
                "chrome2rust_profiles",
                "Discover Chromium, Firefox, and Edge user profiles",
                true,
            ),
            ("chrome2rust_sniff", "Detect browser artifact formats", true),
            (
                "chrome2rust_cache_list",
                "List browser disk cache entries read-only",
                true,
            ),
        ],
        "mail2rust" => &[
            (
                "mail2rust_sniff",
                "Detect PST/OST/MBOX/EML archive format and health",
                true,
            ),
            (
                "mail2rust_validate_pst",
                "Validate MS-PST B-tree and block CRC integrity",
                true,
            ),
            (
                "mail2rust_convert",
                "Convert mailbox archive across PST/MBOX/EML",
                false,
            ),
        ],
        "android2rust" => &[
            (
                "android2rust_environment",
                "Verify local ADB/Fastboot binaries and connected devices",
                true,
            ),
            (
                "android2rust_dry_run",
                "Preview ADB/Fastboot command plan without execution",
                true,
            ),
            (
                "android2rust_presets",
                "List built-in ADB, Fastboot, and offline inspection presets",
                true,
            ),
        ],
        "robocopy2rust" => &[
            (
                "robocopy2rust_environment",
                "Detect the host OS and Robocopy availability",
                true,
            ),
            ("robocopy2rust_presets", "List built-in Robocopy presets", true),
            (
                "robocopy2rust_build_command",
                "Build and validate a Robocopy command line from a preset",
                true,
            ),
            (
                "robocopy2rust_run",
                "Execute Robocopy backup job with /L preview guardrail",
                false,
            ),
        ],
        "mail2mail" => &[
            (
                "mail2mail_info",
                "Check Python & Outlook MAPI availability for mailbox migration",
                true,
            ),
            (
                "mail2mail_sniff",
                "Classify mailbox archive format from header magic",
                true,
            ),
        ],
        _ => &[],
    };

    entries
        .iter()
        .map(|(name, desc, read_only)| {
            let target_mode = synthetic_target_mode(spec.suite_id, name, *read_only);
            let unavailable_reason_offline = if target_mode == TargetMode::LiveHost {
                Some(format!(
                    "Tool '{}/{name}' requires live host OS APIs and is unavailable in offline USB forensics mode.",
                    spec.suite_id
                ))
            } else {
                None
            };
            let offline_args = if target_mode == TargetMode::LiveHost {
                Vec::new()
            } else {
                vec!["--offline".to_string()]
            };
            IndexedTool {
                suite_id: spec.suite_id.to_string(),
                portal: spec.portal.to_string(),
                domain: spec.domain.to_string(),
                qualified_id: format!("{}/{name}", spec.suite_id),
                tool_name: (*name).to_string(),
                description: (*desc).to_string(),
                read_only: *read_only,
                destructive: !*read_only,
                supports_dry_run_arg: !*read_only,
                input_schema: if *read_only {
                    json!({
                        "type": "object",
                        "properties": {
                            "filter": { "type": "string" },
                            "limit": { "type": "integer", "minimum": 1 }
                        }
                    })
                } else {
                    json!({
                        "type": "object",
                        "properties": {
                            "target": { "type": "string" },
                            "dry_run": { "type": "boolean", "default": false },
                            "confirm_destructive": { "type": "boolean", "default": false }
                        }
                    })
                },
                keywords: extract_keywords(name, desc, spec.domain),
                target_metadata: GuapToolTargetMetadata {
                    target_mode,
                    is_mutating: !*read_only,
                    offline_args,
                    supported_os: vec![OperatingSystem::Windows, OperatingSystem::Linux],
                    requires_elevation_live: !*read_only,
                    unavailable_reason_offline,
                },
            }
        })
        .collect()
}

fn synthetic_target_mode(suite_id: &str, tool_name: &str, read_only: bool) -> TargetMode {
    if !read_only {
        return TargetMode::LiveHost;
    }
    // Mirrors `target_mode` in each suite's metadata.json for read-only tools.
    match (suite_id, tool_name) {
        ("forensics2rust", _) => TargetMode::Dual,
        ("fs2rust", "disk_smart_view" | "folders_report" | "alternate_stream_view") => TargetMode::Dual,
        ("chrome2rust", _) => TargetMode::Dual,
        ("mail2rust", _) => TargetMode::Dual,
        ("sys2rust", "hw_tasks") => TargetMode::Dual,
        ("net2rust", "capture.dns") => TargetMode::Dual,
        ("winctl2rust", "desktop_hotkeys") => TargetMode::Dual,
        ("android2rust", "android2rust_dry_run" | "android2rust_presets") => TargetMode::Dual,
        ("robocopy2rust", "robocopy2rust_presets" | "robocopy2rust_build_command") => TargetMode::Dual,
        ("mail2mail", "mail2mail_sniff") => TargetMode::Dual,
        _ => TargetMode::LiveHost,
    }
}

fn build_synthetic_rollback_snapshot(tool: &IndexedTool, args: &Value) -> guap_mcp::RollbackSnapshot {
    let target = args
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&tool.tool_name);
    let lower = tool.tool_name.to_ascii_lowercase();
    let irreversible = matches!(tool.tool_name.as_str(), "sockets.ports.close" | "robocopy2rust_run")
        || lower.contains("flash")
        || lower.contains("mirror");
    let before_state = json!({
        "target": target,
        "synthetic_baseline": true,
        "previous_arguments": args,
    });
    if irreversible {
        guap_mcp::RollbackSnapshot::non_restorable(
            &tool.tool_name,
            target,
            before_state,
            format!(
                "Action '{}' is irreversible in synthetic offline mode",
                tool.qualified_id
            ),
        )
    } else {
        guap_mcp::RollbackSnapshot::new(
            &tool.tool_name,
            target,
            before_state,
            format!(
                "Restore '{}' pre-execution baseline via guap/rollback",
                tool.qualified_id
            ),
            true,
        )
    }
}

fn build_synthetic_call_payload(tool: &IndexedTool, args: &Value, exec_mode: ToolExecMode) -> Value {
    match exec_mode {
        ToolExecMode::ReadOnly => json!({
            "tool_id": tool.tool_name,
            "suite_id": tool.suite_id,
            "title": format!("{} ({})", tool.tool_name, tool.suite_id),
            "total_rows": 2,
            "returned_rows": 2,
            "rows": [
                {
                    "row_id": 1,
                    "item": format!("{}:primary", tool.tool_name),
                    "status": "healthy",
                    "severity": "info",
                    "detail": format!("Synthetic offline sample row 1 for {}", tool.qualified_id)
                },
                {
                    "row_id": 2,
                    "item": format!("{}:secondary", tool.tool_name),
                    "status": "warning",
                    "severity": "low",
                    "detail": format!("Synthetic offline sample row 2 for {}", tool.qualified_id)
                }
            ]
        }),
        ToolExecMode::DryRunPreview => {
            let snapshot = build_synthetic_rollback_snapshot(tool, args);
            json!({
                "dry_run": true,
                "would_apply": true,
                "target_tool": tool.qualified_id,
                "preview_summary": format!("Dry-run preview succeeded for {} with zero system changes", tool.qualified_id),
                "arguments": args,
                "rollback_snapshot": snapshot,
            })
        }
        ToolExecMode::ApprovedMutating => {
            let snapshot = build_synthetic_rollback_snapshot(tool, args);
            json!({
                "dry_run": false,
                "applied": true,
                "target_tool": tool.qualified_id,
                "execution_summary": format!("Approved action {} applied cleanly in synthetic offline mode", tool.qualified_id),
                "arguments": args,
                "rollback_snapshot": snapshot,
            })
        }
    }
}

struct SuitesTableProvider {
    catalog: Arc<SuiteCatalog>,
}

impl TableProvider for SuitesTableProvider {
    fn tool_id(&self) -> &'static str {
        "catalog.suites"
    }

    fn description(&self) -> &'static str {
        "Discovered GUAP domain suites, versions, availability status, and MCP tool counts"
    }

    fn schema(&self) -> TableSchema {
        TableSchema::new(
            "catalog.suites",
            "Discovered GUAP Suites",
            vec![
                ColumnDef::new("suite_id", "Suite", ColumnType::Text).with_width_hint(140),
                ColumnDef::new("domain", "Domain", ColumnType::Text).with_width_hint(110),
                ColumnDef::new("version", "Version", ColumnType::Text).with_width_hint(90),
                ColumnDef::new("status", "Status", ColumnType::Text).with_width_hint(130),
                ColumnDef::new("total_tools", "Total Tools", ColumnType::Uint).with_width_hint(100),
                ColumnDef::new("readonly_tools", "Read-Only", ColumnType::Uint).with_width_hint(100),
                ColumnDef::new("mutating_tools", "Mutating", ColumnType::Uint).with_width_hint(100),
                ColumnDef::new("binary", "MCP Launch Target", ColumnType::Text).with_width_hint(320),
            ],
        )
        .with_default_sort(4, SortDirection::Desc)
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        let schema = self.schema();
        let rows: Vec<Row> = self
            .catalog
            .suites()
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let cmd = s
                    .launch
                    .as_ref()
                    .map(McpLaunchSpec::display_command)
                    .unwrap_or_else(|| "(offline / not built)".to_string());
                Row::new(
                    (i + 1) as u64,
                    vec![
                        CellValue::Text(s.suite_id.clone()),
                        CellValue::Text(s.domain.clone()),
                        CellValue::Text(s.version.clone()),
                        CellValue::Text(s.availability.as_str().to_string()),
                        CellValue::Uint(s.total_tools() as u64),
                        CellValue::Uint(s.readonly_count as u64),
                        CellValue::Uint(s.mutating_count as u64),
                        CellValue::Text(cmd),
                    ],
                )
                .with_detail_json(serde_json::to_value(s).unwrap_or(Value::Null))
            })
            .collect();
        apply_query(&schema, &rows, req)
    }
}

struct ToolsTableProvider {
    catalog: Arc<SuiteCatalog>,
}

impl TableProvider for ToolsTableProvider {
    fn tool_id(&self) -> &'static str {
        "catalog.tools"
    }

    fn description(&self) -> &'static str {
        "Indexed MCP tools across all 10 federated GUAP suites with safety classification and JSON schemas"
    }

    fn schema(&self) -> TableSchema {
        TableSchema::new(
            "catalog.tools",
            "Federated GUAP Tool Index",
            vec![
                ColumnDef::new("qualified_id", "Qualified ID", ColumnType::Text).with_width_hint(220),
                ColumnDef::new("suite_id", "Suite", ColumnType::Text).with_width_hint(120),
                ColumnDef::new("domain", "Domain", ColumnType::Text).with_width_hint(100),
                ColumnDef::new("access", "Access Tier", ColumnType::Text).with_width_hint(120),
                ColumnDef::new("dry_run", "Dry-Run Arg", ColumnType::Bool).with_width_hint(95),
                ColumnDef::new("description", "Description", ColumnType::Text).with_width_hint(420),
            ],
        )
        .with_default_sort(0, SortDirection::Asc)
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        let schema = self.schema();
        let rows: Vec<Row> = self
            .catalog
            .tools()
            .iter()
            .enumerate()
            .map(|(i, t)| {
                let access = if t.read_only { "read_only" } else { "approval_required" };
                Row::new(
                    (i + 1) as u64,
                    vec![
                        CellValue::Text(t.qualified_id.clone()),
                        CellValue::Text(t.suite_id.clone()),
                        CellValue::Text(t.domain.clone()),
                        CellValue::Text(access.to_string()),
                        CellValue::Bool(t.supports_dry_run_arg),
                        CellValue::Text(t.description.clone()),
                    ],
                )
                .with_detail_json(serde_json::to_value(t).unwrap_or(Value::Null))
            })
            .collect();
        apply_query(&schema, &rows, req)
    }
}

#[cfg(test)]
mod tests {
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
                let res = invoke_mcp_stdio_call(&launch, &[], "demo", &json!({}), Duration::from_secs(5))
                    .unwrap_or_else(|e| match e {
                        StdioCallError::Timeout(ms) => panic!("deadlocked on stderr after {ms}ms"),
                        StdioCallError::JsonRpc { code, message } => {
                            panic!("unexpected JSON-RPC error {code}: {message}")
                        }
                        StdioCallError::Other(m) => panic!("unexpected error: {m}"),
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

        let snap_for =
            |target: &str| guap_mcp::RollbackSnapshot::new("mock_action", target, json!({}), "restore", true);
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
}
