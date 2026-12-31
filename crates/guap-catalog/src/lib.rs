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
    pub supports_rollback_dir: bool,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: false,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: true,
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
        supports_rollback_dir: true,
        expected_tools_hint: 8,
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
        probe_command_succeeds_with_timeout(&py_path, &["-c", "import win32com.client"], Duration::from_secs(5))
    } else {
        false
    };
    evaluate_mail2mail_runtime(true, pywin32_available)
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn probe_command_succeeds_with_timeout(program: &Path, args: &[&str], timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let prog = program.to_path_buf();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let child_res = Command::new(&prog)
            .args(&owned_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if let Err(mpsc::SendError(Ok(mut orphan))) = tx.send(child_res) {
            let _ = orphan.kill();
            let _ = orphan.wait();
        }
    });
    let remaining = deadline.saturating_duration_since(Instant::now());
    let Ok(Ok(mut child)) = rx.recv_timeout(remaining) else {
        return false;
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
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
    /// Optional root directory for per-suite persistent rollback snapshot storage
    /// (`--rollback-dir <root>/<suite_id>`, forwarded only on `ToolExecMode::ApprovedMutating`).
    pub rollback_dir: Option<PathBuf>,
    /// Protected evidence roots forwarded via `--protected-root <PATH>` to downstream suite MCP servers.
    pub protected_roots: Vec<PathBuf>,
}

impl Default for CatalogConfig {
    fn default() -> Self {
        Self {
            mode: CatalogMode::Live,
            workspace_root: detect_default_workspace_root(),
            call_timeout: Duration::from_secs(15),
            prefer_suite_offline_flag: false,
            prefer_release_binaries: cfg!(not(debug_assertions)),
            rollback_dir: None,
            protected_roots: Vec::new(),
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
            rollback_dir: None,
            protected_roots: Vec::new(),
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
    #[serde(default)]
    pub supports_rollback_dir: bool,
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

mod catalog_impl;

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

fn select_profile_binary(debug_bin: PathBuf, release_bin: PathBuf, prefer_release: bool) -> Option<PathBuf> {
    match (debug_bin.is_file(), release_bin.is_file()) {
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
    }
}

fn configured_build_target() -> Option<String> {
    env::var("GUAP_TARGET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env::var("CARGO_BUILD_TARGET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

fn locate_suite_mcp_binary(
    workspace_root: Option<&Path>,
    spec: &SuiteSpec,
    prefer_release: bool,
) -> Option<McpLaunchSpec> {
    let target_triple = configured_build_target();
    locate_suite_mcp_binary_with_target(workspace_root, spec, prefer_release, target_triple.as_deref())
}

fn locate_suite_mcp_binary_with_target(
    workspace_root: Option<&Path>,
    spec: &SuiteSpec,
    prefer_release: bool,
    target_triple: Option<&str>,
) -> Option<McpLaunchSpec> {
    let path_os = env::var_os("PATH");
    locate_suite_mcp_binary_with_options(workspace_root, spec, prefer_release, target_triple, path_os.as_deref())
}

fn locate_suite_mcp_binary_with_options(
    workspace_root: Option<&Path>,
    spec: &SuiteSpec,
    prefer_release: bool,
    target_triple: Option<&str>,
    path_os: Option<&std::ffi::OsStr>,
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
            let target_chosen = target_triple
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .and_then(|target| {
                    let target_dir = repo_path.join("target").join(target);
                    select_profile_binary(
                        target_dir.join("debug").join(&bin_file),
                        target_dir.join("release").join(&bin_file),
                        prefer_release,
                    )
                });
            let chosen = target_chosen.or_else(|| {
                select_profile_binary(
                    repo_path.join("target").join("debug").join(&bin_file),
                    repo_path.join("target").join("release").join(&bin_file),
                    prefer_release,
                )
            });
            if let Some(program) = chosen {
                return Some(McpLaunchSpec { program, prefix_args });
            }

            // Python fallback for `mail2mail` (`mail2mcp.py`, legacy `all2pst`)
            if let Some(py_script) = spec.python_script_fallback {
                let script_path = repo_path.join(py_script);
                if script_path.is_file()
                    && let Some(py_exe) = path_os.and_then(|p| {
                        find_in_path_os(p, if cfg!(windows) { "python.exe" } else { "python3" })
                            .or_else(|| find_in_path_os(p, "python"))
                    })
                {
                    return Some(McpLaunchSpec {
                        program: py_exe,
                        prefix_args: vec![script_path.display().to_string()],
                    });
                }
            }
        }

        // Explicit/discovered workspace_root must stay isolated and never fall back
        // to unrelated binaries on PATH (such as a shared CARGO_TARGET_DIR).
        return None;
    }

    // 3. Installed binary on PATH (only when no workspace_root is scoped)
    if let Some(path_bin) = path_os.and_then(|p| find_in_path_os(p, &bin_file)) {
        return Some(McpLaunchSpec {
            program: path_bin,
            prefix_args,
        });
    }

    None
}

fn find_on_path(file_name: &str) -> Option<PathBuf> {
    let path_os = env::var_os("PATH")?;
    find_in_path_os(&path_os, file_name)
}

fn find_in_path_os(path_os: &std::ffi::OsStr, file_name: &str) -> Option<PathBuf> {
    for dir in env::split_paths(path_os) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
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

#[cfg_attr(not(test), allow(dead_code))]
fn build_downstream_extra_flags(
    suite: &DiscoveredSuite,
    prefer_suite_offline_flag: bool,
    exec_mode: ToolExecMode,
) -> Vec<String> {
    build_downstream_extra_flags_with_rollback(suite, prefer_suite_offline_flag, exec_mode, None, &[])
}

fn build_downstream_extra_flags_with_rollback(
    suite: &DiscoveredSuite,
    prefer_suite_offline_flag: bool,
    exec_mode: ToolExecMode,
    rollback_root: Option<&Path>,
    protected_roots: &[PathBuf],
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
        for root in protected_roots {
            if !root.as_os_str().is_empty() {
                extra_flags.push("--protected-root".to_string());
                extra_flags.push(root.to_string_lossy().into_owned());
            }
        }
    }
    if exec_mode == ToolExecMode::ApprovedMutating
        && suite.supports_rollback_dir
        && let Some(root) = rollback_root
    {
        extra_flags.push("--rollback-dir".to_string());
        extra_flags.push(root.join(&suite.suite_id).to_string_lossy().into_owned());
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
            Err(StdioCallError::Timeout(
                u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            ))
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
mod tests;
