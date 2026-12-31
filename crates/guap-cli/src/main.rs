#![forbid(unsafe_code)]

mod bundle;

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use guap_catalog::{CatalogConfig, CatalogMode, SuiteCatalog, TargetContext, TargetProfile};
use guap_export::custody::{
    CustodyLeaf, CustodyManifest, hash_file_streaming, sha256_hex, sha512_hex, try_build_custody_manifest,
    verify_custody_manifest_strict,
};
use guap_export::{ExportFormat, ExportOptions, export_table};
use guap_llm::{DEFAULT_LLAMA_ENDPOINT, LlmClientConfig, LocalAdminAgent, probe_local_llama_server};
use guap_router::{JobProfileStep, RouterConfig, RouterEngine};
use guap_runbooks::{CORE_RUNBOOKS, RunbookEngine, USB_OFFLINE_TRIAGE_RUNBOOK_ID, probe_evidence_root_readonly};
use guap_table::{CellValue, Row, TableData, TableQuery};
use serde_json::{Value, json};
use tracing_subscriber::EnvFilter;

const MAX_CUSTODY_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static MANIFEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Operational execution profile selected via `--profile`.
#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CliProfile {
    #[default]
    LiveHost,
    UsbForensics,
}

impl From<CliProfile> for TargetProfile {
    fn from(profile: CliProfile) -> Self {
        match profile {
            CliProfile::LiveHost => Self::LiveHost,
            CliProfile::UsbForensics => Self::UsbForensics,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "guap",
    version,
    about = "GUAP — Generalized Utility & Administration Platform (Single-Machine Offline AI + IT Appliance)"
)]
pub struct Cli {
    /// Run against deterministic synthetic offline fixtures (zero child process spawning)
    #[arg(long, global = true)]
    pub offline: bool,

    /// Operational execution profile (`live-host` or `usb-forensics`)
    #[arg(long, global = true, value_enum, default_value_t = CliProfile::LiveHost)]
    pub profile: CliProfile,

    /// Read-only evidence source root directory (required for write-separation checks in DFIR workflows)
    #[arg(long, global = true, value_name = "PATH")]
    pub evidence_root: Option<PathBuf>,

    /// Writable custody output directory (must never overlap with --evidence-root)
    #[arg(long, global = true, value_name = "PATH")]
    pub custody_dir: Option<PathBuf>,

    /// Override GUAP sibling suites workspace or portable directory
    #[arg(long, global = true, value_name = "PATH")]
    pub workspace_root: Option<PathBuf>,

    /// Override state directory for SQLite Approval Cards, Job Profiles, and custody manifests
    #[arg(long, global = true, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Display host posture, local llama-server readiness, discovered suites, and pending Approval Cards
    Status {
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List all 10 federated GUAP domain suites and their discovered MCP binaries
    Suites {
        /// Output format: md, json, csv, tsv, html
        #[arg(long, default_value = "md")]
        format: String,
        /// Emit machine-readable JSON (overrides --format)
        #[arg(long)]
        json: bool,
    },
    /// Search or browse the 329-tool federated GUAP catalog
    Tools {
        /// Keyword search query
        #[arg(short, long)]
        search: Option<String>,
        /// Filter by domain (system, network, forensics, desktop, storage, browser, mail, mobile, backup)
        #[arg(long)]
        domain: Option<String>,
        /// Filter by suite ID (e.g. sys2rust, net2rust, forensics2rust)
        #[arg(long)]
        suite: Option<String>,
        /// Show only read-only tools
        #[arg(long)]
        readonly: bool,
        /// Maximum results (defaults to 5 when searching, 50 when browsing)
        #[arg(long)]
        limit: Option<usize>,
        /// Emit JSON output including inputSchema
        #[arg(long)]
        json: bool,
    },
    /// Call any read-only tool across the 10 GUAP suites
    Call {
        /// Qualified tool reference (`<suite>/<tool>` or unambiguous `<tool>`)
        tool: String,
        /// JSON object arguments
        #[arg(long, default_value = "{}")]
        args: String,
        /// Maximum rows returned
        #[arg(long, default_value_t = 25)]
        max_rows: usize,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List or execute the 7 deterministic IT triage runbooks (6 live-host + usb_offline_triage)
    Runbook {
        #[command(subcommand)]
        action: RunbookCommand,
    },
    /// Stage a mutating remediation via non-destructive dry-run preview (creates a pending Approval Card)
    Stage {
        /// Mutating tool reference (`<suite>/<tool>`)
        tool: String,
        /// Why this remediation is proposed
        #[arg(long)]
        rationale: String,
        /// How to undo or roll back this change
        #[arg(long, default_value = "")]
        rollback: String,
        /// JSON object arguments
        #[arg(long, default_value = "{}")]
        args: String,
        /// Emit pure JSON without trailing human helper text
        #[arg(long)]
        json: bool,
    },
    /// Review, approve, or reject staged remediation Approval Cards
    Approvals {
        #[command(subcommand)]
        action: ApprovalsCommand,
    },
    /// Manage or execute deterministic local maintenance Job Profiles
    Job {
        #[command(subcommand)]
        action: JobCommand,
    },
    /// View or cryptographically verify the append-only SHA-256/512 Merkle custody audit ledger
    Custody {
        #[command(subcommand)]
        action: Option<CustodyCommand>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Ask the local loopback llama-server AI administrator a diagnostic question
    Ask {
        /// Natural-language diagnostic question or task
        question: String,
        /// Loopback OpenAI-compatible chat completions endpoint
        #[arg(long, default_value = DEFAULT_LLAMA_ENDPOINT)]
        endpoint: String,
        /// Model ID (defaults to 'auto' to pick the loaded local GGUF)
        #[arg(long, default_value = "auto")]
        model: String,
        /// Maximum tool-calling turns
        #[arg(long, default_value_t = 6)]
        max_steps: usize,
        /// Enable full model reasoning traces instead of fast mode
        #[arg(long)]
        thinking: bool,
        /// Emit full session JSON trace
        #[arg(long)]
        json: bool,
    },
    /// Run the 6-meta-tool MCP JSON-RPC 2.0 stdio server (or print tool schemas with --tools)
    Mcp {
        /// Print the 6 flagship MCP meta-tool schemas as JSON and exit
        #[arg(long)]
        tools: bool,
    },
    /// Create or cryptographically verify a self-contained `guap-portable` USB/folder bundle
    Bundle {
        #[command(subcommand)]
        action: BundleCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Assemble a portable folder/USB bundle containing guap binaries, discovered suite MCPs, and a Merkle manifest
    Create {
        /// Destination portable bundle directory
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Optional directory containing compiled guap/guap-mcp/guap-win32/guap-iced binaries
        #[arg(long, value_name = "DIR")]
        bin_dir: Option<PathBuf>,
        /// Optional CPU/Vulkan llama-server binary to bundle into llm/
        #[arg(long, value_name = "FILE")]
        llama_server: Option<PathBuf>,
        /// Optional quantized .gguf model to bundle into llm/models/
        #[arg(long, value_name = "FILE")]
        gguf: Option<PathBuf>,
        /// Include optional CUDA GPU backend DLLs (ggml-cuda.dll) when bundling llama-server
        #[arg(long)]
        include_cuda: bool,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Verify every artifact and the SHA-256/SHA-512 Merkle roots of a portable bundle
    Verify {
        /// Portable bundle directory containing portable-manifest.custody.json
        #[arg(long, default_value = ".", value_name = "DIR")]
        dir: PathBuf,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum RunbookCommand {
    /// List all 7 deterministic IT triage runbooks (6 live-host + usb_offline_triage)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Execute a deterministic runbook and emit findings + Merkle custody manifest
    Run {
        /// Runbook ID (e.g. health_and_security_posture)
        runbook_id: String,
        /// Output format: md, json, csv, html
        #[arg(long, default_value = "md")]
        format: String,
        /// Optional output directory for persisted report + .custody.json manifest
        #[arg(long, value_name = "DIR")]
        out_dir: Option<PathBuf>,
        /// Emit machine-readable JSON (overrides --format)
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApprovalsCommand {
    /// List Approval Cards (optionally filtered by status: pending, executed, rolled_back, rollback_failed, rejected, failed)
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect full dry-run preview, arguments, and rollback plan for a Card
    Inspect {
        card_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Explicitly approve and execute a pending Card, writing a Merkle custody receipt
    Approve {
        card_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Reject a pending Card without applying changes
    Reject {
        card_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Compensating rollback for an executed Approval Card using its captured RollbackSnapshot
    Rollback {
        card_id: String,
        /// Preview the compensating rollback without mutating state or SQLite
        #[arg(long)]
        dry_run: bool,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum JobCommand {
    /// List registered deterministic Job Profiles
    List {
        #[arg(long)]
        json: bool,
    },
    /// Inspect full definition and steps of a Job Profile
    Inspect {
        profile_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Stage a new unapproved deterministic Job Profile (requires human approval before execution)
    Stage {
        profile_id: String,
        /// Human-readable display name
        #[arg(long)]
        name: Option<String>,
        /// Schedule hint (e.g. 'SUN 09:00', 'DAILY 02:00', 'MANUAL')
        #[arg(long, default_value = "MANUAL")]
        schedule: String,
        /// Canonical runbook ID to execute
        #[arg(long, default_value = "health_and_security_posture")]
        runbook_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Approve a staged Job Profile for deterministic execution
    Approve {
        profile_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Enable an approved deterministic Job Profile
    Enable {
        profile_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Disable a deterministic Job Profile without deleting it
    Disable {
        profile_id: String,
        #[arg(long)]
        json: bool,
    },
    /// Execute an approved deterministic Job Profile without invoking an LLM
    Run {
        profile_id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum CustodyCommand {
    /// List recorded custody audit ledger entries
    List {
        #[arg(long)]
        json: bool,
    },
    /// Chain a parent/pre-boot CustodyManifest to a child/post-boot CustodyManifest
    Chain {
        /// Parent / baseline CustodyManifest JSON path
        #[arg(long, alias = "baseline", value_name = "PATH")]
        parent: Option<PathBuf>,
        /// Existing child CustodyManifest JSON path to link (optional; builds one from --custody-dir/--evidence-root if omitted)
        #[arg(long, value_name = "PATH")]
        manifest: Option<PathBuf>,
        /// Output path for the chained CustodyManifest JSON
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Optional operator identifier recorded on newly generated manifests
        #[arg(long)]
        operator_id: Option<String>,
        /// Optional case identifier recorded on newly generated manifests
        #[arg(long)]
        case_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically verify the custody_log hash chain or a CustodyManifest parent-child link
    Verify {
        /// Optional CustodyManifest JSON file to verify (skips SQLite state_dir)
        #[arg(long, alias = "chain", value_name = "PATH")]
        manifest: Option<PathBuf>,
        /// Optional parent / baseline CustodyManifest JSON file to verify parent-child linkage against
        #[arg(long, alias = "baseline", value_name = "PATH")]
        parent: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

fn resolve_path_for_separation(path: &Path) -> PathBuf {
    guap_table::path_guard::canonicalize_or_normalize(path)
}

/// Ensures `custody_dir` never overlaps with or resolves inside `evidence_root`.
pub fn validate_write_separation(evidence_root: &Path, custody_dir: &Path) -> Result<(), String> {
    if evidence_root.as_os_str().is_empty() || custody_dir.as_os_str().is_empty() {
        return Err("Invalid empty path for --evidence-root or --custody-dir.".to_string());
    }
    let resolved_evidence = resolve_path_for_separation(evidence_root);
    let resolved_custody = resolve_path_for_separation(custody_dir);

    if guap_export::is_inside_root(custody_dir, evidence_root)
        || guap_export::is_inside_root(&resolved_custody, &resolved_evidence)
    {
        return Err(format!(
            "CRITICAL: Write separation violation! Custody output directory ('{}') cannot reside inside evidence root ('{}').",
            resolved_custody.display(),
            resolved_evidence.display()
        ));
    }

    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn build_stack(cli: &Cli) -> anyhow::Result<Arc<RouterEngine>> {
    let mut router_cfg = RouterConfig::default();
    let profile: TargetProfile = cli.profile.into();
    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        guap_router::enforce_portable_forensic_lock(exe_dir, profile)?;
    }
    router_cfg.target_profile = profile;
    if let Some(ref ev) = cli.evidence_root {
        router_cfg.protected_roots = vec![ev.clone()];
    }
    if let Some(ref sd) = cli.state_dir {
        router_cfg.state_dir = sd.clone();
    } else if profile == TargetProfile::UsbForensics
        && let Some(ref cu) = cli.custody_dir
    {
        router_cfg.state_dir = cu.join("state");
    }

    let mut cat_cfg = if cli.offline {
        CatalogConfig::offline()
    } else {
        CatalogConfig::default()
    };
    if let Some(ref root) = cli.workspace_root {
        cat_cfg.workspace_root = Some(root.clone());
    }
    if cli.offline {
        cat_cfg.mode = CatalogMode::Offline;
    } else if matches!(cli.command, Commands::Bundle { .. }) {
        cat_cfg.prefer_release_binaries = true;
    }
    if router_cfg.target_profile != TargetProfile::UsbForensics {
        cat_cfg.rollback_dir = Some(router_cfg.state_dir.join("rollback"));
    }
    cat_cfg.protected_roots = router_cfg.protected_roots.clone();

    let catalog = Arc::new(SuiteCatalog::discover(cat_cfg));
    let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));
    Ok(Arc::new(RouterEngine::new(router_cfg, catalog, runbooks)?))
}

fn main() -> ExitCode {
    let _ = ctrlc::set_handler(|| {
        let already = SHUTDOWN_REQUESTED.swap(true, Ordering::SeqCst);
        guap_llm::request_shutdown();
        if already {
            // Second Ctrl-C forces immediate exit if blocked on non-interruptible I/O.
            std::process::exit(130);
        }
    });
    let cli = Cli::parse();
    init_tracing();
    match run_cli(&cli) {
        Ok(()) => {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                ExitCode::from(130)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                eprintln!("interrupted: {err:#}");
                ExitCode::from(130)
            } else {
                eprintln!("Error: {err:#}");
                ExitCode::from(1)
            }
        }
    }
}

pub fn run_cli(cli: &Cli) -> anyhow::Result<()> {
    if let (Some(ev), Some(cu)) = (&cli.evidence_root, &cli.custody_dir) {
        validate_write_separation(ev, cu).map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    if let Commands::Custody { action, json: top_json } = &cli.command {
        match action {
            Some(CustodyCommand::Chain {
                parent,
                manifest,
                out,
                operator_id,
                case_id,
                json: sub_json,
            }) => {
                let as_json = *top_json || *sub_json;
                return run_custody_chain(
                    cli,
                    parent.as_deref(),
                    manifest.as_deref(),
                    out.as_deref(),
                    operator_id.as_deref(),
                    case_id.as_deref(),
                    as_json,
                );
            }
            Some(CustodyCommand::Verify {
                manifest: Some(manifest_path),
                parent,
                json: sub_json,
            }) => {
                let as_json = *top_json || *sub_json;
                return run_custody_manifest_verify(manifest_path, parent.as_deref(), as_json);
            }
            _ => {}
        }
    }

    if let Commands::Bundle {
        action: BundleCommand::Verify { dir, json: as_json },
    } = &cli.command
    {
        let report = bundle::verify_portable_bundle(dir)?;
        if *as_json {
            let mut val = serde_json::to_value(&report)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert("ok".to_string(), json!(report.verified));
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        } else {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        if !report.verified {
            anyhow::bail!(
                "portable bundle integrity check FAILED ({} mismatch(es))",
                report.mismatches.len()
            );
        }
        return Ok(());
    }

    if let Commands::Mcp { tools: true } = &cli.command {
        println!(
            "{}",
            serde_json::to_string_pretty(&RouterEngine::list_mcp_tools_readonly())?
        );
        return Ok(());
    }

    let router = build_stack(cli)?;
    match &cli.command {
        Commands::Status { json: as_json } => {
            let summary = router.host_summary()?;
            let llm_probe = if cli.offline {
                guap_llm::LlmServerProbe {
                    reachable: false,
                    endpoint: router.config().llm_endpoint.clone(),
                    loaded_models: Vec::new(),
                    error: Some("skipped in --offline mode".to_string()),
                }
            } else {
                probe_local_llama_server(&router.config().llm_endpoint, Duration::from_secs(2))
            };
            if *as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "appliance": summary,
                        "target_profile": router.target_profile(),
                        "local_llm": llm_probe,
                        "suites": router.catalog().suites(),
                    }))?
                );
            } else {
                let host = &summary["host"];
                println!("GUAP Appliance v{}", env!("CARGO_PKG_VERSION"));
                println!("  Profile:        {:?}", router.target_profile());
                println!(
                    "  Host:           {} ({}) · {} logical cores",
                    host["os"].as_str().unwrap_or(""),
                    host["arch"].as_str().unwrap_or(""),
                    host["cpu_logical_cores"].as_u64().unwrap_or(0)
                );
                println!(
                    "  Suites Ready:   {}/{} ({} total tools: {} read-only, {} approval-gated)",
                    host["discovered_suites_ready"].as_u64().unwrap_or(0),
                    host["discovered_suites_total"].as_u64().unwrap_or(0),
                    host["indexed_tools_total"].as_u64().unwrap_or(0),
                    host["indexed_readonly_tools"].as_u64().unwrap_or(0),
                    host["indexed_mutating_tools"].as_u64().unwrap_or(0)
                );
                println!(
                    "  Pending Cards:  {} (State: {})",
                    summary["pending_approval_cards"].as_u64().unwrap_or(0),
                    summary["state_dir"].as_str().unwrap_or("")
                );
                if llm_probe.reachable {
                    println!(
                        "  Local AI:       ONLINE at {} (models: {})",
                        llm_probe.endpoint,
                        if llm_probe.loaded_models.is_empty() {
                            "default".to_string()
                        } else {
                            llm_probe.loaded_models.join(", ")
                        }
                    );
                } else {
                    println!(
                        "  Local AI:       OFFLINE at {} ({})",
                        llm_probe.endpoint,
                        llm_probe.error.unwrap_or_else(|| "not running".to_string())
                    );
                }
            }
        }
        Commands::Suites { format, json: as_json } => {
            let fmt = if *as_json {
                ExportFormat::Json
            } else {
                ExportFormat::parse(format)?
            };
            let providers = SuiteCatalog::table_providers(Arc::clone(router.catalog()));
            let data = providers[0].query(&TableQuery::default())?;
            let bytes = export_table(&data, fmt, &ExportOptions::default())?;
            print!("{}", String::from_utf8_lossy(&bytes));
        }
        Commands::Tools {
            search,
            domain,
            suite,
            readonly,
            limit,
            json: as_json,
        } => {
            if let Some(q) = search {
                let effective_limit = limit.unwrap_or(5);
                let matches = router.catalog().search_tools_for_profile(
                    q,
                    domain.as_deref(),
                    suite.as_deref(),
                    *readonly,
                    Some(cli.profile.into()),
                    effective_limit,
                );
                if *as_json {
                    println!("{}", serde_json::to_string_pretty(&matches)?);
                } else {
                    for t in matches {
                        let tier = if t.read_only { "RO" } else { "APPROVAL" };
                        println!("[{tier}] {:<36} ({}) — {}", t.qualified_id, t.domain, t.description);
                    }
                }
            } else {
                let effective_limit = limit.unwrap_or(50);
                let active_profile: TargetProfile = cli.profile.into();
                let filtered: Vec<_> = router
                    .catalog()
                    .tools_for_profile(active_profile)
                    .into_iter()
                    .filter(|t| !*readonly || t.read_only)
                    .filter(|t| {
                        domain
                            .as_deref()
                            .map(str::trim)
                            .filter(|d| !d.is_empty())
                            .is_none_or(|d| t.domain.eq_ignore_ascii_case(d))
                    })
                    .filter(|t| {
                        suite
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none_or(|s| t.suite_id.eq_ignore_ascii_case(s) || t.portal.eq_ignore_ascii_case(s))
                    })
                    .take(effective_limit)
                    .collect();
                let providers = SuiteCatalog::table_providers(Arc::clone(router.catalog()));
                let schema = providers[1].schema();
                let rows: Vec<Row> = filtered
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
                let total_rows = rows.len();
                let data = TableData {
                    schema,
                    rows,
                    total_rows,
                };
                let fmt = if *as_json {
                    ExportFormat::Json
                } else {
                    ExportFormat::Markdown
                };
                let bytes = export_table(&data, fmt, &ExportOptions::default())?;
                print!("{}", String::from_utf8_lossy(&bytes));
            }
        }
        Commands::Call {
            tool,
            args,
            max_rows,
            json: _,
        } => {
            let parsed_args: Value = serde_json::from_str(args)?;
            let out = router.call_readonly(tool, &parsed_args, *max_rows, 16_384)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        Commands::Runbook { action } => match action {
            RunbookCommand::List { json: as_json } => {
                if *as_json {
                    let mut list: Vec<Value> = CORE_RUNBOOKS
                        .iter()
                        .map(|r| {
                            json!({
                                "id": r.id,
                                "title": r.title,
                                "domain": r.domain,
                                "summary": r.summary,
                                "steps": r.steps.len() + 1,
                            })
                        })
                        .collect();
                    list.push(json!({
                        "id": USB_OFFLINE_TRIAGE_RUNBOOK_ID,
                        "title": "USB Offline Forensic Triage",
                        "domain": "forensics",
                        "summary": "Non-destructive Live-Boot-USB offline DFIR triage with mount guards and chained CustodyManifest.",
                        "steps": 5,
                    }));
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else {
                    for r in CORE_RUNBOOKS {
                        println!("{:<30} [{}] — {}", r.id, r.domain, r.summary);
                    }
                    println!(
                        "{USB_OFFLINE_TRIAGE_RUNBOOK_ID:<30} [forensics] — Non-destructive Live-Boot-USB offline DFIR triage with mount guards and chained CustodyManifest."
                    );
                }
            }
            RunbookCommand::Run {
                runbook_id,
                format,
                out_dir,
                json: as_json,
            } => {
                let fmt = if *as_json {
                    ExportFormat::Json
                } else {
                    ExportFormat::parse(format)?
                };
                let target_dir = out_dir
                    .clone()
                    .or_else(|| cli.custody_dir.clone())
                    .unwrap_or_else(|| router.reports_dir());
                if let Some(ref ev) = cli.evidence_root {
                    validate_write_separation(ev, &target_dir).map_err(|e| anyhow::anyhow!("{e}"))?;
                }
                let report = if runbook_id.eq_ignore_ascii_case(USB_OFFLINE_TRIAGE_RUNBOOK_ID) {
                    let ev_root = cli.evidence_root.clone().ok_or_else(|| {
                        anyhow::anyhow!(
                            "usb_offline_triage requires an explicit --evidence-root <PATH> pointing to a verified read-only mount"
                        )
                    })?;
                    let is_ro = probe_mount_is_readonly(&ev_root);
                    let ctx = TargetContext {
                        active_profile: cli.profile.into(),
                        evidence_root: ev_root,
                        custody_dir: target_dir.clone(),
                        is_read_only_mount: is_ro,
                        elevated_privileges: false,
                    };
                    router.execute_usb_offline_triage(ctx, Some(&target_dir), fmt, "guap-cli")?
                } else {
                    router.execute_runbook_with_custody(runbook_id, Some(&target_dir), fmt, "guap-cli")?
                };
                router.verify_custody_chain()?;
                if fmt == ExportFormat::Json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    let table = report.to_table_data();
                    let rendered = export_table(&table, fmt, &ExportOptions::default())?;
                    print!("{}", String::from_utf8_lossy(&rendered));
                    println!(
                        "\nCustody Merkle SHA-256: {}\nSaved Report:           {}",
                        report.custody.merkle_root_sha256,
                        report.exported_report_path.as_deref().unwrap_or("(memory)")
                    );
                }
            }
        },
        Commands::Stage {
            tool,
            rationale,
            rollback,
            args,
            json: as_json,
        } => {
            let parsed_args: Value = serde_json::from_str(args)?;
            let card = router.stage_fix(tool, &parsed_args, rationale, rollback)?;
            println!("{}", serde_json::to_string_pretty(&card)?);
            if !*as_json {
                println!("\nTo approve and execute: guap approvals approve {}", card.card_id);
            }
        }
        Commands::Approvals { action } => match action {
            ApprovalsCommand::List { status, json: as_json } => {
                let cards = router.list_cards(status.as_deref())?;
                if *as_json {
                    println!("{}", serde_json::to_string_pretty(&cards)?);
                } else if cards.is_empty() {
                    println!("No Approval Cards found.");
                } else {
                    for c in cards {
                        println!(
                            "{:<16} [{:<8}] {:<34} — {}",
                            c.card_id, c.status, c.tool_id, c.rationale
                        );
                    }
                }
            }
            ApprovalsCommand::Inspect { card_id, json: _ } => {
                let card = router.get_card(card_id)?;
                println!("{}", serde_json::to_string_pretty(&card)?);
            }
            ApprovalsCommand::Approve { card_id, json: _ } => {
                let card = router.approve_card(card_id, "cli-operator")?;
                println!("{}", serde_json::to_string_pretty(&card)?);
            }
            ApprovalsCommand::Reject { card_id, json: _ } => {
                let card = router.reject_card(card_id, "cli-operator")?;
                println!("{}", serde_json::to_string_pretty(&card)?);
            }
            ApprovalsCommand::Rollback {
                card_id,
                dry_run,
                json: as_json,
            } => {
                let card = router.rollback_card(card_id, "cli-operator", *dry_run)?;
                if *as_json {
                    println!("{}", serde_json::to_string_pretty(&card)?);
                } else {
                    println!(
                        "Card {} [{}] ({}) · dry_run={}",
                        card.card_id, card.status, card.tool_id, dry_run
                    );
                    if let Some(ref res) = card.execution_result {
                        println!("{}", serde_json::to_string_pretty(res)?);
                    }
                }
            }
        },
        Commands::Job { action } => match action {
            JobCommand::List { json: as_json } => {
                let jobs = router.list_job_profiles()?;
                if *as_json {
                    println!("{}", serde_json::to_string_pretty(&jobs)?);
                } else {
                    for j in jobs {
                        println!(
                            "{:<24} [approved={:<5} enabled={:<5}] {:<12} — {}",
                            j.profile_id, j.approved, j.enabled, j.schedule_hint, j.name
                        );
                    }
                }
            }
            JobCommand::Inspect { profile_id, json: _ } => {
                let job = router.get_job_profile(profile_id)?;
                println!("{}", serde_json::to_string_pretty(&job)?);
            }
            JobCommand::Stage {
                profile_id,
                name,
                schedule,
                runbook_id,
                json: as_json,
            } => {
                let display_name = name.as_deref().unwrap_or(profile_id);
                let staged = router.stage_job_profile(
                    profile_id,
                    display_name,
                    schedule,
                    vec![JobProfileStep {
                        kind: "runbook".to_string(),
                        target: runbook_id.clone(),
                        arguments: json!({}),
                    }],
                )?;
                println!("{}", serde_json::to_string_pretty(&staged)?);
                if !*as_json {
                    println!("\nTo approve for execution: guap job approve {}", staged.profile_id);
                }
            }
            JobCommand::Approve { profile_id, json: _ } => {
                let job = router.approve_job_profile_as(profile_id, "cli-operator")?;
                println!("{}", serde_json::to_string_pretty(&job)?);
            }
            JobCommand::Enable { profile_id, json: _ } => {
                let job = router.set_job_profile_enabled(profile_id, true, "cli-operator")?;
                println!("{}", serde_json::to_string_pretty(&job)?);
            }
            JobCommand::Disable { profile_id, json: _ } => {
                let job = router.set_job_profile_enabled(profile_id, false, "cli-operator")?;
                println!("{}", serde_json::to_string_pretty(&job)?);
            }
            JobCommand::Run { profile_id, json: _ } => {
                let res = router.run_job_profile(profile_id)?;
                println!("{}", serde_json::to_string_pretty(&res)?);
            }
        },
        Commands::Custody { action, json: top_json } => match action {
            None | Some(CustodyCommand::List { .. }) => {
                let as_json = *top_json || matches!(action, Some(CustodyCommand::List { json: true }));
                let entries = router.list_custody_entries()?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&entries)?);
                } else if entries.is_empty() {
                    println!("Custody ledger is currently empty.");
                } else {
                    for e in entries {
                        println!(
                            "{:<16} {} {:<18} {:<30} sha256:{}...",
                            e.receipt_id,
                            e.recorded_at,
                            e.operation,
                            e.target_id,
                            &e.merkle_sha256[..16.min(e.merkle_sha256.len())]
                        );
                    }
                }
            }
            Some(CustodyCommand::Chain { .. }) => unreachable!("handled before build_stack"),
            Some(CustodyCommand::Verify { manifest: Some(_), .. }) => unreachable!("handled before build_stack"),
            Some(CustodyCommand::Verify {
                manifest: None,
                parent: _,
                json: sub_json,
            }) => {
                let as_json = *top_json || *sub_json;
                let entries = router.list_custody_entries()?;
                let verify_res = router.verify_custody_chain();
                match verify_res {
                    Ok(()) => {
                        if as_json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "verified": true,
                                    "entries_checked": entries.len(),
                                }))?
                            );
                        } else {
                            println!(
                                "Custody chain VERIFIED ({} ledger entr{} intact).",
                                entries.len(),
                                if entries.len() == 1 { "y" } else { "ies" }
                            );
                        }
                    }
                    Err(err) => {
                        if as_json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "verified": false,
                                    "entries_checked": entries.len(),
                                    "error": err.to_string(),
                                }))?
                            );
                        }
                        anyhow::bail!("custody chain verification FAILED: {err}");
                    }
                }
            }
        },
        Commands::Ask {
            question,
            endpoint,
            model,
            max_steps,
            thinking,
            json: as_json,
        } => {
            let agent = LocalAdminAgent::new(
                LlmClientConfig {
                    chat_endpoint: endpoint.clone(),
                    model: model.clone(),
                    max_steps: *max_steps,
                    timeout: Duration::from_secs(120),
                    fast_mode: !*thinking,
                },
                Arc::clone(&router),
            );
            let session = agent.ask(question)?;
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&session)?);
            } else {
                println!(
                    "[GUAP Local AI · model={} · steps={} · tool_calls={} · pending_cards={}]\n\n{}",
                    session.model,
                    session.steps_taken,
                    session.tool_calls.len(),
                    session.pending_approval_cards,
                    session.answer
                );
            }
        }
        Commands::Mcp { tools: true } => unreachable!("handled before build_stack"),
        Commands::Mcp { tools: false } => {
            let reg = RouterEngine::build_mcp_registry(router);
            reg.serve_stdio()?;
        }
        Commands::Bundle { action } => match action {
            BundleCommand::Create {
                out,
                bin_dir,
                llama_server,
                gguf,
                include_cuda,
                json: as_json,
            } => {
                if let Some(ref ev) = cli.evidence_root {
                    validate_write_separation(ev, out).map_err(|e| anyhow::anyhow!("{e}"))?;
                }
                router.verify_custody_chain()?;
                let profile: TargetProfile = cli.profile.into();
                let summary = if profile == TargetProfile::LiveHost {
                    bundle::create_portable_bundle(
                        router.catalog(),
                        out,
                        bin_dir.as_deref(),
                        llama_server.as_deref(),
                        gguf.as_deref(),
                        *include_cuda,
                    )?
                } else {
                    bundle::create_portable_bundle_with_profile(
                        router.catalog(),
                        out,
                        bin_dir.as_deref(),
                        llama_server.as_deref(),
                        gguf.as_deref(),
                        *include_cuda,
                        profile,
                    )?
                };
                if *as_json {
                    let mut val = serde_json::to_value(&summary)?;
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("ok".to_string(), json!(true));
                    }
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                }
            }
            BundleCommand::Verify { .. } => unreachable!("handled before build_stack"),
        },
    }
    Ok(())
}

fn probe_mount_is_readonly(evidence_root: &Path) -> bool {
    probe_evidence_root_readonly(evidence_root)
}

fn ensure_not_symlink_if_present(path: &Path, label: &str) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("refusing to access {label} through symbolic link '{}'", path.display())
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn read_manifest_bytes_no_symlink(path: &Path) -> anyhow::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|e| anyhow::anyhow!("failed inspecting {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        anyhow::bail!(
            "refusing to read symlinked or non-regular CustodyManifest '{}'",
            path.display()
        );
    }
    if meta.len() > MAX_CUSTODY_MANIFEST_BYTES {
        anyhow::bail!(
            "CustodyManifest '{}' exceeds maximum allowed size ({MAX_CUSTODY_MANIFEST_BYTES} bytes)",
            path.display()
        );
    }
    let file = fs::File::open(path).map_err(|e| anyhow::anyhow!("failed opening {}: {e}", path.display()))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| anyhow::anyhow!("failed inspecting opened {}: {e}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        anyhow::bail!("refusing to read non-regular CustodyManifest '{}'", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            anyhow::bail!("CustodyManifest '{}' changed during open", path.display());
        }
    }
    let mut out = Vec::new();
    file.take(MAX_CUSTODY_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| anyhow::anyhow!("failed reading {}: {e}", path.display()))?;
    if out.len() as u64 > MAX_CUSTODY_MANIFEST_BYTES {
        anyhow::bail!(
            "CustodyManifest '{}' exceeds maximum allowed size ({MAX_CUSTODY_MANIFEST_BYTES} bytes)",
            path.display()
        );
    }
    Ok(out)
}

fn write_custody_manifest_atomic(manifest: &CustodyManifest, path: &Path) -> anyhow::Result<()> {
    let parent_dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            ensure_not_symlink_if_present(parent, "custody manifest directory")?;
            fs::create_dir_all(parent)?;
            ensure_not_symlink_if_present(parent, "custody manifest directory")?;
            parent
        }
        _ => Path::new("."),
    };
    ensure_not_symlink_if_present(path, "custody manifest")?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        anyhow::bail!("refusing to overwrite non-regular CustodyManifest '{}'", path.display());
    }

    let bytes = if manifest.custody_version.is_some_and(|v| v >= 2) {
        let mut sealed = manifest.clone();
        sealed.seal_envelope();
        serde_json::to_vec_pretty(&sealed)?
    } else {
        serde_json::to_vec_pretty(manifest)?
    };
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("invalid custody manifest path '{}'", path.display()))?;

    for _ in 0..64 {
        let seq = MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_nanos() & u128::from(u64::MAX)).unwrap_or(0))
            .unwrap_or(0);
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
                let write_res = f.write_all(&bytes).and_then(|()| f.sync_all());
                drop(f);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err.into());
                }
                if let Err(err) = fs::rename(&tmp_path, path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err.into());
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    anyhow::bail!(
        "failed to create unique temporary file for custody manifest in '{}'",
        parent_dir.display()
    )
}

fn read_manifest_json(path: &Path) -> anyhow::Result<CustodyManifest> {
    let raw = read_manifest_bytes_no_symlink(path)?;
    let manifest: CustodyManifest = serde_json::from_slice(&raw)
        .map_err(|e| anyhow::anyhow!("invalid CustodyManifest JSON in {}: {e}", path.display()))?;
    verify_custody_manifest_strict(&manifest)
        .map_err(|e| anyhow::anyhow!("CustodyManifest integrity check failed for {}: {e}", path.display()))?;
    Ok(manifest)
}

fn build_snapshot_custody_manifest(
    cli: &Cli,
    operator_id: Option<&str>,
    case_id: Option<&str>,
) -> anyhow::Result<CustodyManifest> {
    let mut leaves = Vec::new();
    if let Some(ref cu) = cli.custody_dir
        && cu.is_dir()
    {
        let mut files: Vec<PathBuf> = fs::read_dir(cu)?
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        for (idx, p) in files.iter().enumerate() {
            let (size_bytes, s256, s512) = hash_file_streaming(p)?;
            leaves.push(CustodyLeaf {
                index: idx,
                path: p.display().to_string(),
                size_bytes,
                sha256: s256,
                sha512: s512,
            });
        }
    }
    if leaves.is_empty() {
        let marker_payload = serde_json::to_vec_pretty(&json!({
            "profile": TargetProfile::from(cli.profile),
            "evidence_root": cli.evidence_root.as_ref().map(|p| p.display().to_string()),
            "custody_dir": cli.custody_dir.as_ref().map(|p| p.display().to_string()),
            "operator_id": operator_id,
            "case_id": case_id,
        }))?;
        leaves.push(CustodyLeaf {
            index: 0,
            path: "memory://custody/snapshot.json".to_string(),
            size_bytes: marker_payload.len() as u64,
            sha256: sha256_hex(&marker_payload),
            sha512: sha512_hex(&marker_payload),
        });
    }
    let mut manifest = try_build_custody_manifest("guap.custody.chain", env!("CARGO_PKG_VERSION"), leaves)?;
    manifest.target_profile = cli.profile.into();
    Ok(manifest)
}

fn run_custody_chain(
    cli: &Cli,
    parent_path: Option<&Path>,
    manifest_path: Option<&Path>,
    out_path: Option<&Path>,
    operator_id: Option<&str>,
    case_id: Option<&str>,
    as_json: bool,
) -> anyhow::Result<()> {
    let mut child = if let Some(child_path) = manifest_path {
        read_manifest_json(child_path)?
    } else {
        build_snapshot_custody_manifest(cli, operator_id, case_id)?
    };

    if let Some(parent_file) = parent_path {
        let parent = read_manifest_json(parent_file)?;
        child.chain_from_parent(&parent);
        if !child.verify_parent_link(&parent) {
            anyhow::bail!("parent-child CustodyManifest chaining self-check failed");
        }
    }

    let destination = out_path
        .map(Path::to_path_buf)
        .or_else(|| manifest_path.map(Path::to_path_buf))
        .or_else(|| {
            cli.custody_dir.as_ref().map(|cu| {
                if parent_path.is_some() {
                    cu.join("chained_custody.json")
                } else {
                    cu.join("PreBoot_CustodyManifest.json")
                }
            })
        })
        .ok_or_else(|| anyhow::anyhow!("specify --out <PATH>, --manifest <PATH>, or --custody-dir <DIR>"))?;

    if let Some(ref ev) = cli.evidence_root {
        validate_write_separation(ev, &destination).map_err(|e| anyhow::anyhow!("{e}"))?;
    }

    write_custody_manifest_atomic(&child, &destination)?;
    if let Ok(raw) = read_manifest_bytes_no_symlink(&destination)
        && let Ok(reloaded) = serde_json::from_slice::<CustodyManifest>(&raw)
    {
        child = reloaded;
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "chained": parent_path.is_some(),
                "out": destination.display().to_string(),
                "manifest": child,
            }))?
        );
    } else {
        println!(
            "CustodyManifest written to {} (sha256: {}, parent_sha256: {})",
            destination.display(),
            child.merkle_root_sha256,
            child.parent_manifest_sha256.as_deref().unwrap_or("none")
        );
    }
    Ok(())
}

fn run_custody_manifest_verify(manifest_path: &Path, parent_path: Option<&Path>, as_json: bool) -> anyhow::Result<()> {
    let raw = read_manifest_bytes_no_symlink(manifest_path)?;
    let child: CustodyManifest = serde_json::from_slice(&raw)?;
    verify_custody_manifest_strict(&child)
        .map_err(|e| anyhow::anyhow!("CustodyManifest strict verification failed: {e}"))?;

    let mut parent_verified = false;
    if let Some(p_path) = parent_path {
        let parent_raw = read_manifest_bytes_no_symlink(p_path)?;
        let parent: CustodyManifest = serde_json::from_slice(&parent_raw)
            .map_err(|e| anyhow::anyhow!("invalid CustodyManifest JSON in {}: {e}", p_path.display()))?;
        verify_custody_manifest_strict(&parent).map_err(|e| {
            anyhow::anyhow!(
                "parent CustodyManifest strict verification failed for {}: {e}",
                p_path.display()
            )
        })?;
        if !child.verify_parent_link(&parent) {
            anyhow::bail!(
                "CustodyManifest parent-child link mismatch: child ({}) does not match parent ({})",
                manifest_path.display(),
                p_path.display()
            );
        }
        parent_verified = true;
    } else if child.parent_manifest_sha256.is_some() ^ child.parent_manifest_sha512.is_some() {
        anyhow::bail!("incomplete parent manifest hash link (requires both SHA-256 and SHA-512)");
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "verified": true,
                "parent_link_verified": parent_verified,
                "manifest": manifest_path.display().to_string(),
                "merkle_root_sha256": child.merkle_root_sha256,
                "parent_manifest_sha256": child.parent_manifest_sha256,
            }))?
        );
    } else {
        println!(
            "CustodyManifest VERIFIED ({}; parent_link_verified={}).",
            manifest_path.display(),
            parent_verified
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_and_runs_offline_status_runbook_and_approval_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let state_str = tmp.path().display().to_string();

        let status_cli =
            Cli::try_parse_from(["guap", "--offline", "--state-dir", &state_str, "status", "--json"]).unwrap();
        run_cli(&status_cli).unwrap();

        let suites_cli =
            Cli::try_parse_from(["guap", "--offline", "--state-dir", &state_str, "suites", "--json"]).unwrap();
        run_cli(&suites_cli).unwrap();

        let rb_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "runbook",
            "run",
            "health_and_security_posture",
            "--format",
            "md",
        ])
        .unwrap();
        run_cli(&rb_cli).unwrap();

        let stage_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "stage",
            "sys2rust/hw_service_control",
            "--rationale",
            "unit test stage",
            "--json",
        ])
        .unwrap();
        run_cli(&stage_cli).unwrap();

        let approve_parsed = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "approvals",
            "approve",
            "card-1",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            approve_parsed.command,
            Commands::Approvals {
                action: ApprovalsCommand::Approve { json: true, .. }
            }
        ));

        let mcp_tools_cli =
            Cli::try_parse_from(["guap", "--offline", "--state-dir", &state_str, "mcp", "--tools"]).unwrap();
        run_cli(&mcp_tools_cli).unwrap();

        let bundle_dir = tmp.path().join("portable_test");
        let bundle_dir_str = bundle_dir.display().to_string();
        let create_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "bundle",
            "create",
            "--out",
            &bundle_dir_str,
            "--json",
        ])
        .unwrap();
        run_cli(&create_cli).unwrap();

        let verify_cli = Cli::try_parse_from(["guap", "bundle", "verify", "--dir", &bundle_dir_str, "--json"]).unwrap();
        run_cli(&verify_cli).unwrap();
    }

    #[test]
    fn bundle_verify_succeeds_without_state_dir_on_readonly_state() {
        let tmp = tempfile::tempdir().unwrap();
        let state_str = tmp.path().join("create_state").display().to_string();
        let bundle_dir = tmp.path().join("portable_ro_test");
        let bundle_dir_str = bundle_dir.display().to_string();

        let create_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "bundle",
            "create",
            "--out",
            &bundle_dir_str,
            "--json",
        ])
        .unwrap();
        run_cli(&create_cli).unwrap();

        let verify_cli = Cli::try_parse_from(["guap", "bundle", "verify", "--dir", &bundle_dir_str]).unwrap();
        run_cli(&verify_cli).unwrap();
    }

    #[test]
    fn cli_runbook_run_records_chained_custody_log_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let state_str = tmp.path().display().to_string();

        let rb1_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "runbook",
            "run",
            "health_and_security_posture",
            "--format",
            "md",
        ])
        .unwrap();
        run_cli(&rb1_cli).unwrap();

        let rb2_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "runbook",
            "run",
            "storage_and_backup_audit",
            "--json",
        ])
        .unwrap();
        run_cli(&rb2_cli).unwrap();

        let router = build_stack(&rb2_cli).unwrap();
        let entries = router.list_custody_entries().unwrap();
        assert_eq!(entries.len(), 2, "expected 2 custody_log entries from CLI runbook runs");
        assert_eq!(entries[1].actor, "guap-cli");
        assert_eq!(entries[1].operation, "runbook");
        assert_eq!(entries[1].target_id, "health_and_security_posture");
        assert_eq!(entries[1].prev_receipt_hash, guap_router::CUSTODY_GENESIS_HASH);
        assert_eq!(entries[0].actor, "guap-cli");
        assert_eq!(entries[0].operation, "runbook");
        assert_eq!(entries[0].target_id, "storage_and_backup_audit");
        assert_eq!(entries[0].prev_receipt_hash, entries[1].entry_hash);
        router.verify_custody_chain().unwrap();

        // `guap custody verify --json` succeeds on intact chain
        let verify_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "custody",
            "verify",
            "--json",
        ])
        .unwrap();
        run_cli(&verify_cli).unwrap();
    }

    #[test]
    fn cli_tools_filters_without_search_and_job_lifecycle_subcommands() {
        let tmp = tempfile::tempdir().unwrap();
        let state_str = tmp.path().display().to_string();

        // `guap tools` with filters and NO `--search`
        let tools_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "tools",
            "--suite",
            "fs2rust",
            "--readonly",
            "--limit",
            "2",
            "--json",
        ])
        .unwrap();
        run_cli(&tools_cli).unwrap();

        // Full job lifecycle: stage -> inspect -> approve -> disable -> enable -> run
        for argv in [
            vec![
                "guap",
                "--offline",
                "--state-dir",
                &state_str,
                "job",
                "stage",
                "cli_custom_job",
                "--name",
                "CLI Custom Audit",
                "--schedule",
                "DAILY 04:00",
                "--runbook-id",
                "health_and_security_posture",
                "--json",
            ],
            vec![
                "guap",
                "--offline",
                "--state-dir",
                &state_str,
                "job",
                "inspect",
                "cli_custom_job",
                "--json",
            ],
            vec![
                "guap",
                "--offline",
                "--state-dir",
                &state_str,
                "job",
                "approve",
                "cli_custom_job",
                "--json",
            ],
            vec![
                "guap",
                "--offline",
                "--state-dir",
                &state_str,
                "job",
                "disable",
                "cli_custom_job",
                "--json",
            ],
            vec![
                "guap",
                "--offline",
                "--state-dir",
                &state_str,
                "job",
                "enable",
                "cli_custom_job",
                "--json",
            ],
            vec![
                "guap",
                "--offline",
                "--state-dir",
                &state_str,
                "job",
                "run",
                "cli_custom_job",
                "--json",
            ],
            vec![
                "guap",
                "--offline",
                "--state-dir",
                &state_str,
                "custody",
                "verify",
                "--json",
            ],
        ] {
            let cli = Cli::try_parse_from(argv).unwrap();
            run_cli(&cli).unwrap();
        }
    }

    #[test]
    fn cli_write_separation_custody_chain_usb_runbook_and_usb_bundle_work_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence_mnt");
        let nested_custody = evidence_root.join("custody_inside");
        let valid_custody = tmp.path().join("custody_separate");
        fs::create_dir_all(&nested_custody).unwrap();
        fs::create_dir_all(evidence_root.join("Windows/System32/config")).unwrap();
        fs::write(evidence_root.join("Windows/System32/config/SYSTEM"), b"regf-sys").unwrap();

        // 1. Write-separation rejects nested custody_dir and identical paths
        let err = validate_write_separation(&evidence_root, &nested_custody).unwrap_err();
        assert!(err.contains("Write separation violation"));
        assert!(validate_write_separation(&evidence_root, &evidence_root).is_err());

        // Separate sibling custody_dir succeeds even before creation
        let non_existent_custody = tmp.path().join("future_custody");
        validate_write_separation(&evidence_root, &non_existent_custody).unwrap();

        // CLI invocation with overlapping --evidence-root and --custody-dir fails cleanly
        let bad_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--profile",
            "usb-forensics",
            "--evidence-root",
            evidence_root.to_str().unwrap(),
            "--custody-dir",
            nested_custody.to_str().unwrap(),
            "status",
            "--json",
        ])
        .unwrap();
        assert!(run_cli(&bad_cli).is_err());

        // 2. Runbook #7 (usb_offline_triage) must fail closed: a temp dir is never a verified
        // read-only (ro,noatime,nodev,noexec,nosuid) mount, so triage refuses to start and writes
        // nothing. The verified-mount success path is covered in guap-runbooks with an injected
        // mount table, so no production bypass is needed here.
        let system_hive = evidence_root.join("Windows/System32/config/SYSTEM");
        let system_before = fs::read(&system_hive).unwrap();
        let rb7_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--profile",
            "usb-forensics",
            "--evidence-root",
            evidence_root.to_str().unwrap(),
            "--custody-dir",
            valid_custody.to_str().unwrap(),
            "runbook",
            "run",
            "usb_offline_triage",
            "--json",
        ])
        .unwrap();
        let refusal = run_cli(&rb7_cli).expect_err("unverified evidence mount must fail closed");
        assert!(
            refusal.to_string().contains("fail-closed"),
            "unexpected refusal message: {refusal}"
        );
        assert!(!valid_custody.join("CustodyManifest.json").exists());
        assert_eq!(fs::read(&system_hive).unwrap(), system_before);

        // Stand in for a verified triage manifest so the custody chain steps below stay covered.
        fs::create_dir_all(&valid_custody).unwrap();
        let leaf = CustodyLeaf {
            index: 0,
            path: system_hive.display().to_string(),
            size_bytes: system_before.len() as u64,
            sha256: sha256_hex(&system_before),
            sha512: sha512_hex(&system_before),
        };
        let triage_manifest =
            try_build_custody_manifest(USB_OFFLINE_TRIAGE_RUNBOOK_ID, env!("CARGO_PKG_VERSION"), vec![leaf]).unwrap();
        write_custody_manifest_atomic(&triage_manifest, &valid_custody.join("CustodyManifest.json")).unwrap();

        // 3. Chain a pre-boot baseline manifest to the post-boot triage manifest and verify
        let preboot_path = valid_custody.join("preboot.json");
        let preboot_cli = Cli::try_parse_from([
            "guap",
            "custody",
            "chain",
            "--operator-id",
            "ANALYST-1",
            "--case-id",
            "CASE-42",
            "--out",
            preboot_path.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        run_cli(&preboot_cli).unwrap();

        let chained_path = valid_custody.join("chained_custody.json");
        let chain_cli = Cli::try_parse_from([
            "guap",
            "--profile",
            "usb-forensics",
            "--evidence-root",
            evidence_root.to_str().unwrap(),
            "--custody-dir",
            valid_custody.to_str().unwrap(),
            "custody",
            "chain",
            "--parent",
            preboot_path.to_str().unwrap(),
            "--manifest",
            valid_custody.join("CustodyManifest.json").to_str().unwrap(),
            "--out",
            chained_path.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        run_cli(&chain_cli).unwrap();

        let verify_chain_cli = Cli::try_parse_from([
            "guap",
            "custody",
            "verify",
            "--manifest",
            chained_path.to_str().unwrap(),
            "--parent",
            preboot_path.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        run_cli(&verify_chain_cli).unwrap();

        // Tampering parent_manifest_sha256 must fail custody verify
        let mut tampered: CustodyManifest = serde_json::from_str(&fs::read_to_string(&chained_path).unwrap()).unwrap();
        tampered.parent_manifest_sha256 = Some("0".repeat(64));
        write_custody_manifest_atomic(&tampered, &chained_path).unwrap();
        assert!(run_cli(&verify_chain_cli).is_err());

        // 4. Bundle create --profile usb-forensics & bundle verify
        let usb_bundle_dir = tmp.path().join("usb_bundle");
        let bundle_create_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            valid_custody.join("state").to_str().unwrap(),
            "bundle",
            "create",
            "--profile",
            "usb-forensics",
            "--out",
            usb_bundle_dir.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        run_cli(&bundle_create_cli).unwrap();
        assert!(usb_bundle_dir.join("profiles/live-host.toml").is_file());
        assert!(usb_bundle_dir.join("profiles/usb-forensics.toml").is_file());

        let bundle_verify_cli = Cli::try_parse_from([
            "guap",
            "bundle",
            "verify",
            "--dir",
            usb_bundle_dir.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        run_cli(&bundle_verify_cli).unwrap();
    }

    #[test]
    fn cli_approvals_rollback_dry_run_and_live_json() {
        let tmp = tempfile::tempdir().unwrap();
        let state_str = tmp.path().display().to_string();

        let stage_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "stage",
            "sys2rust/hw_service_control",
            "--args",
            r#"{"target":"Fax"}"#,
            "--rationale",
            "CLI rollback test",
            "--json",
        ])
        .unwrap();
        run_cli(&stage_cli).unwrap();

        let router = build_stack(&stage_cli).unwrap();
        let cards = router.list_cards(Some("pending")).unwrap();
        assert_eq!(cards.len(), 1);
        let card_id = cards[0].card_id.clone();
        drop(router);

        let approve_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "approvals",
            "approve",
            &card_id,
            "--json",
        ])
        .unwrap();
        run_cli(&approve_cli).unwrap();

        let rollback_dry_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "approvals",
            "rollback",
            &card_id,
            "--dry-run",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            rollback_dry_cli.command,
            Commands::Approvals {
                action: ApprovalsCommand::Rollback {
                    dry_run: true,
                    json: true,
                    ..
                }
            }
        ));
        run_cli(&rollback_dry_cli).unwrap();

        let router_after_dry = build_stack(&rollback_dry_cli).unwrap();
        assert_eq!(router_after_dry.get_card(&card_id).unwrap().status, "executed");
        drop(router_after_dry);

        let rollback_live_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            &state_str,
            "approvals",
            "rollback",
            &card_id,
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            rollback_live_cli.command,
            Commands::Approvals {
                action: ApprovalsCommand::Rollback {
                    dry_run: false,
                    json: true,
                    ..
                }
            }
        ));
        run_cli(&rollback_live_cli).unwrap();

        let router_after_live = build_stack(&rollback_live_cli).unwrap();
        let final_card = router_after_live.get_card(&card_id).unwrap();
        assert_eq!(final_card.status, "rolled_back");
        router_after_live.verify_custody_chain().unwrap();
    }

    #[test]
    fn validate_write_separation_rejects_parent_traversal_and_symlink_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        let custody_root = tmp.path().join("custody");
        let other_custody = tmp.path().join("other_custody");
        fs::create_dir_all(&evidence_root).unwrap();
        fs::create_dir_all(&custody_root).unwrap();
        fs::create_dir_all(&other_custody).unwrap();

        // Direct `..` traversal through nonexistent directory into evidence_root is rejected
        let direct_traversal = custody_root
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("evidence")
            .join("out");
        let err = validate_write_separation(&evidence_root, &direct_traversal).unwrap_err();
        assert!(err.contains("Write separation violation"), "unexpected err: {err}");

        // Traversal out to an unrelated sibling directory is allowed
        let safe_traversal = custody_root
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("other_custody")
            .join("out");
        validate_write_separation(&evidence_root, &safe_traversal).unwrap();

        // `custody/nonexistent/../../symlink_to_evidence/out` is rejected
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let symlink_to_evidence = tmp.path().join("symlink_to_evidence");
            symlink(&evidence_root, &symlink_to_evidence).unwrap();
            let symlink_traversal = custody_root
                .join("nonexistent")
                .join("..")
                .join("..")
                .join("symlink_to_evidence")
                .join("out");
            let sym_err = validate_write_separation(&evidence_root, &symlink_traversal).unwrap_err();
            assert!(
                sym_err.contains("Write separation violation"),
                "expected symlink traversal rejection, got: {sym_err}"
            );
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::symlink_dir;
            let symlink_to_evidence = tmp.path().join("symlink_to_evidence");
            if symlink_dir(&evidence_root, &symlink_to_evidence).is_ok() {
                let symlink_traversal = custody_root
                    .join("nonexistent")
                    .join("..")
                    .join("..")
                    .join("symlink_to_evidence")
                    .join("out");
                let sym_err = validate_write_separation(&evidence_root, &symlink_traversal).unwrap_err();
                assert!(sym_err.contains("Write separation violation"));
            }
        }
    }

    #[test]
    fn cli_mcp_tools_is_readonly_and_does_not_open_sqlite_state_dir() {
        let tmp = tempfile::tempdir().unwrap();
        // Place a regular file at `blocker` so any attempt to create `blocker/state` fails.
        let blocker = tmp.path().join("blocker");
        fs::write(&blocker, b"not-a-directory").unwrap();
        let state_dir = blocker.join("state");

        let cli = Cli::try_parse_from(["guap", "--state-dir", state_dir.to_str().unwrap(), "mcp", "--tools"]).unwrap();
        run_cli(&cli).expect("`guap mcp --tools` must succeed without touching state_dir");
        assert!(!state_dir.exists());
    }

    #[test]
    fn cli_requires_evidence_root_for_rb7_checks_bundle_out_and_enforces_strict_v2_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        fs::create_dir_all(&evidence_root).unwrap();

        // 1. usb_offline_triage without --evidence-root must fail
        let rb7_missing_ev = Cli::try_parse_from([
            "guap",
            "--offline",
            "--profile",
            "usb-forensics",
            "--state-dir",
            tmp.path().join("state1").to_str().unwrap(),
            "runbook",
            "run",
            "usb_offline_triage",
            "--json",
        ])
        .unwrap();
        let err = run_cli(&rb7_missing_ev).expect_err("rb7 without --evidence-root must fail");
        assert!(err.to_string().contains("--evidence-root"));

        // 2. bundle create rejects --out inside --evidence-root even without --custody-dir
        let bundle_inside = evidence_root.join("bundle_out");
        let bad_bundle_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--evidence-root",
            evidence_root.to_str().unwrap(),
            "--state-dir",
            tmp.path().join("state2").to_str().unwrap(),
            "bundle",
            "create",
            "--out",
            bundle_inside.to_str().unwrap(),
            "--json",
        ])
        .unwrap();
        let err = run_cli(&bad_bundle_cli).expect_err("bundle --out inside evidence root must fail");
        assert!(err.to_string().contains("Write separation violation"));

        // 3. probe_mount_is_readonly fails closed on writable temp dir across Linux and Windows
        assert!(!probe_mount_is_readonly(&evidence_root));

        // 3b. Live-host runbook is refused via CLI under --profile usb-forensics
        let usb_live_rb = Cli::try_parse_from([
            "guap",
            "--offline",
            "--profile",
            "usb-forensics",
            "--state-dir",
            tmp.path().join("state3").to_str().unwrap(),
            "runbook",
            "run",
            "health_and_security_posture",
            "--json",
        ])
        .unwrap();
        let usb_rb_err = run_cli(&usb_live_rb).expect_err("live runbook must be refused in usb-forensics mode");
        assert!(usb_rb_err.to_string().contains("UsbForensics"));

        // 3c. `guap runbook list --json` succeeds cleanly
        let list_cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--state-dir",
            tmp.path().join("state3").to_str().unwrap(),
            "runbook",
            "list",
            "--json",
        ])
        .unwrap();
        run_cli(&list_cli).unwrap();

        // 4. read_manifest_json rejects downgraded v1 manifest under StrictV2
        let manifest_path = tmp.path().join("v1.custody.json");
        let leaf = CustodyLeaf {
            index: 0,
            path: "memory://test".to_string(),
            size_bytes: 4,
            sha256: sha256_hex(b"test"),
            sha512: sha512_hex(b"test"),
        };
        let mut manifest = try_build_custody_manifest("test", "0.1.0", vec![leaf]).unwrap();
        manifest.custody_version = None;
        manifest.metadata_merkle_root_sha256 = None;
        write_custody_manifest_atomic(&manifest, &manifest_path).unwrap();
        assert!(read_manifest_json(&manifest_path).is_err());
    }

    #[test]
    fn build_stack_forwards_evidence_root_to_catalog_protected_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&evidence_root).unwrap();

        let cli = Cli::try_parse_from([
            "guap",
            "--offline",
            "--evidence-root",
            evidence_root.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "status",
            "--json",
        ])
        .unwrap();

        let router = build_stack(&cli).unwrap();
        assert_eq!(router.config().protected_roots, vec![evidence_root.clone()]);
        assert_eq!(router.catalog().config().protected_roots, vec![evidence_root]);
    }

    #[cfg(unix)]
    #[test]
    fn cli_custody_manifest_atomic_write_sets_0600_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let leaf = CustodyLeaf {
            index: 0,
            path: "memory://test".to_string(),
            size_bytes: 4,
            sha256: sha256_hex(b"test"),
            sha512: sha512_hex(b"test"),
        };
        let manifest = try_build_custody_manifest("test", "0.1.0", vec![leaf]).unwrap();
        let manifest_path = tmp.path().join("atomic.custody.json");
        write_custody_manifest_atomic(&manifest, &manifest_path).unwrap();
        let mode = fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(read_manifest_json(&manifest_path).is_ok());

        let sym_path = tmp.path().join("sym.custody.json");
        symlink(&manifest_path, &sym_path).unwrap();
        assert!(read_manifest_json(&sym_path).is_err());
        assert!(write_custody_manifest_atomic(&manifest, &sym_path).is_err());
    }
}
