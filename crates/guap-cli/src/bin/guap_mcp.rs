#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use guap_catalog::{CatalogConfig, SuiteCatalog, TargetProfile};
use guap_router::{RouterConfig, RouterEngine};
use guap_runbooks::RunbookEngine;
use tracing_subscriber::EnvFilter;

#[derive(ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
enum McpProfile {
    #[default]
    LiveHost,
    UsbForensics,
}

impl From<McpProfile> for TargetProfile {
    fn from(value: McpProfile) -> Self {
        match value {
            McpProfile::LiveHost => Self::LiveHost,
            McpProfile::UsbForensics => Self::UsbForensics,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "guap-mcp",
    version,
    about = "GUAP Flagship 6-Meta-Tool Lazy MCP JSON-RPC 2.0 stdio server"
)]
struct Args {
    /// Print registered MCP meta-tools as JSON and exit
    #[arg(long)]
    tools: bool,

    /// Run in deterministic offline synthetic fixture mode
    #[arg(long)]
    offline: bool,

    /// Operational execution profile (`live-host` or `usb-forensics`)
    #[arg(long, value_enum, default_value_t = McpProfile::LiveHost)]
    profile: McpProfile,

    /// Protected read-only evidence root directory
    #[arg(long, value_name = "PATH")]
    evidence_root: Option<PathBuf>,

    /// Optional sibling workspace root override
    #[arg(long, value_name = "PATH")]
    workspace_root: Option<PathBuf>,

    /// Optional state directory override
    #[arg(long, value_name = "PATH")]
    state_dir: Option<PathBuf>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();

    run_guap_mcp(args)
}

fn run_guap_mcp(args: Args) -> anyhow::Result<()> {
    if args.tools {
        println!(
            "{}",
            serde_json::to_string_pretty(&RouterEngine::list_mcp_tools_readonly())?
        );
        return Ok(());
    }

    let mut cat_cfg = if args.offline {
        CatalogConfig::offline()
    } else {
        CatalogConfig::default()
    };
    if let Some(root) = args.workspace_root {
        cat_cfg.workspace_root = Some(root);
    }

    let catalog = Arc::new(SuiteCatalog::discover(cat_cfg));
    let runbooks = Arc::new(RunbookEngine::new(Arc::clone(&catalog)));
    let requested_profile: TargetProfile = args.profile.into();
    if let Ok(exe_path) = std::env::current_exe()
        && let Some(exe_dir) = exe_path.parent()
    {
        enforce_portable_forensic_lock(exe_dir, requested_profile)?;
    }
    let mut router_cfg = RouterConfig {
        target_profile: requested_profile,
        ..RouterConfig::default()
    };
    if let Some(ev) = args.evidence_root
        && !router_cfg.protected_roots.contains(&ev)
    {
        router_cfg.protected_roots.push(ev);
    }
    if let Some(sd) = args.state_dir {
        router_cfg.state_dir = sd;
    }
    validate_state_dir(&router_cfg.state_dir, &router_cfg.protected_roots)?;
    let router = Arc::new(RouterEngine::new(router_cfg, catalog, runbooks)?);
    let registry = RouterEngine::build_mcp_registry(router);
    registry.serve_stdio()
}

fn enforce_portable_forensic_lock(exe_dir: &std::path::Path, requested_profile: TargetProfile) -> anyhow::Result<()> {
    if !exe_dir.join("guap-portable.marker").is_file() {
        return Ok(());
    }
    let info_path = exe_dir.join("portable-info.json");
    if let Ok(raw) = std::fs::read_to_string(&info_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        let locked = val
            .get("forensic_lock")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
            || val
                .get("target_profile")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|p| p.eq_ignore_ascii_case("usb-forensics"));
        if locked && requested_profile != TargetProfile::UsbForensics {
            anyhow::bail!(
                "Safety Refusal: portable bundle at '{}' is forensic-locked to UsbForensics and cannot be downgraded to {:?}",
                exe_dir.display(),
                requested_profile
            );
        }
    }
    Ok(())
}

fn validate_state_dir(state_dir: &std::path::Path, protected_roots: &[PathBuf]) -> anyhow::Result<()> {
    for root in protected_roots {
        if guap_export::is_inside_root(state_dir, root) {
            anyhow::bail!(
                "Safety Refusal: state_dir '{}' cannot reside inside protected root '{}'",
                state_dir.display(),
                root.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_state_dir_refuses_overlap_and_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence = tmp.path().join("evidence");
        let custody = tmp.path().join("custody");
        std::fs::create_dir_all(&evidence).unwrap();
        std::fs::create_dir_all(&custody).unwrap();

        let roots = vec![evidence.clone()];
        assert!(validate_state_dir(&evidence, &roots).is_err());
        assert!(validate_state_dir(&evidence.join("state"), &roots).is_err());
        assert!(
            validate_state_dir(
                &custody
                    .join("nonexistent")
                    .join("..")
                    .join("..")
                    .join("evidence")
                    .join("state"),
                &roots
            )
            .is_err()
        );
        assert!(validate_state_dir(&custody.join("state"), &roots).is_ok());
    }

    #[test]
    fn guap_mcp_tools_flag_does_not_open_or_create_sqlite_state_dir() {
        let tmp = tempfile::tempdir().unwrap();
        // Place a regular file at `blocker` so any attempt to create `blocker/state` fails.
        let blocker = tmp.path().join("blocker");
        std::fs::write(&blocker, b"not-a-directory").unwrap();
        let state_dir = blocker.join("state");

        let args = Args::try_parse_from(["guap-mcp", "--tools", "--state-dir", state_dir.to_str().unwrap()]).unwrap();
        run_guap_mcp(args).expect("--tools must not create or open state_dir");
        assert!(!state_dir.exists());

        // Verify readonly schema list matches full RouterEngine registry output
        let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
        let router =
            Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().join("ephemeral")), cat, rb).unwrap());
        assert_eq!(
            RouterEngine::list_mcp_tools_readonly(),
            RouterEngine::build_mcp_registry(router).list_tools()
        );
    }

    #[test]
    fn enforce_portable_forensic_lock_blocks_downgrade_to_live_host() {
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path();
        std::fs::write(bundle.join("guap-portable.marker"), b"guap-portable\n").unwrap();
        std::fs::write(
            bundle.join("portable-info.json"),
            r#"{"target_profile":"usb-forensics","forensic_lock":true}"#,
        )
        .unwrap();

        assert!(enforce_portable_forensic_lock(bundle, TargetProfile::LiveHost).is_err());
        assert!(enforce_portable_forensic_lock(bundle, TargetProfile::UsbForensics).is_ok());
    }
}
