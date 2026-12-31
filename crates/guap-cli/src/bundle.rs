use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, bail};
use guap_catalog::{KNOWN_SUITES, SuiteCatalog, TargetProfile};
use guap_export::{
    CustodyLeaf, CustodyManifest, build_custody_manifest, compute_merkle_root_sha256, compute_merkle_root_sha512,
    verify_custody_manifest_strict, write_custody_manifest_json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};

const LIVE_HOST_PROFILE_TOML: &str = include_str!("../../../packaging/profiles/live-host.toml");
const USB_FORENSICS_PROFILE_TOML: &str = include_str!("../../../packaging/profiles/usb-forensics.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleSummary {
    pub output_dir: String,
    #[serde(default)]
    pub target_profile: TargetProfile,
    pub copied_artifacts: usize,
    pub total_bytes: u64,
    pub suites_bundled: Vec<String>,
    pub merkle_root_sha256: String,
    pub merkle_root_sha512: String,
    pub custody_manifest_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleVerifyReport {
    pub bundle_dir: String,
    pub verified: bool,
    pub checked_files: usize,
    pub mismatches: Vec<String>,
    pub expected_merkle_sha256: String,
    pub actual_merkle_sha256: String,
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const UNIX_O_NOFOLLOW: i32 = 0x8000;

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0x20000;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

fn open_regular_file_nofollow(path: &Path) -> std::io::Result<File> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to follow symlink {}", path.display()),
        ));
    }
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("path is not a regular file: {}", path.display()),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if UNIX_O_NOFOLLOW != 0 {
            opts.custom_flags(UNIX_O_NOFOLLOW);
        }
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("opened descriptor is not a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hash_file_streaming_nofollow(path: &Path) -> std::io::Result<(u64, String, String)> {
    let mut file = open_regular_file_nofollow(path)?;
    let mut hasher_256 = Sha256::new();
    let mut hasher_512 = Sha512::new();
    let mut buf = [0u8; 65_536];
    let mut total_bytes: u64 = 0;

    loop {
        let read = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        total_bytes = total_bytes.saturating_add(read as u64);
        hasher_256.update(&buf[..read]);
        hasher_512.update(&buf[..read]);
    }

    Ok((
        total_bytes,
        encode_hex_lower(&hasher_256.finalize()),
        encode_hex_lower(&hasher_512.finalize()),
    ))
}

fn is_shared_library_name(lower: &str) -> bool {
    if lower.ends_with(".dll") || lower.ends_with(".so") || lower.ends_with(".dylib") {
        return true;
    }
    if let Some((_, suffix)) = lower.split_once(".so.") {
        return !suffix.is_empty()
            && suffix
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    }
    false
}

fn is_companion_llama_lib(file_name: &str, include_cuda: bool) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if !is_shared_library_name(&lower) {
        return false;
    }
    if lower.starts_with("ggml-cuda") || lower.starts_with("libggml-cuda") {
        return include_cuda;
    }
    lower.starts_with("ggml")
        || lower.starts_with("libggml")
        || lower == "llama.dll"
        || lower.starts_with("libllama")
        || lower.starts_with("llama-common")
        || lower.starts_with("llama-server-impl")
        || lower.starts_with("mtmd")
        || lower.starts_with("libmtmd")
        || lower.starts_with("libomp")
        || lower.starts_with("vcomp")
        || lower.starts_with("vcruntime140")
        || lower.starts_with("msvcp140")
        || lower.starts_with("concrt140")
}

/// On Windows, stage redistributable VC++ / OpenMP runtime DLLs next to `llama-server.exe`
/// ONLY from an explicit redistributable directory (`GUAP_VCREDIST_DIR`), never directly
/// harvested from `C:\Windows\System32`. Runtime DLLs already shipped alongside `llama-server`
/// are copied automatically by the companion library loop.
fn stage_windows_vc_runtime_dlls(out_dir: &Path, staged_rel_paths: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        const RUNTIME_DLLS: &[&str] = &["vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll", "vcomp140.dll"];
        let Some(redist_os) = std::env::var_os("GUAP_VCREDIST_DIR") else {
            return Ok(());
        };
        let redist_dir = PathBuf::from(redist_os);
        let redist_meta = fs::symlink_metadata(&redist_dir)
            .with_context(|| format!("GUAP_VCREDIST_DIR does not exist: {}", redist_dir.display()))?;
        if redist_meta.file_type().is_symlink() || !redist_meta.is_dir() {
            bail!(
                "GUAP_VCREDIST_DIR must be a non-symlink directory: {}",
                redist_dir.display()
            );
        }
        let canon_redist = fs::canonicalize(&redist_dir)
            .with_context(|| format!("failed canonicalizing GUAP_VCREDIST_DIR {}", redist_dir.display()))?;
        for candidate in [&redist_dir, &canon_redist] {
            let lower_dir = candidate.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
            if lower_dir.contains("\\system32") || lower_dir.contains("\\syswow64") {
                bail!(
                    "refusing to harvest Windows system DLLs from protected OS directory {}",
                    candidate.display()
                );
            }
        }
        for dll in RUNTIME_DLLS {
            let rel = PathBuf::from("llm").join(dll);
            let dst = out_dir.join(&rel);
            if dst.is_file() {
                continue;
            }
            let src = redist_dir.join(dll);
            if let Ok(meta) = fs::symlink_metadata(&src)
                && !meta.file_type().is_symlink()
                && meta.is_file()
            {
                fs::copy(&src, &dst).with_context(|| format!("failed copying Windows redist DLL {}", src.display()))?;
                staged_rel_paths.push(rel);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (out_dir, staged_rel_paths);
    }
    Ok(())
}

/// Assemble a self-contained `guap-portable` folder/USB layout with a cryptographic
/// SHA-256 + SHA-512 Merkle `CustodyManifest` (`portable-manifest.custody.json`).
pub fn create_portable_bundle(
    catalog: &SuiteCatalog,
    out_dir: &Path,
    guap_bin_dir: Option<&Path>,
    llama_server_bin: Option<&Path>,
    gguf_model: Option<&Path>,
    include_cuda: bool,
) -> anyhow::Result<BundleSummary> {
    create_portable_bundle_with_profile(
        catalog,
        out_dir,
        guap_bin_dir,
        llama_server_bin,
        gguf_model,
        include_cuda,
        TargetProfile::LiveHost,
    )
}

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
}

fn is_regular_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
}

/// Assemble a self-contained portable or Live-Boot-USB bundle for the requested [`TargetProfile`].
pub fn create_portable_bundle_with_profile(
    catalog: &SuiteCatalog,
    out_dir: &Path,
    guap_bin_dir: Option<&Path>,
    llama_server_bin: Option<&Path>,
    gguf_model: Option<&Path>,
    include_cuda: bool,
    target_profile: TargetProfile,
) -> anyhow::Result<BundleSummary> {
    if let Ok(meta) = fs::symlink_metadata(out_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!(
                "output path {} exists and is not a regular directory",
                out_dir.display()
            );
        }
        if fs::read_dir(out_dir)?.next().is_some() {
            bail!(
                "output directory {} is not empty; choose a fresh or empty directory so bundle verification does not fail on pre-existing files",
                out_dir.display()
            );
        }
    }
    fs::create_dir_all(out_dir.join("suites"))?;
    fs::create_dir_all(out_dir.join("llm").join("models"))?;
    fs::create_dir_all(out_dir.join("state"))?;

    let mut staged_rel_paths: Vec<PathBuf> = Vec::new();

    // 1. Marker file activating portable relative `state/` directory automatically
    let marker_rel = PathBuf::from("guap-portable.marker");
    fs::write(
        out_dir.join(&marker_rel),
        format!("guap-portable v{}\n", env!("CARGO_PKG_VERSION")),
    )?;
    staged_rel_paths.push(marker_rel);

    // 2. Copy flagship `guap`, `guap-mcp`, `guap-win32`, `guap-iced` binaries when present
    let resolved_bin_dir = match guap_bin_dir {
        Some(d) => Some(d.to_path_buf()),
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf)),
    };
    if let Some(ref bdir) = resolved_bin_dir {
        for base in ["guap", "guap-mcp", "guap-win32", "guap-iced"] {
            let fname = exe_name(base);
            let src = bdir.join(&fname);
            if is_regular_non_symlink_file(&src) {
                let rel = PathBuf::from(&fname);
                fs::copy(&src, out_dir.join(&rel))
                    .with_context(|| format!("failed copying {} into bundle", src.display()))?;
                staged_rel_paths.push(rel);
            }
        }
    }

    // 3. Copy discovered suite MCP binaries (and Python modules / metadata.json when present)
    let mut suites_bundled = Vec::new();
    let ws_root = catalog.config().workspace_root.as_deref();
    for suite in catalog.suites() {
        let Some(ref launch) = suite.launch else {
            continue;
        };
        validate_safe_bundle_segment(&suite.suite_id, "suite_id")?;
        let mut copied_suite = false;
        if suite.suite_id == "mail2mail" {
            // For `mail2mail`, `prefix_args[0]` is `<repo>/mail2mcp.py` when running from source;
            // when installed on PATH (`mail2mcp` / `mail2mcp.exe`), `prefix_args` is empty and
            // `launch.program` is copied directly.
            if let Some(script_str) = launch.prefix_args.first() {
                let script_path = PathBuf::from(script_str);
                if let Some(src_dir) = script_path.parent()
                    && is_regular_non_symlink_dir(src_dir)
                {
                    let dst_suite_dir = out_dir.join("suites").join("mail2mail");
                    fs::create_dir_all(&dst_suite_dir)?;
                    let entries = fs::read_dir(src_dir)
                        .with_context(|| format!("failed reading mail2mail source directory {}", src_dir.display()))?;
                    let mut py_files: Vec<PathBuf> = Vec::new();
                    for entry in entries {
                        let entry = entry.with_context(|| {
                            format!("failed iterating mail2mail source directory {}", src_dir.display())
                        })?;
                        let p = entry.path();
                        if p.extension().is_some_and(|x| x == "py") && is_regular_non_symlink_file(&p) {
                            py_files.push(p);
                        }
                    }
                    py_files.sort();
                    for py in py_files {
                        if let Some(name) = py.file_name() {
                            let rel = PathBuf::from("suites").join("mail2mail").join(name);
                            fs::copy(&py, out_dir.join(&rel))?;
                            staged_rel_paths.push(rel);
                        }
                    }
                    copied_suite = true;
                }
            } else if is_regular_non_symlink_file(&launch.program)
                && let Some(fname) = launch.program.file_name()
            {
                let dst_suite_dir = out_dir.join("suites").join("mail2mail");
                fs::create_dir_all(&dst_suite_dir)?;
                let rel = PathBuf::from("suites").join("mail2mail").join(fname);
                fs::copy(&launch.program, out_dir.join(&rel))
                    .with_context(|| format!("failed copying suite binary {}", launch.program.display()))?;
                staged_rel_paths.push(rel);
                copied_suite = true;
            }
        } else if is_regular_non_symlink_file(&launch.program)
            && let Some(fname) = launch.program.file_name()
        {
            let dst_suite_dir = out_dir.join("suites").join(&suite.suite_id);
            fs::create_dir_all(&dst_suite_dir)?;
            let rel = PathBuf::from("suites").join(&suite.suite_id).join(fname);
            fs::copy(&launch.program, out_dir.join(&rel))
                .with_context(|| format!("failed copying suite binary {}", launch.program.display()))?;
            staged_rel_paths.push(rel);
            copied_suite = true;
        }

        if copied_suite {
            suites_bundled.push(suite.suite_id.clone());
            if let Some(root) = ws_root
                && let Some(spec) = KNOWN_SUITES.iter().find(|s| s.suite_id == suite.suite_id)
            {
                let candidates: Vec<PathBuf> = if spec.suite_id == "mail2mail" {
                    vec![
                        root.join(spec.repo_dir).join("metadata.json"),
                        root.join("all2pst").join("metadata.json"),
                    ]
                } else {
                    vec![root.join(spec.repo_dir).join("metadata.json")]
                };
                if let Some(meta_src) = candidates.into_iter().find(|p| is_regular_non_symlink_file(p)) {
                    let meta_rel = PathBuf::from("suites").join(&suite.suite_id).join("metadata.json");
                    fs::copy(&meta_src, out_dir.join(&meta_rel))?;
                    staged_rel_paths.push(meta_rel);
                }
            }
        }
    }

    // 4. Optional offline `llama-server` (+ companion runtime DLLs) and GGUF drop-in
    if let Some(srv) = llama_server_bin {
        if !is_regular_non_symlink_file(srv) {
            bail!(
                "--llama-server must be an existing regular non-symlink file: {}",
                srv.display()
            );
        }
        let fname = exe_name("llama-server");
        let rel = PathBuf::from("llm").join(fname);
        fs::copy(srv, out_dir.join(&rel))?;
        staged_rel_paths.push(rel);

        if let Some(srv_dir) = srv.parent() {
            let entries = fs::read_dir(srv_dir)
                .with_context(|| format!("failed reading llama-server directory {}", srv_dir.display()))?;
            let mut libs: Vec<PathBuf> = Vec::new();
            for entry in entries {
                let entry =
                    entry.with_context(|| format!("failed iterating llama-server directory {}", srv_dir.display()))?;
                let p = entry.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| is_companion_llama_lib(n, include_cuda))
                    && is_regular_non_symlink_file(&p)
                {
                    libs.push(p);
                }
            }
            libs.sort();
            for lib in libs {
                if let Some(name) = lib.file_name() {
                    let lib_rel = PathBuf::from("llm").join(name);
                    fs::copy(&lib, out_dir.join(&lib_rel))
                        .with_context(|| format!("failed copying llama companion lib {}", lib.display()))?;
                    staged_rel_paths.push(lib_rel);
                }
            }
        }
        stage_windows_vc_runtime_dlls(out_dir, &mut staged_rel_paths)?;
    }
    if let Some(gguf) = gguf_model {
        if !is_regular_non_symlink_file(gguf) {
            bail!(
                "--gguf must be an existing regular non-symlink file: {}",
                gguf.display()
            );
        }
        let fname = gguf
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("invalid --gguf filename"))?;
        let rel = PathBuf::from("llm").join("models").join(fname);
        fs::copy(gguf, out_dir.join(&rel))?;
        staged_rel_paths.push(rel);
    }

    let llm_readme_rel = PathBuf::from("llm").join("README.txt");
    fs::write(
        out_dir.join(&llm_readme_rel),
        "GUAP Portable Offline LLM Runtime\n\
         ==================================\n\
         Place `llama-server.exe` (CPU or Vulkan build + companion ggml/llama DLLs) in `llm/`\n\
         and a quantized `.gguf` (e.g. `guap-admin-v0.1-q4_k_m.gguf` or `gemma-4-E4B-it-UD-Q4_K_XL.gguf`)\n\
         in `llm/models/`. When `guap ask` runs and `127.0.0.1:9931` is not already active,\n\
         `guap` automatically spawns the bundled `llama-server` on an ephemeral loopback port\n\
         (`127.0.0.1`) and terminates it cleanly on exit.\n",
    )?;
    staged_rel_paths.push(llm_readme_rel);

    // 5. Write portable `mcp.json` and `portable-info.json`
    let mcp_rel = PathBuf::from("mcp.json");
    let mcp_cmd = format!("./{}", exe_name("guap-mcp"));
    fs::write(
        out_dir.join(&mcp_rel),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "guap": {
                    "command": mcp_cmd,
                    "args": []
                }
            }
        }))?,
    )?;
    staged_rel_paths.push(mcp_rel);

    let info_rel = PathBuf::from("portable-info.json");
    let known_ids: Vec<&str> = KNOWN_SUITES.iter().map(|s| s.suite_id).collect();
    fs::write(
        out_dir.join(&info_rel),
        serde_json::to_vec_pretty(&json!({
            "bundle": "guap-portable",
            "version": env!("CARGO_PKG_VERSION"),
            "target_profile": target_profile,
            "forensic_lock": target_profile == TargetProfile::UsbForensics,
            "suites_bundled": suites_bundled,
            "known_suites": known_ids,
        }))?,
    )?;
    staged_rel_paths.push(info_rel);

    if target_profile == TargetProfile::UsbForensics {
        fs::create_dir_all(out_dir.join("profiles"))?;
        let live_prof_rel = PathBuf::from("profiles").join("live-host.toml");
        fs::write(out_dir.join(&live_prof_rel), LIVE_HOST_PROFILE_TOML)?;
        staged_rel_paths.push(live_prof_rel);

        let usb_prof_rel = PathBuf::from("profiles").join("usb-forensics.toml");
        fs::write(out_dir.join(&usb_prof_rel), USB_FORENSICS_PROFILE_TOML)?;
        staged_rel_paths.push(usb_prof_rel);
    }

    // 6. Deterministic sort + dual SHA-256 / SHA-512 Merkle CustodyManifest
    staged_rel_paths.sort();
    staged_rel_paths.dedup();

    let mut leaves = Vec::with_capacity(staged_rel_paths.len());
    for (idx, rel) in staged_rel_paths.iter().enumerate() {
        let (size_bytes, digest_256, digest_512) = hash_file_streaming_nofollow(&out_dir.join(rel))?;
        let norm_rel = rel.to_string_lossy().replace('\\', "/");
        leaves.push(CustodyLeaf {
            index: idx,
            path: norm_rel,
            size_bytes,
            sha256: digest_256,
            sha512: digest_512,
        });
    }

    let mut manifest = build_custody_manifest("guap.portable.bundle", env!("CARGO_PKG_VERSION"), leaves);
    manifest.target_profile = target_profile;
    let manifest_path = out_dir.join("portable-manifest.custody.json");
    write_custody_manifest_json(&manifest, &manifest_path)?;

    Ok(BundleSummary {
        output_dir: out_dir.display().to_string(),
        target_profile,
        copied_artifacts: manifest.artifact_count,
        total_bytes: manifest.total_bytes,
        suites_bundled,
        merkle_root_sha256: manifest.merkle_root_sha256,
        merkle_root_sha512: manifest.merkle_root_sha512,
        custody_manifest_path: manifest_path.display().to_string(),
    })
}

fn validate_safe_relative_leaf_path(raw: &str) -> Result<PathBuf, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(format!("unsafe manifest path '{raw}'"));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "unsafe traversal/non-normal component in manifest path '{raw}'"
            ));
        }
        if seg.contains(':') {
            return Err(format!("unsafe drive/stream-prefixed manifest path '{raw}'"));
        }
    }
    let rel = Path::new(raw);
    let mut normalized = PathBuf::new();
    let mut count = 0usize;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(format!("unsafe drive/stream-prefixed manifest path '{raw}'"));
                }
                normalized.push(seg);
                count += 1;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) | Component::CurDir => {
                return Err(format!(
                    "unsafe traversal/non-normal component in manifest path '{raw}'"
                ));
            }
        }
    }
    if count == 0 {
        return Err(format!("empty manifest path '{raw}'"));
    }
    Ok(normalized)
}

fn ensure_no_symlink_components(bundle_dir: &Path, rel: &Path, raw_label: &str) -> Result<(), String> {
    let mut current = bundle_dir.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        current.push(comp);
        let is_last = comps.peek().is_none();
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("{raw_label}: symlinks are forbidden in portable bundle"));
            }
            Ok(meta) => {
                if is_last && !meta.is_file() {
                    return Err(format!("{raw_label}: manifest entry is not a regular file"));
                }
                if !is_last && !meta.is_dir() {
                    return Err(format!("{raw_label}: parent component is not a directory"));
                }
            }
            Err(_) => {
                return Err(format!("{raw_label}: file missing"));
            }
        }
    }
    Ok(())
}

const MAX_BUNDLE_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BUNDLE_WALK_DEPTH: usize = 64;

fn validate_safe_bundle_segment(raw: &str, label: &str) -> anyhow::Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || !trimmed.as_bytes()[0].is_ascii_alphanumeric()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("invalid {label} '{raw}': must be a single safe ASCII path segment");
    }
    Ok(())
}

fn collect_bundle_disk_files(
    bundle_dir: &Path,
    rel_prefix: &Path,
    out: &mut BTreeSet<String>,
    symlink_violations: &mut Vec<String>,
) -> anyhow::Result<()> {
    let mut stack: Vec<(PathBuf, usize)> = vec![(rel_prefix.to_path_buf(), 0)];
    while let Some((cur_rel, depth)) = stack.pop() {
        if depth > MAX_BUNDLE_WALK_DEPTH {
            let norm = cur_rel.to_string_lossy().replace('\\', "/");
            symlink_violations.push(format!(
                "{norm}: directory nesting exceeds maximum allowed depth ({MAX_BUNDLE_WALK_DEPTH})"
            ));
            continue;
        }
        let dir = if cur_rel.as_os_str().is_empty() {
            bundle_dir.to_path_buf()
        } else {
            bundle_dir.join(&cur_rel)
        };
        let entries =
            fs::read_dir(&dir).with_context(|| format!("failed reading bundle directory {}", dir.display()))?;
        for entry_res in entries {
            let entry = entry_res?;
            let fname = entry.file_name();
            let rel = if cur_rel.as_os_str().is_empty() {
                PathBuf::from(&fname)
            } else {
                cur_rel.join(&fname)
            };
            let norm = rel.to_string_lossy().replace('\\', "/");
            // Always inspect symlink_metadata BEFORE exempting `state` or the manifest JSON so
            // symlinked `state/` or manifest replacements are detected and rejected.
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_symlink() {
                symlink_violations.push(format!("{norm}: symlinks are forbidden in portable bundle"));
                continue;
            }
            if norm == "state" && meta.is_dir() {
                continue;
            }
            if norm == "portable-manifest.custody.json" && meta.is_file() {
                continue;
            }
            if meta.is_dir() {
                stack.push((rel, depth + 1));
            } else {
                out.insert(norm);
            }
        }
    }
    Ok(())
}

/// Cryptographically verify every file and the dual SHA-256/SHA-512 Merkle roots of a `guap-portable` directory.
pub fn verify_portable_bundle(bundle_dir: &Path) -> anyhow::Result<BundleVerifyReport> {
    let manifest_path = bundle_dir.join("portable-manifest.custody.json");
    let manifest_meta = fs::symlink_metadata(&manifest_path)
        .with_context(|| format!("missing custody manifest at {}", manifest_path.display()))?;
    if manifest_meta.file_type().is_symlink() || !manifest_meta.is_file() {
        return Ok(BundleVerifyReport {
            bundle_dir: bundle_dir.display().to_string(),
            verified: false,
            checked_files: 0,
            mismatches: vec![
                "portable-manifest.custody.json: symlinks and non-regular manifest files are forbidden".to_string(),
            ],
            expected_merkle_sha256: String::new(),
            actual_merkle_sha256: String::new(),
        });
    }
    let manifest_file = open_regular_file_nofollow(&manifest_path)
        .with_context(|| format!("failed opening custody manifest at {}", manifest_path.display()))?;
    let mut raw_bytes = Vec::new();
    manifest_file
        .take(MAX_BUNDLE_MANIFEST_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .with_context(|| format!("failed reading custody manifest at {}", manifest_path.display()))?;
    if raw_bytes.len() as u64 > MAX_BUNDLE_MANIFEST_BYTES {
        return Ok(BundleVerifyReport {
            bundle_dir: bundle_dir.display().to_string(),
            verified: false,
            checked_files: 0,
            mismatches: vec![format!(
                "portable-manifest.custody.json: exceeds maximum allowed size ({MAX_BUNDLE_MANIFEST_BYTES} bytes)"
            )],
            expected_merkle_sha256: String::new(),
            actual_merkle_sha256: String::new(),
        });
    }
    let manifest: CustodyManifest = serde_json::from_slice(&raw_bytes)?;

    let mut mismatches = Vec::new();
    if let Err(err) = verify_custody_manifest_strict(&manifest) {
        mismatches.push(format!("custody manifest verification failed: {err}"));
    }
    let mut sha256_leaves = Vec::with_capacity(manifest.leaves.len());
    let mut sha512_leaves = Vec::with_capacity(manifest.leaves.len());
    let mut expected_paths = BTreeSet::new();
    let mut counted_bytes: u64 = 0;

    if manifest.artifact_count != manifest.leaves.len() {
        mismatches.push(format!(
            "artifact_count mismatch: manifest declares {}, found {} leaves",
            manifest.artifact_count,
            manifest.leaves.len()
        ));
    }

    for leaf in &manifest.leaves {
        let rel = match validate_safe_relative_leaf_path(&leaf.path) {
            Ok(p) => p,
            Err(reason) => {
                mismatches.push(reason);
                sha256_leaves.push(String::new());
                sha512_leaves.push(String::new());
                continue;
            }
        };
        let norm = rel.to_string_lossy().replace('\\', "/");
        if !expected_paths.insert(norm) {
            mismatches.push(format!("{}: duplicate manifest entry", leaf.path));
        }

        if let Err(reason) = ensure_no_symlink_components(bundle_dir, &rel, &leaf.path) {
            mismatches.push(reason);
            sha256_leaves.push(String::new());
            sha512_leaves.push(String::new());
            continue;
        }

        let target = bundle_dir.join(&rel);

        match hash_file_streaming_nofollow(&target) {
            Ok((size_bytes, actual_256, actual_512)) => {
                counted_bytes = counted_bytes.saturating_add(size_bytes);
                if size_bytes != leaf.size_bytes || actual_256 != leaf.sha256 || actual_512 != leaf.sha512 {
                    mismatches.push(format!("{}: hash or size mismatch", leaf.path));
                }
                sha256_leaves.push(actual_256);
                sha512_leaves.push(actual_512);
            }
            Err(_) => {
                mismatches.push(format!("{}: file unreadable", leaf.path));
                sha256_leaves.push(String::new());
                sha512_leaves.push(String::new());
            }
        }
    }

    if counted_bytes != manifest.total_bytes {
        mismatches.push(format!(
            "total_bytes mismatch: manifest declares {}, verified {}",
            manifest.total_bytes, counted_bytes
        ));
    }

    let mut disk_files = BTreeSet::new();
    let mut disk_symlinks = Vec::new();
    collect_bundle_disk_files(bundle_dir, Path::new(""), &mut disk_files, &mut disk_symlinks)?;
    mismatches.extend(disk_symlinks);
    for extra in disk_files.difference(&expected_paths) {
        mismatches.push(format!("{extra}: unmanifested extra file present in bundle"));
    }

    let actual_merkle_256 = compute_merkle_root_sha256(&sha256_leaves);
    let actual_merkle_512 = compute_merkle_root_sha512(&sha512_leaves);
    if actual_merkle_256 != manifest.merkle_root_sha256 {
        mismatches.push("SHA-256 Merkle root mismatch".to_string());
    }
    if actual_merkle_512 != manifest.merkle_root_sha512 {
        mismatches.push("SHA-512 Merkle root mismatch".to_string());
    }

    Ok(BundleVerifyReport {
        bundle_dir: bundle_dir.display().to_string(),
        verified: mismatches.is_empty(),
        checked_files: manifest.leaves.len(),
        mismatches,
        expected_merkle_sha256: manifest.merkle_root_sha256,
        actual_merkle_sha256: actual_merkle_256,
    })
}

#[cfg(test)]
mod tests {
    use guap_catalog::CatalogConfig;

    use super::*;

    #[test]
    fn filters_companion_llama_dlls_and_detects_tampering() {
        assert!(is_companion_llama_lib("ggml-base.dll", false));
        assert!(is_companion_llama_lib("llama-server-impl.dll", false));
        assert!(is_companion_llama_lib("llama.dll", false));
        assert!(is_companion_llama_lib("mtmd.dll", false));
        assert!(is_companion_llama_lib("vcruntime140.dll", false));
        assert!(is_companion_llama_lib("vcruntime140_1.dll", false));
        assert!(is_companion_llama_lib("msvcp140.dll", false));
        assert!(is_companion_llama_lib("vcomp140.dll", false));
        assert!(!is_companion_llama_lib("llama-bench-impl.dll", false));
        assert!(!is_companion_llama_lib("ggml-cuda.dll", false));
        assert!(is_companion_llama_lib("ggml-cuda.dll", true));
        // Linux versioned .so.* and libggml*/libmtmd* companion libraries
        assert!(is_companion_llama_lib("libllama.so", false));
        assert!(is_companion_llama_lib("libllama.so.0", false));
        assert!(is_companion_llama_lib("libggml.so.0", false));
        assert!(is_companion_llama_lib("libggml-cpu.so.0.9.4", false));
        assert!(is_companion_llama_lib("libmtmd.so.0", false));
        assert!(is_companion_llama_lib("libomp.so.5", false));
        assert!(!is_companion_llama_lib("libggml-cuda.so.0", false));
        assert!(is_companion_llama_lib("libggml-cuda.so.0", true));
        assert!(!is_companion_llama_lib("libllama.so.bak", false));

        let tmp = tempfile::tempdir().unwrap();
        let llm_src = tmp.path().join("llm_src");
        fs::create_dir_all(&llm_src).unwrap();
        let srv_path = llm_src.join(exe_name("llama-server"));
        fs::write(&srv_path, b"srv").unwrap();
        fs::write(llm_src.join("ggml-base.dll"), b"ggml-base").unwrap();
        fs::write(llm_src.join("llama-server-impl.dll"), b"srv-impl").unwrap();
        fs::write(llm_src.join("llama-bench-impl.dll"), b"bench-ignored").unwrap();
        fs::write(llm_src.join("ggml-cuda.dll"), b"cuda-ignored").unwrap();

        let gguf_path = tmp.path().join("demo.gguf");
        fs::write(&gguf_path, b"gguf").unwrap();

        let out_dir = tmp.path().join("bundle");
        let cat = SuiteCatalog::discover(CatalogConfig::offline());
        let summary = create_portable_bundle(&cat, &out_dir, None, Some(&srv_path), Some(&gguf_path), false).unwrap();
        assert!(summary.copied_artifacts >= 7);
        assert!(out_dir.join("llm").join("ggml-base.dll").is_file());
        assert!(out_dir.join("llm").join("llama-server-impl.dll").is_file());
        assert!(!out_dir.join("llm").join("llama-bench-impl.dll").exists());
        assert!(!out_dir.join("llm").join("ggml-cuda.dll").exists());

        let ok = verify_portable_bundle(&out_dir).unwrap();
        assert!(ok.verified);

        // Tampering with bundled DLL must fail Merkle verification
        fs::write(out_dir.join("llm").join("ggml-base.dll"), b"tampered").unwrap();
        let bad = verify_portable_bundle(&out_dir).unwrap();
        assert!(!bad.verified);
        assert!(!bad.mismatches.is_empty());

        // Restore valid DLL, then drop an unmanifested side-loaded DLL -> must fail verification
        fs::write(out_dir.join("llm").join("ggml-base.dll"), b"ggml-base").unwrap();
        assert!(verify_portable_bundle(&out_dir).unwrap().verified);
        fs::write(out_dir.join("llm").join("evil-sideload.dll"), b"evil").unwrap();
        let sideload = verify_portable_bundle(&out_dir).unwrap();
        assert!(!sideload.verified);
        assert!(sideload.mismatches.iter().any(|m| m.contains("evil-sideload.dll")));
        fs::remove_file(out_dir.join("llm").join("evil-sideload.dll")).unwrap();

        // Path traversal / absolute / inner dot / empty segment / ADS paths in manifest must be rejected
        assert!(validate_safe_relative_leaf_path("../escape.txt").is_err());
        assert!(validate_safe_relative_leaf_path("/etc/passwd").is_err());
        assert!(validate_safe_relative_leaf_path("C:/Windows/System32/cmd.exe").is_err());
        assert!(validate_safe_relative_leaf_path(r"llm\..\evil.dll").is_err());
        assert!(validate_safe_relative_leaf_path("llm/./ggml-base.dll").is_err());
        assert!(validate_safe_relative_leaf_path("llm//ggml-base.dll").is_err());
        assert!(validate_safe_relative_leaf_path("llm/ggml-base.dll:ads").is_err());
        assert!(validate_safe_relative_leaf_path("llm/ggml-base.dll").is_ok());
    }

    #[test]
    fn verify_portable_bundle_rejects_manifest_tampering_duplicates_traversal_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        // Multi-chunk (> 64 KiB) GGUF file verifies streaming hashing end-to-end
        let gguf_path = tmp.path().join("chunked.gguf");
        let gguf_data: Vec<u8> = (0..140_000usize)
            .map(|i| u8::try_from(i % 251).expect("mod 251 fits u8"))
            .collect();
        fs::write(&gguf_path, &gguf_data).unwrap();

        let out_dir = tmp.path().join("bundle");
        let cat = SuiteCatalog::discover(CatalogConfig::offline());
        create_portable_bundle(&cat, &out_dir, None, None, Some(&gguf_path), false).unwrap();
        assert!(verify_portable_bundle(&out_dir).unwrap().verified);

        let manifest_path = out_dir.join("portable-manifest.custody.json");
        let orig_manifest_raw = fs::read_to_string(&manifest_path).unwrap();
        let orig_manifest: CustodyManifest = serde_json::from_str(&orig_manifest_raw).unwrap();

        // 1. Tampered artifact_count
        let mut bad_count = orig_manifest.clone();
        bad_count.artifact_count += 1;
        write_custody_manifest_json(&bad_count, &manifest_path).unwrap();
        let rep = verify_portable_bundle(&out_dir).unwrap();
        assert!(!rep.verified);
        assert!(rep.mismatches.iter().any(|m| m.contains("artifact_count mismatch")));

        // 2. Tampered total_bytes
        let mut bad_bytes = orig_manifest.clone();
        bad_bytes.total_bytes += 42;
        write_custody_manifest_json(&bad_bytes, &manifest_path).unwrap();
        let rep = verify_portable_bundle(&out_dir).unwrap();
        assert!(!rep.verified);
        assert!(rep.mismatches.iter().any(|m| m.contains("total_bytes mismatch")));

        // 3. Duplicate leaf path (even if Merkle root and counts were recalculated by attacker)
        let mut dup_leaves = orig_manifest.leaves.clone();
        dup_leaves.push(orig_manifest.leaves[0].clone());
        let dup_manifest = build_custody_manifest("guap.portable.bundle", "0.1.0", dup_leaves);
        write_custody_manifest_json(&dup_manifest, &manifest_path).unwrap();
        let rep = verify_portable_bundle(&out_dir).unwrap();
        assert!(!rep.verified);
        assert!(rep.mismatches.iter().any(|m| m.contains("duplicate manifest entry")));

        // 4. Traversal leaf path pointing outside bundle
        let outside = tmp.path().join("outside_secret.txt");
        fs::write(&outside, b"secret").unwrap();
        let (sz, s256, s512) = hash_file_streaming_nofollow(&outside).unwrap();
        let mut trav_leaves = orig_manifest.leaves.clone();
        trav_leaves.push(CustodyLeaf {
            index: trav_leaves.len(),
            path: "../outside_secret.txt".to_string(),
            size_bytes: sz,
            sha256: s256,
            sha512: s512,
        });
        let trav_manifest = build_custody_manifest("guap.portable.bundle", "0.1.0", trav_leaves);
        write_custody_manifest_json(&trav_manifest, &manifest_path).unwrap();
        let rep = verify_portable_bundle(&out_dir).unwrap();
        assert!(!rep.verified);
        assert!(rep.mismatches.iter().any(|m| m.contains("unsafe traversal")));

        // 5. Tampered leaf metadata (non-sequential index or tampered metadata_merkle_root_sha256)
        let mut bad_meta_index = orig_manifest.clone();
        bad_meta_index.leaves[0].index = 99;
        write_custody_manifest_json(&bad_meta_index, &manifest_path).unwrap();
        let rep = verify_portable_bundle(&out_dir).unwrap();
        assert!(!rep.verified);
        assert!(
            rep.mismatches
                .iter()
                .any(|m| m.contains("custody manifest verification failed"))
        );

        let mut bad_meta_root = orig_manifest.clone();
        bad_meta_root.metadata_merkle_root_sha256 = Some("0".repeat(64));
        write_custody_manifest_json(&bad_meta_root, &manifest_path).unwrap();
        let rep = verify_portable_bundle(&out_dir).unwrap();
        assert!(!rep.verified);
        assert!(
            rep.mismatches
                .iter()
                .any(|m| m.contains("metadata_merkle_root_sha256 mismatch"))
        );

        // Stripping metadata_merkle_root_sha256 (downgrade attack) must also fail strict verification
        let mut stripped_meta = orig_manifest.clone();
        stripped_meta.metadata_merkle_root_sha256 = None;
        stripped_meta.custody_version = None;
        write_custody_manifest_json(&stripped_meta, &manifest_path).unwrap();
        let rep = verify_portable_bundle(&out_dir).unwrap();
        assert!(!rep.verified);
        assert!(
            rep.mismatches
                .iter()
                .any(|m| m.contains("custody manifest verification failed"))
        );

        // Restore valid manifest
        fs::write(&manifest_path, &orig_manifest_raw).unwrap();
        assert!(verify_portable_bundle(&out_dir).unwrap().verified);

        // 6. Symlinked file and symlinked parent directory must be rejected without following
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // Replace manifest-tracked file with symlink to outside file
            let readme_path = out_dir.join("llm").join("README.txt");
            let readme_backup = fs::read(&readme_path).unwrap();
            fs::remove_file(&readme_path).unwrap();
            symlink(&outside, &readme_path).unwrap();
            let rep = verify_portable_bundle(&out_dir).unwrap();
            assert!(!rep.verified);
            assert!(rep.mismatches.iter().any(|m| m.contains("symlinks are forbidden")));
            fs::remove_file(&readme_path).unwrap();
            fs::write(&readme_path, &readme_backup).unwrap();
            assert!(verify_portable_bundle(&out_dir).unwrap().verified);

            // Replace intermediate directory `llm` with symlink to an external mirror dir
            let external_llm = tmp.path().join("external_llm");
            fs::rename(out_dir.join("llm"), &external_llm).unwrap();
            symlink(&external_llm, out_dir.join("llm")).unwrap();
            let rep = verify_portable_bundle(&out_dir).unwrap();
            assert!(!rep.verified);
            assert!(rep.mismatches.iter().any(|m| m.contains("symlinks are forbidden")));
            fs::remove_file(out_dir.join("llm")).unwrap();
            fs::rename(&external_llm, out_dir.join("llm")).unwrap();
            assert!(verify_portable_bundle(&out_dir).unwrap().verified);

            // Replace `state/` with a symlink -> must fail verification
            let external_state = tmp.path().join("external_state");
            fs::create_dir_all(&external_state).unwrap();
            fs::remove_dir_all(out_dir.join("state")).unwrap();
            symlink(&external_state, out_dir.join("state")).unwrap();
            let rep = verify_portable_bundle(&out_dir).unwrap();
            assert!(!rep.verified);
            assert!(
                rep.mismatches
                    .iter()
                    .any(|m| m.contains("state") && m.contains("symlinks"))
            );
            fs::remove_file(out_dir.join("state")).unwrap();
            fs::create_dir_all(out_dir.join("state")).unwrap();
            assert!(verify_portable_bundle(&out_dir).unwrap().verified);

            // Replace portable-manifest.custody.json with symlink -> must fail verification
            let external_manifest = tmp.path().join("ext-manifest.json");
            fs::write(&external_manifest, &orig_manifest_raw).unwrap();
            fs::remove_file(&manifest_path).unwrap();
            symlink(&external_manifest, &manifest_path).unwrap();
            let rep = verify_portable_bundle(&out_dir).unwrap();
            assert!(!rep.verified);
            assert!(
                rep.mismatches
                    .iter()
                    .any(|m| m.contains("portable-manifest.custody.json"))
            );
            fs::remove_file(&manifest_path).unwrap();
            fs::write(&manifest_path, &orig_manifest_raw).unwrap();
            assert!(verify_portable_bundle(&out_dir).unwrap().verified);
        }

        // 7. Non-empty output directory is rejected cleanly; empty existing dir succeeds
        let nonempty = tmp.path().join("nonempty_bundle");
        fs::create_dir_all(&nonempty).unwrap();
        fs::write(nonempty.join("stale.txt"), b"leftover").unwrap();
        let err = create_portable_bundle(&cat, &nonempty, None, None, None, false)
            .expect_err("non-empty out_dir must be rejected");
        assert!(err.to_string().contains("not empty"));

        let empty_existing = tmp.path().join("empty_existing_bundle");
        fs::create_dir_all(&empty_existing).unwrap();
        create_portable_bundle(&cat, &empty_existing, None, None, None, false).unwrap();
        assert!(verify_portable_bundle(&empty_existing).unwrap().verified);

        // 8. Safe bundle segment validation rejects traversal / separators / colons
        for bad in ["../evil", "a/b", "a\\b", "C:evil", "", ".hidden"] {
            assert!(
                validate_safe_bundle_segment(bad, "suite_id").is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(validate_safe_bundle_segment("sys2rust", "suite_id").is_ok());

        // 9. Excessive directory depth fails closed cleanly without stack overflow
        let mut deep = empty_existing.join("deep_nest");
        for i in 0..=MAX_BUNDLE_WALK_DEPTH {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let deep_rep = verify_portable_bundle(&empty_existing).unwrap();
        assert!(!deep_rep.verified);
        assert!(
            deep_rep.mismatches.iter().any(|m| m.contains("maximum allowed depth")),
            "expected max depth violation, got: {:?}",
            deep_rep.mismatches
        );
    }
}
