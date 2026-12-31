#![forbid(unsafe_code)]

//! Loopback-enforced offline `llama-server` HTTP/1.1 client and 6-meta-tool
//! OpenAI-compatible IT administration agent loop (`#![forbid(unsafe_code)]`,
//! zero external HTTP crate dependencies).

use std::env;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use guap_mcp::McpServerRegistry;
use guap_router::RouterEngine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

pub const DEFAULT_LLAMA_ENDPOINT: &str = "http://127.0.0.1:9931/v1/chat/completions";
const MAX_HTTP_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_HTTP_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_TOOL_OUTPUT_BYTES: usize = 8 * 1024;
const MAX_LLAMA_STDERR_BYTES: usize = 16 * 1024;
const IO_POLL_SLICE: Duration = Duration::from_millis(250);

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Signal in-flight local LLM requests and ephemeral `llama-server` startup loops to abort
/// cooperatively so Rust destructors (`Drop`) reap child processes cleanly.
pub fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Returns `true` if cooperative shutdown has been requested (e.g., via Ctrl-C).
pub fn is_shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("privacy refusal: endpoint '{0}' is not a loopback address (GUAP requires 127.0.0.1 / ::1 / localhost)")]
    NonLoopbackEndpoint(String),

    #[error("invalid endpoint URL '{0}'")]
    InvalidEndpoint(String),

    #[error("local llama-server unreachable at {0}: {1}")]
    Unreachable(String, String),

    #[error("HTTP {0} from local llama-server: {1}")]
    HttpStatus(u16, String),

    #[error("malformed response from local llama-server: {0}")]
    MalformedResponse(String),

    #[error("interrupted by shutdown signal")]
    Interrupted,
}

#[derive(Debug, Clone)]
pub struct LlmClientConfig {
    pub chat_endpoint: String,
    pub model: String,
    pub max_steps: usize,
    pub timeout: Duration,
    /// Pass `chat_template_kwargs: { "enable_thinking": false }` for snappy local tool turns.
    pub fast_mode: bool,
}

impl Default for LlmClientConfig {
    fn default() -> Self {
        Self {
            chat_endpoint: std::env::var("GUAP_LLM_ENDPOINT").unwrap_or_else(|_| DEFAULT_LLAMA_ENDPOINT.to_string()),
            model: std::env::var("GUAP_LLM_MODEL").unwrap_or_else(|_| "auto".to_string()),
            max_steps: 6,
            timeout: Duration::from_secs(90),
            fast_mode: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmServerProbe {
    pub reachable: bool,
    pub endpoint: String,
    pub loaded_models: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallTrace {
    pub step: usize,
    pub tool_name: String,
    pub arguments: Value,
    pub succeeded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSessionResult {
    pub model: String,
    pub steps_taken: usize,
    pub tool_calls: Vec<ToolCallTrace>,
    pub pending_approval_cards: usize,
    pub answer: String,
}

#[derive(Debug, Clone)]
struct ParsedLoopbackUrl {
    host: String,
    port: u16,
    path: String,
}

fn parse_loopback_http_url(raw: &str) -> Result<ParsedLoopbackUrl, LlmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.is_ascii() || trimmed.bytes().any(|b| !(0x21..=0x7E).contains(&b) || b == b'#') {
        return Err(LlmError::InvalidEndpoint(trimmed.to_string()));
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| LlmError::InvalidEndpoint(trimmed.to_string()))?;

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() || !path.starts_with('/') || path.bytes().any(|b| !(0x21..=0x7E).contains(&b) || b == b'#')
    {
        return Err(LlmError::InvalidEndpoint(trimmed.to_string()));
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| LlmError::InvalidEndpoint(trimmed.to_string()))?;
        let h = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let p = if after.is_empty() {
            80
        } else if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| LlmError::InvalidEndpoint(trimmed.to_string()))?
        } else {
            return Err(LlmError::InvalidEndpoint(trimmed.to_string()));
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(LlmError::InvalidEndpoint(trimmed.to_string()));
        }
        let p = p_str
            .parse::<u16>()
            .map_err(|_| LlmError::InvalidEndpoint(trimmed.to_string()))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };

    if port == 0 {
        return Err(LlmError::InvalidEndpoint(trimmed.to_string()));
    }

    let is_loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    if !is_loopback {
        return Err(LlmError::NonLoopbackEndpoint(trimmed.to_string()));
    }

    Ok(ParsedLoopbackUrl {
        host,
        port,
        path: path.to_string(),
    })
}

fn derive_models_url(chat_endpoint: &str) -> String {
    let without_query = chat_endpoint.trim().split('?').next().unwrap_or("");
    let base = without_query.trim_end_matches('/');
    if let Some(prefix) = base.strip_suffix("/chat/completions") {
        format!("{prefix}/models")
    } else if let Some(prefix) = base.strip_suffix("/completions") {
        format!("{prefix}/models")
    } else if base.ends_with("/v1/models") {
        base.to_string()
    } else if base.ends_with("/v1") {
        format!("{base}/models")
    } else {
        format!("{base}/v1/models")
    }
}

fn format_host_header(url: &ParsedLoopbackUrl) -> String {
    if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        format!("{}:{}", url.host, url.port)
    }
}

fn write_all_with_deadline(
    stream: &mut TcpStream,
    mut buf: &[u8],
    deadline: Instant,
    addr_spec: &str,
) -> Result<(), LlmError> {
    while !buf.is_empty() {
        if is_shutdown_requested() {
            return Err(LlmError::Interrupted);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(LlmError::Unreachable(
                addr_spec.to_string(),
                "HTTP write timed out".to_string(),
            ));
        }
        let _ = stream.set_write_timeout(Some(remaining.min(IO_POLL_SLICE)));
        match stream.write(buf) {
            Ok(0) => {
                return Err(LlmError::Unreachable(
                    addr_spec.to_string(),
                    "connection closed while writing request".to_string(),
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return Err(LlmError::Unreachable(
                        addr_spec.to_string(),
                        "HTTP write timed out".to_string(),
                    ));
                }
            }
            Err(e) => return Err(LlmError::Unreachable(addr_spec.to_string(), e.to_string())),
        }
    }
    Ok(())
}

#[cfg(test)]
fn http_request(
    method: &str,
    url: &ParsedLoopbackUrl,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), LlmError> {
    http_request_with_auth(method, url, body, None, timeout)
}

fn http_request_with_auth(
    method: &str,
    url: &ParsedLoopbackUrl,
    body: Option<&[u8]>,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<(u16, Vec<u8>), LlmError> {
    if let Some(tok) = bearer_token
        && (tok.is_empty() || tok.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0))
    {
        return Err(LlmError::InvalidEndpoint("invalid bearer token header".to_string()));
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(LlmError::InvalidEndpoint(format!("invalid HTTP method '{method}'")));
    }
    if is_shutdown_requested() {
        return Err(LlmError::Interrupted);
    }

    let deadline = Instant::now() + timeout;
    let addr_spec = format_host_header(url);

    let mut addrs: Vec<SocketAddr> = addr_spec
        .to_socket_addrs()
        .map_err(|e| LlmError::Unreachable(addr_spec.clone(), e.to_string()))?
        .filter(|a| a.ip().is_loopback())
        .collect();
    if addrs.is_empty() {
        return Err(LlmError::NonLoopbackEndpoint(addr_spec));
    }
    // Prefer IPv4 loopback first (matches default llama-server bind `127.0.0.1`) while
    // keeping IPv6 `[::1]` fallback with a fair per-address connect budget so Windows
    // dual-stack `localhost` resolution (`[::1, 127.0.0.1]`) never burns the entire
    // deadline waiting on an unbound address family.
    addrs.sort_by_key(|a| !a.is_ipv4());
    addrs.dedup();

    let per_addr_cap = Duration::from_secs(3).min(timeout);
    let mut last_connect_err: Option<std::io::Error> = None;
    let mut connected_stream: Option<TcpStream> = None;
    for (idx, target) in addrs.iter().enumerate() {
        if is_shutdown_requested() {
            return Err(LlmError::Interrupted);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let remaining_addrs = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX);
        let per_try = if remaining_addrs > 1 {
            (remaining / remaining_addrs)
                .max(Duration::from_millis(1))
                .min(per_addr_cap)
        } else {
            remaining.min(per_addr_cap)
        };
        match TcpStream::connect_timeout(target, per_try) {
            Ok(s) => {
                connected_stream = Some(s);
                break;
            }
            Err(e) => last_connect_err = Some(e),
        }
    }
    let mut stream = connected_stream.ok_or_else(|| {
        let detail = last_connect_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "connection timed out".to_string());
        LlmError::Unreachable(addr_spec.clone(), detail)
    })?;

    let payload = body.unwrap_or(&[]);
    let host_header = format_host_header(url);
    let auth_header = match bearer_token {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let req_head = if body.is_some() {
        format!(
            "{method} {} HTTP/1.1\r\nHost: {host_header}\r\n{auth_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            url.path,
            payload.len()
        )
    } else {
        format!(
            "{method} {} HTTP/1.1\r\nHost: {host_header}\r\n{auth_header}Accept: application/json\r\nConnection: close\r\n\r\n",
            url.path
        )
    };

    write_all_with_deadline(&mut stream, req_head.as_bytes(), deadline, &addr_spec)?;
    if !payload.is_empty() {
        write_all_with_deadline(&mut stream, payload, deadline, &addr_spec)?;
    }
    let _ = stream.flush();

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut headers_parsed = false;
    let mut expected_total: Option<usize> = None;
    let mut error_cap: Option<usize> = None;
    let mut error_body_capped = false;
    let mut error_truncated = false;
    loop {
        if is_shutdown_requested() {
            return Err(LlmError::Interrupted);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(LlmError::Unreachable(addr_spec, "HTTP read timed out".to_string()));
        }
        let _ = stream.set_read_timeout(Some(remaining.min(IO_POLL_SLICE)));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > MAX_HTTP_RESPONSE_BYTES {
                    return Err(LlmError::MalformedResponse(
                        "HTTP response exceeded 32 MiB safety limit".to_string(),
                    ));
                }
                if !headers_parsed && let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    headers_parsed = true;
                    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
                    let status_code = hdr_str
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .and_then(|s| s.parse::<u16>().ok());
                    let is_error_status = status_code.is_some_and(|code| !(200..300).contains(&code));
                    let mut is_chunked = false;
                    let mut content_length: Option<usize> = None;
                    for line in hdr_str.lines().skip(1) {
                        let lower = line.to_ascii_lowercase();
                        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                            is_chunked = true;
                        } else if let Some(rest) = lower.strip_prefix("content-length:") {
                            let parsed_cl = rest.trim().parse::<usize>().map_err(|_| {
                                LlmError::MalformedResponse(format!("invalid Content-Length header '{}'", rest.trim()))
                            })?;
                            if let Some(prev) = content_length
                                && prev != parsed_cl
                            {
                                return Err(LlmError::MalformedResponse(
                                    "conflicting Content-Length headers".to_string(),
                                ));
                            }
                            content_length = Some(parsed_cl);
                        }
                    }
                    if is_error_status {
                        let cap = hdr_end.saturating_add(4).saturating_add(MAX_HTTP_ERROR_BODY_BYTES);
                        error_cap = Some(cap);
                        if !is_chunked && let Some(cl) = content_length {
                            let total = hdr_end.checked_add(4).and_then(|v| v.checked_add(cl));
                            if total.is_none_or(|t| t > cap) {
                                expected_total = Some(cap);
                                error_body_capped = true;
                            } else {
                                expected_total = total;
                            }
                        } else {
                            error_body_capped = true;
                        }
                    } else if !is_chunked && let Some(cl) = content_length {
                        // RFC 9112 §6.3: Transfer-Encoding: chunked overrides Content-Length.
                        let total = hdr_end
                            .checked_add(4)
                            .and_then(|v| v.checked_add(cl))
                            .ok_or_else(|| LlmError::MalformedResponse("Content-Length overflow".to_string()))?;
                        if total > MAX_HTTP_RESPONSE_BYTES {
                            return Err(LlmError::MalformedResponse(
                                "HTTP Content-Length exceeded 32 MiB safety limit".to_string(),
                            ));
                        }
                        expected_total = Some(total);
                    }
                }
                if let Some(cap) = error_cap
                    && raw.len() >= cap
                {
                    raw.truncate(cap);
                    if error_body_capped {
                        error_truncated = true;
                    }
                    break;
                }
                if let Some(total) = expected_total
                    && raw.len() >= total
                {
                    raw.truncate(total);
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if let Some(total) = expected_total
                    && raw.len() >= total
                {
                    raw.truncate(total);
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(LlmError::Unreachable(addr_spec, "HTTP read timed out".to_string()));
                }
            }
            Err(e) => {
                if let Some(total) = expected_total
                    && raw.len() >= total
                {
                    raw.truncate(total);
                    break;
                }
                return Err(LlmError::Unreachable(addr_spec, e.to_string()));
            }
        }
    }

    if !error_truncated
        && let Some(total) = expected_total
        && raw.len() < total
    {
        return Err(LlmError::MalformedResponse(format!(
            "truncated HTTP response body: expected {total} total bytes, received {}",
            raw.len()
        )));
    }

    parse_http_response(&raw, error_truncated)
}

fn parse_http_response(raw: &[u8], error_truncated: bool) -> Result<(u16, Vec<u8>), LlmError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| LlmError::MalformedResponse("missing HTTP header terminator".to_string()))?;
    let header_str = String::from_utf8_lossy(&raw[..header_end]);
    let body_bytes = &raw[header_end + 4..];

    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| LlmError::MalformedResponse("empty status line".to_string()))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| LlmError::MalformedResponse(format!("invalid status line '{status_line}'")))?;

    if error_truncated {
        let end = body_bytes.len().min(MAX_HTTP_ERROR_BODY_BYTES);
        return Ok((status_code, body_bytes[..end].to_vec()));
    }

    let is_chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let mut decoded = if is_chunked {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    if !(200..300).contains(&status_code) && decoded.len() > MAX_HTTP_ERROR_BODY_BYTES {
        decoded.truncate(MAX_HTTP_ERROR_BODY_BYTES);
    }
    Ok((status_code, decoded))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, LlmError> {
    let mut out = Vec::new();
    let mut saw_terminator = false;
    while let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") {
        let len_str = String::from_utf8_lossy(&input[..crlf]);
        let hex_part = len_str.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(LlmError::MalformedResponse(format!("invalid chunk size '{hex_part}'")));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| LlmError::MalformedResponse(format!("invalid chunk size '{hex_part}'")))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            saw_terminator = true;
            break;
        }
        if out
            .len()
            .checked_add(chunk_len)
            .is_none_or(|n| n > MAX_HTTP_RESPONSE_BYTES)
        {
            return Err(LlmError::MalformedResponse(
                "chunked body exceeded 32 MiB safety limit".to_string(),
            ));
        }
        let needed = chunk_len
            .checked_add(2)
            .ok_or_else(|| LlmError::MalformedResponse("chunk size overflow".to_string()))?;
        if input.len() < needed {
            return Err(LlmError::MalformedResponse("truncated chunked body".to_string()));
        }
        if &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(LlmError::MalformedResponse(
                "missing CRLF terminator after chunk payload".to_string(),
            ));
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[needed..];
    }
    if !saw_terminator {
        return Err(LlmError::MalformedResponse(
            "truncated chunked body: missing terminal 0-length chunk".to_string(),
        ));
    }
    Ok(out)
}

/// Probe whether local `llama-server` is online and list loaded model IDs.
pub fn probe_local_llama_server(chat_endpoint: &str, timeout: Duration) -> LlmServerProbe {
    probe_local_llama_server_with_auth(chat_endpoint, None, timeout)
}

fn probe_local_llama_server_with_auth(
    chat_endpoint: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> LlmServerProbe {
    if let Err(e) = parse_loopback_http_url(chat_endpoint) {
        return LlmServerProbe {
            reachable: false,
            endpoint: chat_endpoint.to_string(),
            loaded_models: Vec::new(),
            error: Some(e.to_string()),
        };
    }
    let models_url = derive_models_url(chat_endpoint);
    let parsed = match parse_loopback_http_url(&models_url) {
        Ok(u) => u,
        Err(e) => {
            return LlmServerProbe {
                reachable: false,
                endpoint: chat_endpoint.to_string(),
                loaded_models: Vec::new(),
                error: Some(e.to_string()),
            };
        }
    };

    match http_request_with_auth("GET", &parsed, None, bearer_token, timeout) {
        Ok((code, body)) if (200..300).contains(&code) => {
            let mut models = Vec::new();
            if let Ok(val) = serde_json::from_slice::<Value>(&body)
                && let Some(arr) = val.get("data").and_then(Value::as_array)
            {
                for item in arr {
                    if let Some(id) = item.get("id").and_then(Value::as_str) {
                        models.push(id.to_string());
                    }
                }
            }
            LlmServerProbe {
                reachable: true,
                endpoint: chat_endpoint.to_string(),
                loaded_models: models,
                error: None,
            }
        }
        Ok((code, body)) => LlmServerProbe {
            reachable: false,
            endpoint: chat_endpoint.to_string(),
            loaded_models: Vec::new(),
            error: Some(format!("HTTP {code}: {}", String::from_utf8_lossy(&body))),
        },
        Err(err) => LlmServerProbe {
            reachable: false,
            endpoint: chat_endpoint.to_string(),
            loaded_models: Vec::new(),
            error: Some(err.to_string()),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundledLlamaSpec {
    pub server_bin: PathBuf,
    pub model_gguf: PathBuf,
}

/// Discover a portable bundled `llama-server` + `.gguf` inside `<portable_root>/llm/`.
pub fn discover_bundled_llama_in_dir(portable_root: &Path) -> Option<BundledLlamaSpec> {
    let llm_dir = portable_root.join("llm");
    let bin_name = if cfg!(windows) {
        "llama-server.exe"
    } else {
        "llama-server"
    };
    let server_bin = llm_dir.join(bin_name);
    if !server_bin.is_file() {
        return None;
    }

    let models_dir = llm_dir.join("models");
    let mut ggufs: Vec<PathBuf> = Vec::new();
    for search_dir in [&models_dir, &llm_dir] {
        if let Ok(entries) = fs::read_dir(search_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("gguf"))
                        .unwrap_or(false)
                {
                    ggufs.push(p);
                }
            }
        }
    }
    ggufs.sort();
    ggufs.dedup();
    if ggufs.is_empty() {
        return None;
    }

    for pref in ["guap-admin", "gemma-4-e4b", "nemotron-3.5-bolt", "qwen3.5"] {
        if let Some(found) = ggufs.iter().find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.to_ascii_lowercase().contains(pref))
                .unwrap_or(false)
        }) {
            return Some(BundledLlamaSpec {
                server_bin,
                model_gguf: found.clone(),
            });
        }
    }

    Some(BundledLlamaSpec {
        server_bin,
        model_gguf: ggufs.remove(0),
    })
}

struct BundledLlamaGuard {
    child: Child,
    endpoint: String,
    api_key: String,
}

impl Drop for BundledLlamaGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn generate_ephemeral_api_key() -> Result<String, LlmError> {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).map_err(|e| {
        LlmError::Unreachable(
            "127.0.0.1".to_string(),
            format!("OS CSPRNG unavailable for ephemeral llama-server API key: {e}"),
        )
    })?;
    let mut hex = String::with_capacity(raw.len() * 2);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn start_ephemeral_bundled_llama(
    spec: &BundledLlamaSpec,
    ready_timeout: Duration,
) -> Result<BundledLlamaGuard, LlmError> {
    let port = TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| {
            LlmError::Unreachable(
                "127.0.0.1:0".to_string(),
                format!("failed allocating ephemeral loopback port for bundled llama-server: {e}"),
            )
        })?;
    let api_key = generate_ephemeral_api_key()?;
    let endpoint = format!("http://127.0.0.1:{port}/v1/chat/completions");

    let mut child = Command::new(&spec.server_bin)
        .args([
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "-m",
            &spec.model_gguf.display().to_string(),
            "-c",
            "16384",
            "--jinja",
        ])
        .env("LLAMA_API_KEY", &api_key)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| LlmError::Unreachable(endpoint.clone(), format!("failed spawning bundled llama-server: {e}")))?;

    let stderr_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        let capture = Arc::clone(&stderr_buf);
        thread::spawn(move || {
            let mut tmp = [0u8; 2048];
            loop {
                match pipe.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut guard = capture.lock().unwrap_or_else(|p| p.into_inner());
                        if guard.len() < MAX_LLAMA_STDERR_BYTES {
                            let avail = MAX_LLAMA_STDERR_BYTES - guard.len();
                            guard.extend_from_slice(&tmp[..n.min(avail)]);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
    });

    let mut guard = BundledLlamaGuard {
        child,
        endpoint: endpoint.clone(),
        api_key: api_key.clone(),
    };
    let deadline = Instant::now() + ready_timeout;
    while Instant::now() < deadline {
        if is_shutdown_requested() {
            return Err(LlmError::Interrupted);
        }
        if let Ok(Some(status)) = guard.child.try_wait() {
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            let err_bytes = stderr_buf.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let stderr_text = String::from_utf8_lossy(&err_bytes).trim().to_string();
            let detail = if stderr_text.is_empty() {
                format!("bundled llama-server exited early with {status}")
            } else {
                format!("bundled llama-server exited early with {status}: {stderr_text}")
            };
            return Err(LlmError::Unreachable(endpoint, detail));
        }
        let probe =
            probe_local_llama_server_with_auth(&guard.endpoint, Some(&guard.api_key), Duration::from_millis(800));
        if probe.reachable {
            return Ok(guard);
        }
        thread::sleep(Duration::from_millis(150));
    }

    drop(guard);
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    let err_bytes = stderr_buf.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let stderr_text = String::from_utf8_lossy(&err_bytes).trim().to_string();
    let detail = if stderr_text.is_empty() {
        "bundled llama-server did not become ready within timeout".to_string()
    } else {
        format!("bundled llama-server did not become ready within timeout (stderr: {stderr_text})")
    };
    Err(LlmError::Unreachable(endpoint, detail))
}

fn bound_tool_output_json(val: &Value, max_bytes: usize) -> String {
    let serialized = serde_json::to_string(val).unwrap_or_default();
    if serialized.len() <= max_bytes {
        return serialized;
    }
    let build = |end: usize| {
        json!({
            "truncated": true,
            "original_bytes": serialized.len(),
            "excerpt": &serialized[..end],
        })
        .to_string()
    };
    let empty = build(0);
    if empty.len() >= max_bytes {
        if empty.len() <= max_bytes {
            return empty;
        }
        let minimal = json!({ "truncated": true }).to_string();
        if minimal.len() <= max_bytes {
            return minimal;
        }
        return if max_bytes >= 2 {
            "{}".to_string()
        } else {
            String::new()
        };
    }
    // Binary-search the longest valid UTF-8 prefix whose JSON-escaped wrapper still fits <= max_bytes.
    let mut lo = 0usize;
    let mut hi = serialized.len().min(max_bytes);
    while lo < hi {
        let mid_raw = lo + (hi - lo).div_ceil(2);
        let mut mid = mid_raw;
        while mid > lo && !serialized.is_char_boundary(mid) {
            mid -= 1;
        }
        if mid == lo {
            let mut next = mid_raw;
            while next < hi && !serialized.is_char_boundary(next) {
                next += 1;
            }
            if next == hi && !serialized.is_char_boundary(next) {
                break;
            }
            mid = next;
        }
        if build(mid).len() <= max_bytes {
            lo = mid;
        } else {
            hi = mid - 1;
            while hi > lo && !serialized.is_char_boundary(hi) {
                hi -= 1;
            }
        }
    }
    build(lo)
}

fn parse_tool_call_arguments(raw_args: Value) -> Result<Value, String> {
    match raw_args {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(json!({}))
            } else {
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(v @ Value::Object(_)) => Ok(v),
                    Ok(_) => Err("tool call arguments JSON must decode to an object".to_string()),
                    Err(e) => Err(format!("malformed tool call arguments JSON: {e}")),
                }
            }
        }
        Value::Object(_) => Ok(raw_args),
        Value::Null => Ok(json!({})),
        other => Err(format!(
            "tool call arguments must be a JSON object or string, got {other}"
        )),
    }
}

pub struct LocalAdminAgent {
    config: LlmClientConfig,
    router: Arc<RouterEngine>,
    mcp: McpServerRegistry,
}

impl LocalAdminAgent {
    pub fn new(config: LlmClientConfig, router: Arc<RouterEngine>) -> Self {
        let mcp = RouterEngine::build_mcp_registry(Arc::clone(&router));
        Self { config, router, mcp }
    }

    pub fn ask(&self, question: &str) -> Result<AgentSessionResult, LlmError> {
        // Validate the configured endpoint BEFORE attempting bundled llama-server fallback
        // so non-loopback or malformed URLs always fail explicitly instead of silently falling back.
        let _ = parse_loopback_http_url(&self.config.chat_endpoint)?;

        let mut active_endpoint = self.config.chat_endpoint.clone();
        let mut initial_probe = probe_local_llama_server(&active_endpoint, Duration::from_secs(2));
        let bundled_guard = if !initial_probe.reachable {
            if let Ok(exe) = env::current_exe()
                && let Some(exe_dir) = exe.parent()
                && let Some(spec) = discover_bundled_llama_in_dir(exe_dir)
            {
                let guard = start_ephemeral_bundled_llama(&spec, Duration::from_secs(60))?;
                active_endpoint = guard.endpoint.clone();
                initial_probe =
                    probe_local_llama_server_with_auth(&active_endpoint, Some(&guard.api_key), Duration::from_secs(2));
                Some(guard)
            } else {
                None
            }
        } else {
            None
        };
        let active_bearer = bundled_guard.as_ref().map(|g| g.api_key.as_str());

        let parsed_url = parse_loopback_http_url(&active_endpoint)?;
        let resolved_model = self.select_model_id(&initial_probe);
        let openai_tools = self.build_openai_tools_spec();

        let system_prompt = "You are GUAP, a strictly local, privacy-preserving IT administration assistant running on this machine.\n\
            Follow these rules:\n\
            1. Prefer running `guap_run_runbook` or `guap_host_summary` first for system triage.\n\
            2. Use `guap_find_tools` to discover specific read-only or remediation tools across the 10 GUAP suites before calling `guap_call_readonly` or `guap_stage_fix`.\n\
            3. NEVER claim you modified the system directly: any fix MUST be staged via `guap_stage_fix` with a clear `rationale` and `rollback_hint`, which creates a human Approval Card (`guap approvals approve <card_id>`).\n\
            4. Be concise, cite concrete findings, and list any staged Approval Card IDs.";

        let mut messages: Vec<Value> = vec![
            json!({ "role": "system", "content": system_prompt }),
            json!({ "role": "user", "content": question }),
        ];

        let mut traces = Vec::new();
        let max_steps = self.config.max_steps.clamp(1, 12);

        for step in 1..=max_steps {
            if is_shutdown_requested() {
                return Err(LlmError::Interrupted);
            }
            let mut req_body = json!({
                "model": resolved_model,
                "messages": messages,
                "tools": openai_tools,
                "tool_choice": "auto",
                "temperature": 0.1
            });
            if self.config.fast_mode
                && let Some(obj) = req_body.as_object_mut()
            {
                obj.insert("chat_template_kwargs".to_string(), json!({ "enable_thinking": false }));
            }

            let body_bytes = serde_json::to_vec(&req_body).map_err(|e| LlmError::MalformedResponse(e.to_string()))?;
            let (status, resp_bytes) = http_request_with_auth(
                "POST",
                &parsed_url,
                Some(&body_bytes),
                active_bearer,
                self.config.timeout,
            )?;
            if !(200..300).contains(&status) {
                return Err(LlmError::HttpStatus(
                    status,
                    String::from_utf8_lossy(&resp_bytes).to_string(),
                ));
            }

            let parsed: Value = serde_json::from_slice(&resp_bytes)
                .map_err(|e| LlmError::MalformedResponse(format!("invalid JSON: {e}")))?;
            let message = parsed
                .get("choices")
                .and_then(Value::as_array)
                .and_then(|c| c.first())
                .and_then(|c| c.get("message"))
                .cloned()
                .ok_or_else(|| LlmError::MalformedResponse("missing choices[0].message".to_string()))?;

            let tool_calls = message
                .get("tool_calls")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            if tool_calls.is_empty() {
                let content = message
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let pending = self.router.count_pending_cards().unwrap_or(0);
                return Ok(AgentSessionResult {
                    model: resolved_model,
                    steps_taken: step,
                    tool_calls: traces,
                    pending_approval_cards: pending,
                    answer: content,
                });
            }

            messages.push(message);

            for tc in tool_calls {
                let call_id = tc.get("id").and_then(Value::as_str).unwrap_or("call_1").to_string();
                let fn_obj = tc.get("function").cloned().unwrap_or(Value::Null);
                let fn_name = fn_obj.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                let raw_args = fn_obj.get("arguments").cloned().unwrap_or_else(|| json!("{}"));

                let (succeeded, recorded_args, tool_output) = match parse_tool_call_arguments(raw_args) {
                    Ok(parsed_args) => match self.mcp.dispatch(&fn_name, &parsed_args) {
                        Ok(val) => (true, parsed_args, val),
                        Err(rpc_err) => (
                            false,
                            parsed_args,
                            json!({ "error": rpc_err.message, "code": rpc_err.code }),
                        ),
                    },
                    Err(parse_err) => (false, Value::Null, json!({ "error": parse_err, "code": -32602 })),
                };

                traces.push(ToolCallTrace {
                    step,
                    tool_name: fn_name.clone(),
                    arguments: recorded_args,
                    succeeded,
                });

                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": call_id,
                    "name": fn_name,
                    "content": bound_tool_output_json(&tool_output, MAX_TOOL_OUTPUT_BYTES),
                }));
            }
        }

        let pending = self.router.count_pending_cards().unwrap_or(0);
        Ok(AgentSessionResult {
            model: resolved_model,
            steps_taken: max_steps,
            tool_calls: traces,
            pending_approval_cards: pending,
            answer:
                "Reached maximum local tool-calling step limit; inspect captured findings and staged Approval Cards."
                    .to_string(),
        })
    }

    fn select_model_id(&self, probe: &LlmServerProbe) -> String {
        if !self.config.model.trim().is_empty() && !self.config.model.eq_ignore_ascii_case("auto") {
            return self.config.model.clone();
        }
        let chat_models: Vec<String> = probe
            .loaded_models
            .iter()
            .filter(|m| !m.to_ascii_lowercase().contains("embed"))
            .cloned()
            .collect();
        for pref in ["guap-admin", "gemma-4-e4b", "nemotron-3.5-bolt", "qwen3.5"] {
            if let Some(found) = chat_models.iter().find(|m| m.to_ascii_lowercase().contains(pref)) {
                return found.clone();
            }
        }
        chat_models
            .into_iter()
            .next()
            .unwrap_or_else(|| "guap-admin-local".to_string())
    }

    fn build_openai_tools_spec(&self) -> Value {
        let mcp_tools = self.mcp.list_tools();
        let mut out = Vec::new();
        if let Some(arr) = mcp_tools.as_array() {
            for item in arr {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let desc = item.get("description").and_then(Value::as_str).unwrap_or("");
                let params = item
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                out.push(json!({
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": desc,
                        "parameters": params,
                    }
                }));
            }
        }
        Value::Array(out)
    }
}

#[cfg(test)]
mod tests {
    use guap_catalog::{CatalogConfig, SuiteCatalog};
    use guap_router::RouterConfig;
    use guap_runbooks::RunbookEngine;

    use super::*;

    #[test]
    fn discovers_bundled_portable_llama_and_prefers_guap_admin_gguf() {
        let tmp = tempfile::tempdir().unwrap();
        let llm_dir = tmp.path().join("llm");
        let models_dir = llm_dir.join("models");
        fs::create_dir_all(&models_dir).unwrap();

        let bin_name = if cfg!(windows) {
            "llama-server.exe"
        } else {
            "llama-server"
        };
        fs::write(llm_dir.join(bin_name), b"stub-llama-server").unwrap();
        fs::write(models_dir.join("other-model-q4.gguf"), b"gguf-1").unwrap();
        fs::write(models_dir.join("guap-admin-v0.1-q4_k_m.gguf"), b"gguf-2").unwrap();

        let spec = discover_bundled_llama_in_dir(tmp.path()).expect("should discover bundled llama");
        assert!(
            spec.model_gguf
                .file_name()
                .unwrap()
                .to_string_lossy()
                .contains("guap-admin")
        );
    }

    #[test]
    fn rejects_any_non_loopback_endpoint() {
        let err = parse_loopback_http_url("http://api.openai.com/v1/chat/completions")
            .expect_err("external host must be blocked");
        assert!(err.to_string().contains("privacy refusal"));

        let err_ip = parse_loopback_http_url("http://192.168.1.50:9931/v1/chat/completions")
            .expect_err("LAN IP must be blocked");
        assert!(err_ip.to_string().contains("privacy refusal"));

        assert!(parse_loopback_http_url("http://127.0.0.1:9931/v1/chat/completions").is_ok());
        assert!(parse_loopback_http_url("http://localhost:9931/v1/chat/completions").is_ok());
        let ipv6 = parse_loopback_http_url("http://[::1]:9931/v1/chat/completions").expect("valid IPv6 loopback");
        assert_eq!(format_host_header(&ipv6), "[::1]:9931");

        // Reject HTTP CRLF smuggling, whitespace, fragments, unbracketed IPv6, port 0, and malformed IPv6 authority
        assert!(parse_loopback_http_url("http://127.0.0.1:9931/v1/x\r\nHost: evil").is_err());
        assert!(parse_loopback_http_url("http://127.0.0.1:9931/v1/x HTTP/1.1").is_err());
        assert!(parse_loopback_http_url("http://127.0.0.1:9931/v1/x#frag").is_err());
        assert!(parse_loopback_http_url("http://[::1]garbage/v1/chat/completions").is_err());
        assert!(parse_loopback_http_url("http://::1:9931/v1/chat/completions").is_err());
        assert!(parse_loopback_http_url("http://127.0.0.1:0/v1/chat/completions").is_err());

        assert_eq!(
            derive_models_url("http://127.0.0.1:9931"),
            "http://127.0.0.1:9931/v1/models"
        );
        assert_eq!(
            derive_models_url("http://127.0.0.1:9931/"),
            "http://127.0.0.1:9931/v1/models"
        );
        assert_eq!(
            derive_models_url("http://127.0.0.1:9931/v1"),
            "http://127.0.0.1:9931/v1/models"
        );
        assert_eq!(
            derive_models_url("http://127.0.0.1:9931/v1/"),
            "http://127.0.0.1:9931/v1/models"
        );
        assert_eq!(
            derive_models_url("http://127.0.0.1:9931/v1/chat/completions/"),
            "http://127.0.0.1:9931/v1/models"
        );
        assert_eq!(
            derive_models_url("http://[::1]:9931/v1/chat/completions"),
            "http://[::1]:9931/v1/models"
        );

        // LocalAdminAgent::ask must immediately refuse non-loopback or CRLF endpoints before any fallback
        let tmp = tempfile::tempdir().unwrap();
        let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
        let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());

        let non_loopback_agent = LocalAdminAgent::new(
            LlmClientConfig {
                chat_endpoint: "http://api.openai.com/v1/chat/completions".to_string(),
                model: "auto".to_string(),
                max_steps: 2,
                timeout: Duration::from_secs(2),
                fast_mode: true,
            },
            Arc::clone(&router),
        );
        assert!(matches!(
            non_loopback_agent.ask("hello"),
            Err(LlmError::NonLoopbackEndpoint(_))
        ));

        let crlf_agent = LocalAdminAgent::new(
            LlmClientConfig {
                chat_endpoint: "http://127.0.0.1:9931/v1/chat\r\nX-Evil: 1".to_string(),
                model: "auto".to_string(),
                max_steps: 2,
                timeout: Duration::from_secs(2),
                fast_mode: true,
            },
            router,
        );
        assert!(matches!(crlf_agent.ask("hello"), Err(LlmError::InvalidEndpoint(_))));

        // Verify bracketed IPv6 Host header on wire when IPv6 loopback is available
        if let Ok(listener) = TcpListener::bind("[::1]:0") {
            let port = listener.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap();
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = br#"{"data":[{"id":"ipv6-test-model"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
                req_text
            });
            let probe = probe_local_llama_server(
                &format!("http://[::1]:{port}/v1/chat/completions"),
                Duration::from_secs(2),
            );
            let raw_req = handle.join().unwrap();
            assert!(probe.reachable);
            assert!(raw_req.contains(&format!("Host: [::1]:{port}\r\n")));
        }
    }

    fn drain_http_request(stream: &mut TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        let mut needed: Option<usize> = None;
        loop {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if needed.is_none()
                        && let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let hdr = String::from_utf8_lossy(&buf[..hdr_end]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        needed = Some(hdr_end + 4 + cl);
                    }
                    if let Some(total) = needed
                        && buf.len() >= total
                    {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn executes_multi_turn_tool_loop_and_stages_approval_card_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_handle = thread::spawn(move || {
            // Request 1: GET /v1/models
            if let Ok((mut s1, _)) = listener.accept() {
                drain_http_request(&mut s1);
                let body = serde_json::to_vec(&json!({
                    "data": [{ "id": "mock-gemma-4-e4b" }]
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = s1.write_all(resp.as_bytes());
                let _ = s1.write_all(&body);
                let _ = s1.flush();
            }

            // Request 2: Turn 1 chat completion -> requests guap_stage_fix
            if let Ok((mut s2, _)) = listener.accept() {
                drain_http_request(&mut s2);
                let body = serde_json::to_vec(&json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": null,
                            "tool_calls": [{
                                "id": "call_stage_1",
                                "type": "function",
                                "function": {
                                    "name": "guap_stage_fix",
                                    "arguments": "{\"tool\":\"sys2rust/hw_service_control\",\"arguments\":{\"target\":\"Fax\"},\"rationale\":\"Disable unused Fax service\",\"rollback_hint\":\"Set back to Manual\"}"
                                }
                            }]
                        }
                    }]
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = s2.write_all(resp.as_bytes());
                let _ = s2.write_all(&body);
                let _ = s2.flush();
            }

            // Request 3: Turn 2 chat completion -> final summary
            if let Ok((mut s3, _)) = listener.accept() {
                drain_http_request(&mut s3);
                let body = serde_json::to_vec(&json!({
                    "choices": [{
                        "message": {
                            "role": "assistant",
                            "content": "I ran a dry-run preview and staged an Approval Card to disable the Fax service."
                        }
                    }]
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = s3.write_all(resp.as_bytes());
                let _ = s3.write_all(&body);
                let _ = s3.flush();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let cat = Arc::new(SuiteCatalog::discover(CatalogConfig::offline()));
        let rb = Arc::new(RunbookEngine::new(Arc::clone(&cat)));
        let router = Arc::new(RouterEngine::new(RouterConfig::ephemeral(tmp.path().to_path_buf()), cat, rb).unwrap());

        let agent = LocalAdminAgent::new(
            LlmClientConfig {
                chat_endpoint: format!("http://127.0.0.1:{port}/v1/chat/completions"),
                model: "auto".to_string(),
                max_steps: 4,
                timeout: Duration::from_secs(5),
                fast_mode: true,
            },
            Arc::clone(&router),
        );

        let result = agent.ask("Please stage disabling the unused Fax service.").unwrap();
        server_handle.join().unwrap();

        assert_eq!(result.model, "mock-gemma-4-e4b");
        assert_eq!(result.steps_taken, 2);
        assert_eq!(result.tool_calls.len(), 1);
        assert!(result.tool_calls[0].succeeded);
        assert_eq!(result.pending_approval_cards, 1);
        assert!(result.answer.contains("Approval Card"));
    }

    #[test]
    fn http_client_guards_overflow_chunked_truncation_deadlines_and_tool_bounds() {
        // 1. Chunked decoder rejects truncated stream missing terminal 0\r\n and signed/non-hex sizes, accepts valid stream
        assert!(decode_chunked_body(b"5\r\nhello\r\n").is_err());
        assert!(decode_chunked_body(b"5\r\nhello").is_err());
        assert!(decode_chunked_body(b"+5\r\nhello\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"-1\r\n\r\n0\r\n\r\n").is_err());
        assert_eq!(
            decode_chunked_body(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n").unwrap(),
            b"hello world"
        );

        // 1b. Non-2xx HTTP error bodies are capped at MAX_HTTP_ERROR_BODY_BYTES (64 KiB)
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let h = thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    drain_http_request(&mut s);
                    let body = vec![b'E'; MAX_HTTP_ERROR_BODY_BYTES + 4096];
                    let hdr = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(&body);
                }
            });
            let url = parse_loopback_http_url(&format!("http://127.0.0.1:{port}/v1/models")).unwrap();
            let (status, body) = http_request("GET", &url, None, Duration::from_secs(2)).unwrap();
            assert_eq!(status, 500);
            assert_eq!(body.len(), MAX_HTTP_ERROR_BODY_BYTES);
            h.join().unwrap();
        }

        // 2. Content-Length overflow (usize::MAX) and oversized Content-Length are rejected without panic
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let h = thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    drain_http_request(&mut s);
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", usize::MAX);
                    let _ = s.write_all(resp.as_bytes());
                }
            });
            let url = parse_loopback_http_url(&format!("http://127.0.0.1:{port}/v1/models")).unwrap();
            let err = http_request("GET", &url, None, Duration::from_secs(2)).expect_err("must reject overflow");
            assert!(matches!(err, LlmError::MalformedResponse(_)));
            h.join().unwrap();
        }

        // 3. Transfer-Encoding: chunked overrides Content-Length
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let h = thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    drain_http_request(&mut s);
                    let body = br#"{"data":[{"id":1}]}"#;
                    let chunked = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                        body.len(),
                        std::str::from_utf8(body).unwrap()
                    );
                    let _ = s.write_all(chunked.as_bytes());
                }
            });
            let url = parse_loopback_http_url(&format!("http://localhost:{port}/v1/models")).unwrap();
            let (status, body) = http_request("GET", &url, None, Duration::from_secs(2)).unwrap();
            assert_eq!(status, 200);
            assert_eq!(body, br#"{"data":[{"id":1}]}"#);
            h.join().unwrap();
        }

        // 4. Overall deadline bounds slow-drip server
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let h = thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    drain_http_request(&mut s);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
                    for _ in 0..12 {
                        if s.write_all(b"a").is_err() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(120));
                    }
                }
            });
            let url = parse_loopback_http_url(&format!("http://127.0.0.1:{port}/v1/models")).unwrap();
            let started = Instant::now();
            let err = http_request("GET", &url, None, Duration::from_millis(450))
                .expect_err("slow-drip response must exceed overall deadline");
            assert!(matches!(err, LlmError::Unreachable(_, _)));
            assert!(started.elapsed() < Duration::from_secs(2));
            h.join().unwrap();
        }

        // 5. Malformed tool-call JSON is rejected instead of coerced to {}
        assert!(parse_tool_call_arguments(json!("{not valid json")).is_err());
        assert!(parse_tool_call_arguments(json!("[1, 2, 3]")).is_err());
        assert_eq!(parse_tool_call_arguments(json!("{\"a\":1}")).unwrap(), json!({"a": 1}));

        // 6. Oversized tool outputs are bounded strictly by UTF-8 bytes even with heavy JSON escaping
        let huge = json!({ "blob": "🚀".repeat(5000) });
        let bounded = bound_tool_output_json(&huge, 512);
        assert!(bounded.len() <= 512, "bounded tool output was {} bytes", bounded.len());
        let parsed: Value = serde_json::from_str(&bounded).unwrap();
        assert_eq!(parsed["truncated"], json!(true));

        let escaped = json!({ "blob": "\"\\\u{0007}".repeat(2000) });
        for limit in [512, 96, 20, 2] {
            let bounded_esc = bound_tool_output_json(&escaped, limit);
            assert!(
                bounded_esc.len() <= limit,
                "escaped tool output exceeded {limit} bytes: {}",
                bounded_esc.len()
            );
            let _: Value = serde_json::from_str(&bounded_esc).expect("bounded output must remain valid JSON");
        }
        let parsed_esc: Value = serde_json::from_str(&bound_tool_output_json(&escaped, 512)).unwrap();
        assert_eq!(parsed_esc["truncated"], json!(true));
    }

    #[test]
    fn ephemeral_api_key_is_256_bit_hex_and_sent_as_bearer() {
        let k1 = generate_ephemeral_api_key().unwrap();
        let k2 = generate_ephemeral_api_key().unwrap();
        assert_eq!(k1.len(), 64);
        assert!(k1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(k1, k2);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_hdr = format!("authorization: bearer {k1}");
        let h = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            let body = br#"{"data":[{"id":"auth-model"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(body);
            req
        });
        let probe = probe_local_llama_server_with_auth(
            &format!("http://127.0.0.1:{port}/v1/chat/completions"),
            Some(&k1),
            Duration::from_secs(2),
        );
        assert!(probe.reachable);
        let req_text = h.join().unwrap();
        assert!(
            req_text.contains(&expected_hdr),
            "expected bearer auth header in request: {req_text}"
        );
    }

    #[test]
    fn start_ephemeral_bundled_llama_fails_fast_on_early_exit_with_stderr() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            let fake_srv = tmp.path().join("fake-llama-server");
            fs::write(&fake_srv, "#!/bin/sh\necho 'missing model weights' >&2\nexit 42\n").unwrap();
            let mut perms = fs::metadata(&fake_srv).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&fake_srv, perms).unwrap();
            let gguf = tmp.path().join("fake.gguf");
            fs::write(&gguf, b"gguf").unwrap();

            let spec = BundledLlamaSpec {
                server_bin: fake_srv,
                model_gguf: gguf,
            };
            let t0 = Instant::now();
            let err = start_ephemeral_bundled_llama(&spec, Duration::from_secs(30))
                .err()
                .expect("early exit must fail immediately");
            assert!(
                t0.elapsed() < Duration::from_secs(5),
                "took too long: {:?}",
                t0.elapsed()
            );
            assert!(
                err.to_string().contains("missing model weights"),
                "stderr should be captured in error: {err}"
            );
        }
    }
}
