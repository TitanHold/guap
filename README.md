# GUAP — Generalized Utility & Administration Platform

> [!WARNING]
> **Status: Active Development — Not Ready for Public Use.** GUAP is currently under active development; APIs, CLI flags, profiles, and packaging formats are subject to change and are not yet ready for production or public use.

**`guap`** is the flagship single-machine, pure-Rust offline AI + human IT administration appliance for the [GUAP ecosystem](https://guap.ca/guap/). It federates all **10 GUAP domain suites (`326` MCP tools: `249` read-only + `77` mutating)** behind **6 deterministic IT triage runbooks**, a **6-meta-tool (`~800`-token) lazy MCP gateway**, **SQLite human Approval Cards**, **SHA-256/512 Merkle custody receipts**, a **loopback-enforced local `llama-server` AI troubleshooting agent**, and **dual Win32 + Iced desktop consoles**.

---

## Architecture (7 Pure-Rust Crates)

| Crate | Purpose |
| --- | --- |
| `guap-catalog` | Dynamic discovery of sibling/portable/installed GUAP suites (`sys2rust`, `net2rust`, `forensics2rust`, `winctl2rust`, `fs2rust`, `chrome2rust`, `mail2rust`, `mail2mail`, `android2rust`, `robocopy2rust`), schema indexing, pre-spawn `guap_mcp::validate_against_schema()` validation (when `SuiteAvailability::Ready`), and bounded-timeout JSON-RPC `stdio` invocation (`tools/call` & `guap/rollback`) |
| `guap-runbooks` | Six deterministic IT diagnostic runbooks (`health_and_security_posture`, `slowdown_and_startup_triage`, `crash_and_event_postmortem`, `storage_and_backup_audit`, `network_and_lan_triage`, `mail_browser_device_rescue`) + `usb_offline_triage` with Merkle `CustodyManifest` output |
| `guap-router` | 6-meta-tool (`< 4,800`-byte / `~800`-token) lazy MCP gateway (`guap_host_summary`, `guap_run_runbook`, `guap_find_tools` with `available_only`, `guap_call_readonly`, `guap_stage_fix`, `guap_manage_schedule`), Tiered Autonomy Policy Engine, SQLite Approval Cards (`approve_card`, `rollback_card`, `reject_card`), `GuapFlagshipHost` cockpit wiring, and deterministic Job Profiles |
| `guap-llm` | `#![forbid(unsafe_code)]` loopback-only (`127.0.0.1` / `localhost` / `::1`) OpenAI-compatible HTTP/1.1 client & multi-turn tool-calling agent loop for local `llama-server` |
| `guap-cli` | Unified `guap` CLI (`status`, `suites`, `tools`, `call`, `runbook`, `stage`, `approvals` including `rollback`, `job`, `custody`, `ask`, `mcp`, `bundle`) and standalone `guap-mcp` binary |
| `guap-win32` | Zero-GPU native Windows `SysListView32` console (`WinSafe` + ComCtl v6 manifest) with cockpit `Approve` & `1-Click Undo` |
| `guap-iced` | Cross-platform `iced 0.14` desktop console with cockpit `Approve` & `1-Click Undo` |

---

## Safety & Privacy Invariants

1. **Strictly Single-Machine & Loopback-Only:** Zero inbound network daemon, zero cloud SaaS dependency, and `guap-llm` physically refuses non-loopback endpoints (`127.0.0.1` / `localhost` / `::1`) so endpoint telemetry never leaves the machine.
2. **Tiered Autonomy, Pre-Spawn Schema Gates & Human-Only Rollback:** All `249` read-only tools execute freely; `SuiteCatalog::call_tool()` validates arguments against `input_schema` via `validate_against_schema()` before spawning ready downstream binaries (preserving `-32003`/`-32602` error codes without launching a child process on invalid parameters). Mutating fixes (`77` tools) run a non-destructive `dry_run` preview first and create a `pending` SQLite **Approval Card** that cannot execute without explicit human sign-off (`guap approvals approve <card_id>` or Cockpit `Approve`). Executed cards with a restorable `RollbackSnapshot` support human-only compensating rollback (`guap approvals rollback <card_id> [--dry-run] [--json]` or Cockpit `1-Click Undo`, backed by `RollbackCardGuiAction` and excluded from the 6 LLM meta-tools).
3. **Cryptographic Custody & Strict Receipt Verification:** Every runbook report, approved remediation, and compensating rollback emits a dual SHA-256 + SHA-512 Merkle `CustodyManifest`; `RouterEngine::rollback_card()` runs `verify_custody_manifest_strict()` against `<card_id>.receipt.json` + `<card_id>.custody.json` before replay (rejecting tampered receipts) and chains `.rollback.receipt.json` + `.rollback.custody.json` via atomic SQLite transitions (`executed -> rolling_back -> rolled_back | rollback_failed`).
4. **Clean-Room Rust:** `#![forbid(unsafe_code)]` across all crates (with Win32 FFI isolated inside `guap-gui-win32`), zero credential extraction, and zero cross-process injection or API hooking.
5. **Non-Destructive Live-Boot-USB Forensics (`usb-forensics`):** When running under `--profile usb-forensics`, GUAP enforces `PolicyMode::ReadOnlyOnly` (immediate JSON-RPC `-32003` refusal on staging, approval, rollback, and writes), verifies `--evidence-root` / `--custody-dir` write separation, and isolates custody outputs to `--custody-dir`.

---

## Roadmap: Dual-Mode (`live-host` + `usb-forensics`)

> See [ROADMAP.md](ROADMAP.md) for the full Dual-Mode architecture, 10-suite capability matrix, `metadata.json` schema extension, and planned CLI specifications.

- **Phase 1 — Target-Mode Metadata & Capability Classification (Planned):** Add `target_mode` (`live-host` | `offline-artifact` | `dual`) schemas across all 10 suites, `available_in_profile()` filtering in `guap-catalog`, and `live-only` labeling in `guap-router`.
- **Phase 2 — `usb-forensics` Policy Lock & Custody Chaining (Planned):** Hard-lock `PolicyMode::ReadOnlyOnly` (`-32003`), verify `ro,noexec,nosuid,nodev` evidence mounts, enforce write-separation between `--evidence-root` and `--custody-dir`, and wire `guap custody chain` / `verify`.
- **Phase 3 — Live-Boot-USB Bundle, Runbook #7 & `guap-e2e` Verification (Planned):** Deliver `usb_offline_triage` (Runbook #7), `guap bundle create --profile usb-forensics`, `tiny-skia` profile/mount badges in `guap-iced`, and Tier-4 zero-write integrity checks in `guap-e2e`.

---

## Quick Start

```powershell
# Inspect discovered suites, 326 indexed tools, and local AI readiness
cargo run -p guap-cli -- status

# Execute a deterministic IT triage runbook with Merkle custody receipt
cargo run -p guap-cli -- runbook run health_and_security_posture --format md

# Ask the local loopback llama-server AI administrator a question
cargo run -p guap-cli -- ask "Check overall system health and storage readiness"

# Launch the 6-meta-tool MCP stdio gateway
cargo run -p guap-cli -- mcp

# Assemble and cryptographically verify a self-contained guap-portable bundle
cargo run -p guap-cli -- bundle create --out ./dist/guap-portable
cargo run -p guap-cli -- bundle verify --dir ./dist/guap-portable
```

## License

Apache License 2.0 (`LICENSE`).
