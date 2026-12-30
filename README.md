# GUAP — Generalized Utility & Administration Platform

Part of the **GUAP** Ecosystem (`guap.ca`) • [**Project Hub & Web Documentation: https://guap.ca/guap/**](https://guap.ca/guap/) • [**Project Wiki**](https://github.com/TitanHold/guap/wiki)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![CI](https://github.com/TitanHold/guap/actions/workflows/ci.yml/badge.svg)](https://github.com/TitanHold/guap/actions/workflows/ci.yml)
[![Rust: 2024](https://img.shields.io/badge/Rust-2024%20(1.92%2B)-orange.svg)](Cargo.toml)
[![Workspace: 7 Crates](https://img.shields.io/badge/Workspace-7%20Crates-emerald.svg)](Cargo.toml)
[![MCP: 6 Meta-Tools](https://img.shields.io/badge/MCP-6%20Meta--Tools%20%E2%86%92%20329%20Suite%20Tools-purple.svg)](crates/guap-router)

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** GUAP is currently under active development; APIs, CLI flags, profiles, and packaging formats are subject to change and are not yet ready for production or public use. Beta builds are planned for Q1 2027.

> **Platform Support:** Windows (`x86_64`) and Linux (`x86_64`). macOS is currently not supported for the time being.

<!-- GUAP-ALPHA-START -->
## v1 Alpha Pre-Release & Screenshots

- **Initial v1 Alpha Release (`2026.12.20-3921`)**: [GUAP v1 Alpha (2026.12.20-3921)](https://github.com/TitanHold/guap/releases/tag/2026.12.20-3921) *(Windows `x86_64` static CRT + Linux `x86_64`; clean-OS Windows Sandbox verified in `gate-20261215092540`)*.

| Native Win32 (`guap-win32.exe`) | Cross-Platform Iced 0.14 (`guap-iced`) |
| :---: | :---: |
| ![guap Win32 GUI](docs/screenshots/guap-win32.png) | ![guap Iced GUI](docs/screenshots/guap-iced.png) |
<!-- GUAP-ALPHA-END -->

**`guap`** is the flagship single-machine, pure-Rust offline AI + human IT administration appliance for the [GUAP ecosystem](https://guap.ca/guap/). It federates all **10 GUAP domain suites (`329` MCP tools: `250` read-only + `79` mutating)** behind **7 deterministic IT triage runbooks (6 live-host + `usb_offline_triage`)**, a **6-meta-tool (`~800`-token) lazy MCP gateway**, **SQLite human Approval Cards**, **SHA-256/512 Merkle custody receipts**, a **loopback-enforced local `llama-server` AI troubleshooting agent**, and **dual Win32 + Iced desktop consoles**.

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
2. **Tiered Autonomy, Pre-Spawn Schema Gates & Human-Only Rollback:** All `250` read-only tools execute freely; `SuiteCatalog::call_tool()` validates arguments against `input_schema` via `validate_against_schema()` before spawning ready downstream binaries (preserving `-32003`/`-32602` error codes without launching a child process on invalid parameters). Mutating fixes (`79` tools) run a non-destructive `dry_run` preview first and create a `pending` SQLite **Approval Card** that cannot execute without explicit human sign-off (`guap approvals approve <card_id>` or Cockpit `Approve`). Executed cards with a restorable `RollbackSnapshot` support human-only compensating rollback (`guap approvals rollback <card_id> [--dry-run] [--json]` or Cockpit `1-Click Undo`, backed by `RollbackCardGuiAction` and excluded from the 6 LLM meta-tools).
3. **Cryptographic Custody & Strict Receipt Verification:** Every runbook report, approved remediation, and compensating rollback emits a dual SHA-256 + SHA-512 Merkle `CustodyManifest`; `RouterEngine::rollback_card()` runs `verify_custody_manifest_strict()` against `<card_id>.receipt.json` + `<card_id>.custody.json` before replay (rejecting tampered receipts) and chains `.rollback.receipt.json` + `.rollback.custody.json` via atomic SQLite transitions (`executed -> rolling_back -> rolled_back | rollback_failed`).
4. **Clean-Room Rust:** `#![forbid(unsafe_code)]` across all crates (with platform FFI isolated inside `guap-gui-win32` and `guap-volume`), zero credential extraction, and zero cross-process injection or API hooking.
5. **Non-Destructive Live-Boot-USB Forensics (`usb-forensics`):** When running under `--profile usb-forensics`, GUAP enforces `PolicyMode::ReadOnlyOnly` (immediate JSON-RPC `-32003` refusal on staging, approval, rollback, and writes), verifies `--evidence-root` / `--custody-dir` write separation, and isolates custody outputs to `--custody-dir`.

---

## Roadmap: Dual-Mode (`live-host` + `usb-forensics`)

> See [ROADMAP.md](ROADMAP.md) for the full Dual-Mode architecture, 10-suite capability matrix, `metadata.json` schema extension, and planned CLI specifications.

- **Phase 1 — Target-Mode Metadata & Capability Classification (Implemented):** `target_mode` (`live-host` | `offline-artifact` | `dual`) schemas across all 10 suites, `tools_for_profile()` filtering in `guap-catalog`, `available_in_profile` / `live-only` labeling in `guap-router`, and mode-compatibility indicators across `guap-table`, `guap-gui-win32`, and `guap-gui-iced` are implemented.
- **Phase 2 — `usb-forensics` Policy Lock & Custody Chaining (Core Implemented; Linux and Windows Host Support):** Hard-locked `PolicyMode::ReadOnlyOnly` (`-32003`), `--evidence-root` / `--custody-dir` write-separation checks, and `guap custody chain` / `verify` are implemented; runtime evidence-root verification fails closed on supported hosts: Linux requires `ro,noatime,nodev,noexec,nosuid` via `/proc/mounts`, and Windows requires a read-only volume (`FILE_READ_ONLY_VOLUME`) on a write-protected disk (`IOCTL_DISK_IS_WRITABLE`), because Windows has no noexec/nosuid/nodev equivalent (`guap-kit` `guap-volume`).
- **Phase 3 — Live-Boot-USB Bundle, Runbook #7 & `guap-e2e` Verification (Implemented):** `usb_offline_triage` (Runbook #7), `guap bundle create --profile usb-forensics` / `verify`, and Tier-4 verification checks in `guap-e2e` (`396` checks across `79` fixtures) are implemented. Runbook #7 invokes real offline suite parsers (`forensics2rust/hive.offline`, `forensics2rust/evtx.all`, and `chrome2rust/chrome2rust_unified_history`) over discovered evidence-root artifacts (with deterministic fallback when a suite binary is absent), and a missing SYSTEM hive emits `SYSTEM_HIVE_MISSING`; `Win32CockpitWindow` (`guap-win32 --cockpit`) and `IcedCockpitApp` (`guap-iced --cockpit`) render active `Profile` and `Mount` (`RO PASS` / `RW ALERT` / `UNVERIFIED`) cockpit indicators via `guap-kit`.

---

## Quick Start

```powershell
# Inspect discovered suites, 329 indexed tools, and local AI readiness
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

## Wiki Documentation

Explore the full [**`guap` Project Wiki**](https://github.com/TitanHold/guap/wiki):
- [Home & Architecture Overview](https://github.com/TitanHold/guap/wiki/Home)
- [Dual-Mode Roadmap (`ROADMAP.md`)](ROADMAP.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)

## License

Apache License 2.0 (`LICENSE`).
