# Changelog

All notable changes to **`guap`** are documented in this file.
Releases follow GUAP Policy G10 (`YYYY.MM.DD-<h4>` Git tags; Cargo SemVer `YYYY.M.D+<h4>`).

## [Unreleased]

### Removed
- **Legacy Win32 Desktop UI Retirement**: Removed the standalone Win32 desktop frontend crate and `guap-kit` Win32 UI dependency, consolidating the flagship desktop console on cross-platform `guap-iced` (`iced 0.14` with `tiny-skia` software rendering, `#![forbid(unsafe_code)]`).

### Added & Changed
- **MSRV Alignment (`1.92`)**: Aligned declared `rust-version` and current docs from `1.89` to `1.92` to match resolved `rfd 0.18.0` (`rust-version = "1.92"`).
- **Runbook #7 Native Volume Verification on Windows (W05)**: `usb_offline_triage` now verifies the evidence root through `guap-kit`'s `guap-volume` on Windows (`FILE_READ_ONLY_VOLUME` and a write-protected disk via `IOCTL_DISK_IS_WRITABLE`), while Linux keeps the `/proc/mounts` check unchanged (a best-effort macOS `statfs` implementation requiring `ro,noatime,nodev,noexec,nosuid` is present in source, though macOS remains unsupported and untested in CI). A failed or unsupported probe fails closed.
- **Pre-Spawn Schema Validation & Error-Code Preservation (`guap-catalog`)**: Enforced `guap_mcp::validate_against_schema()` inside `SuiteCatalog::call_tool()` when `SuiteAvailability::Ready` (before bridge flag injection and before subprocess spawn), rejecting invalid arguments without launching a child binary while preserving downstream `-32003` (`POLICY_DENIED`) and `-32602` (`INVALID_PARAMS`) JSON-RPC error codes and enforcing conditional-write `-32003` precedence.
- **Compensating Rollback & Tamper-Checked Custody (`guap-router`, `guap-catalog`, `guap-cli`)**:
  - Added `SuiteCatalog::rollback_tool()` invoking downstream JSON-RPC `guap/rollback` and `RouterEngine::rollback_card()` with strict `verify_custody_manifest_strict()` validation against `<card_id>.receipt.json` + `<card_id>.custody.json` prior to replay.
  - Added atomic SQLite state transitions (`executed -> rolling_back -> rolled_back | rollback_failed`), `.rollback.receipt.json` + `.rollback.custody.json` Merkle custody chaining, and `TargetProfile::UsbForensics` `-32003` lockout.
  - Added `guap approvals rollback <card_id> [--dry-run] [--json]` CLI subcommand.
- **Cockpit Approval & 1-Click Undo Wiring (`guap-router`, `guap-iced`)**: Wired `GuapFlagshipHost::approve_mutating_card()` and `undo_executed_card()` (`RollbackCardGuiAction` in `RouterEngine::gui_operator_actions()`, strictly excluded from the 6 LLM meta-tools) with `-32003` `UsbForensics` lockout and error-code mapping.
- **`guap_find_tools` `available_only` Filter**: Added `available_only` boolean parameter to `guap_find_tools` while keeping all 6 compact meta-tools strictly under the `< 4,800`-byte token budget.
- **Automated Security Scanning & CI Hardening**: Added `.github/workflows/codeql.yml` (CodeQL analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4>`) tags with protected `release-approval` environments.
- **Canonical MSRV & Tool Split Parity**: Initially standardized workspace MSRV to Rust `1.89` (`edition = "2024"`; subsequently raised to `1.92` above for `rfd 0.18.0`) and aligned federated tool classification across all 10 domain suites (`250` read-only + `79` mutating = `329` MCP tools).

## [0.1.0] - 2026-11-27

### Added
- Initial pure-Rust `guap` flagship appliance (`guap-catalog`, `guap-runbooks`, `guap-router`, `guap-llm`, `guap-cli`, `guap-iced`, and legacy Win32 console).
- Dynamic federation of all 10 GUAP domain suites (`326` MCP tools).
- Six deterministic v1 IT triage runbooks with SHA-256/512 Merkle `CustodyManifest` receipts.
- 6-meta-tool (`~800`-token) lazy MCP gateway, SQLite Approval Cards, and deterministic Job Profiles.
- Loopback-enforced local `llama-server` OpenAI-compatible agent loop (`guap ask`).
