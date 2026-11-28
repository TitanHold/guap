# Changelog

All notable changes to **`guap`** are documented in this file.
Releases follow GUAP Policy G10 (`YYYY.MM.DD-<h4 >` Git tags; Cargo SemVer `YYYY.M.D+<h4 >`).

## [Unreleased]

### Added & Changed
- **Automated Security Scanning & CI Hardening**: Added `.github/workflows/codeql.yml` (CodeQL analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4 >`) tags with protected `release-approval` environments.
- **Canonical MSRV & Tool Split Parity**: Standardized workspace MSRV to Rust `1.89` (`edition = "2024"`) and aligned federated tool classification across all 10 domain suites (`249` read-only + `77` mutating = `326` MCP tools).

## [0.1.0] - 2026-11-27

### Added
- Initial 7-crate pure-Rust `guap` flagship appliance (`guap-catalog`, `guap-runbooks`, `guap-router`, `guap-llm`, `guap-cli`, `guap-win32`, `guap-iced`).
- Dynamic federation of all 10 GUAP domain suites (`326` MCP tools).
- Six deterministic v1 IT triage runbooks with SHA-256/512 Merkle `CustodyManifest` receipts.
- 6-meta-tool (`~800`-token) lazy MCP gateway, SQLite Approval Cards, and deterministic Job Profiles.
- Loopback-enforced local `llama-server` OpenAI-compatible agent loop (`guap ask`).
