# GUAP — Technical Roadmap & Dual-Mode Architecture (`live-host` + `usb-forensics`)

> [!WARNING]
> **Status: Active Development — Not Ready for Public Use.** GUAP is currently under active development; APIs, CLI flags, profiles, and packaging formats are subject to change and are not yet ready for production or public use.

`TitanHold/guap` · Rust Edition 2024 · MSRV 1.92 · `#![forbid(unsafe_code)]` · Apache-2.0

---

## 1. Overview & Architectural Goals

**GUAP** (*Generalized Utility & Administration Platform*) is a zero-daemon, single-machine, pure-Rust offline AI + IT/DFIR appliance. It federates **329 Model Context Protocol (MCP) tools** (`250` read-only + `79` policy-gated mutating) across **10 standalone domain suites**, paired with deterministic triage runbooks, a token-frugal 6-meta-tool (`~800`-token) lazy router, dry-run SQLite human Approval Cards, dual SHA-256 + SHA-512 Merkle chain-of-custody manifests, loopback-enforced local `llama-server` inference, and zero-GPU Win32 (`winsafe`) + cross-platform Iced (`0.14`) consoles.

The roadmap extends GUAP to operate seamlessly across two deterministic operational profiles from a single unified codebase:

1. **Live-Host Mode (`live-host.toml`)** — Active system administration, continuous endpoint posture checks, live kernel/API telemetry, and approval-gated remediation on running operating systems.
2. **Live-Boot-USB Forensics Mode (`usb-forensics.toml`)** — Non-destructive dead-box and incident-response triage from a minimal Linux Live-Boot USB (`x86_64-unknown-linux-gnu`) with hard-locked `PolicyMode::ReadOnlyOnly` enforcement.

```text
+-----------------------------------------------------------------------------------+
|                                  GUAP CORE SUITE                                  |
|   [guap-catalog]   [guap-runbooks]   [guap-router]   [guap-llm]   [guap-export]    |
+-----------------------------------------+-----------------------------------------+
                                          |
                   +----------------------+----------------------+
                   |                                             |
                   v                                             v
+-------------------------------------+       +-------------------------------------+
|        LIVE HOST MODE               |       |       LIVE BOOT USB MODE            |
|       (`live-host.toml`)            |       |     (`usb-forensics.toml`)          |
+-------------------------------------+       +-------------------------------------+
| - Active OS Native APIs (Win32/POSIX)|      | - Target Storage: /mnt/evidence/    |
| - Volatile State (RAM, TCP/UDP, ETW)|       | - Mount Flags: ro,noexec,nosuid     |
| - Process, Driver, Service Triage   |       | - Pure Rust Offline Parsers         |
| - Local Loopback LLM (127.0.0.1)    |       | - Software Render: tiny-skia        |
| - Gated Mutating Fixes (Approval)   |       | - Force Policy: ReadOnlyOnly        |
+------------------+------------------+       +------------------+------------------+
                   |                                             |
                   +----------------------+----------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
|                            EVIDENTIARY OUTPUT & CUSTODY                           |
|       /custody/<case_id>/  -->  Dual SHA-256 + SHA-512 Merkle CustodyManifest      |
+-----------------------------------------------------------------------------------+
```

---

## 2. Dual-Mode Operational Architecture

### Live-Host Mode (`live-host`)

Designed for active workstations and servers undergoing triage or authorized maintenance:

- **Volatile State & Native APIs:** Queries active TCP/UDP sockets, ETW trace sessions, running processes, loaded drivers, Windows Services / systemd units, and registry/system configuration via Win32/WMI/COM (Windows) and POSIX/procfs/sysfs (Linux; macOS is currently unsupported and untested in CI).
- **Deterministic Remediation & Compensating Rollback:** Executes `guap-runbooks` workflows. Mutating tools (`79`) execute a `dry_run` preview first and create a `pending` SQLite **Approval Card** (`guap approvals approve <card_id>`) before committing host state changes, while restorable `executed` cards support human-only compensating rollback (`guap approvals rollback <card_id> [--dry-run] [--json]` or Cockpit `1-Click Undo`).
- **Offline AI Assistance:** Connects `guap-llm` exclusively to loopback addresses (`127.0.0.1`, `localhost`, `::1`) running a local `llama-server`.
- **Graceful Degradation:** Falls back to unprivileged diagnostic checks when administrative elevation (UAC/root) is unavailable.

### Live-Boot-USB Mode (`usb-forensics`, Core Implemented)

Designed for minimal Linux Live-Boot USB environments (`x86_64-unknown-linux-gnu`) to eliminate live OS modification, timestamp corruption, and file-locking conflicts:

- **Strict Non-Destructive Mounting:** Target partitions are discovered and mounted under `/mnt/evidence/<case_id>/` using explicit read-only kernel flags: `ro,noexec,nosuid,nodev`.
- **Write-Separation Guard:** Refuses execution if `--custody-dir` overlaps with or resolves inside `--evidence-root`.
- **Pure-Rust Offline Parsers:** Inspects offline Registry hives, EVTX logs, SQLite browser stores, mail archives (PST/OST/MBOX/EML), filesystem metadata (NTFS/ext4/APFS/FAT32), and PCAPs directly in memory-safe Rust without executing host binaries.
- **Zero-GPU Software Rendering:** Runs `guap-iced` (`iced 0.14`) with the `tiny-skia` CPU renderer (`ICED_BACKEND=tiny-skia`) so graphical triage works on generic VESA framebuffers without GPU drivers.
- **Hard-Locked Policy (`ReadOnlyOnly`):** Forces `PolicyMode::ReadOnlyOnly`. Any mutating tool or flag returns an immediate JSON-RPC `-32003` safety refusal.
- **Dual Merkle Chain-of-Custody:** Emits SHA-256 + SHA-512 Merkle `CustodyManifest` receipts under `/custody/<case_id>/`, chainable to pre-boot live baseline snapshots.

### Planned Live-Boot-USB Directory Layout

```text
/
├── guap/
│   ├── bin/
│   │   ├── guap
│   │   ├── guap-mcp
│   │   ├── guap-iced
│   │   ├── forensics2rust
│   │   ├── fs2rust
│   │   ├── sys2rust
│   │   ├── net2rust
│   │   ├── chrome2rust
│   │   ├── mail2rust
│   │   └── android2rust
│   └── profiles/
│       ├── live-host.toml
│       ├── usb-forensics.toml
│       ├── queries/
│       └── models/              # Optional offline GGUF assets
├── mnt/
│   └── evidence/
│       └── <case_id>/           # Mounted target partitions (ro,noexec,nosuid,nodev)
└── custody/
    └── <case_id>/               # Separate R/W custody storage (CustodyManifest + exports)
```

### Operational Guardrails & Edge-Case Status Codes (Planned)

- `VOLUME_ENCRYPTED` *(planned)*: BitLocker / LUKS / FileVault volume detected without unlock keys; halts partition processing without mounting.
- `HIBERNATION_ACTIVE`: Active `hiberfil.sys` or dirty hibernation state detected; restricts unsafe mounts to preserve filesystem integrity.
- `LIVE_ONLY_SKIPPED`: Operation requires live kernel state (e.g., active ETW or live socket hooks) and is safely skipped in `usb-forensics` mode with a structured reason.

---

## 3. Cross-Suite Live-Host vs. Live-Boot-USB Capability Matrix

GUAP federates **329 MCP tools** (`250` read-only + `79` mutating) across **10 domain suites**, verified by **`guap-kit`** (`6` crates) and **`guap-e2e`** (`4` crates, `79` fixtures, `396` checks, `56` R4 rules):

| Suite | MCP Tools | Read-Only | Mutating | `live-host` Mode | `usb-forensics` Mode (Core Implemented) | Policy Refusal (`usb-forensics`) |
| --- | ---: | ---: | ---: | --- | --- | --- |
| `forensics2rust` | 45 | 45 | 0 | Live EVTX / Registry / Prefetch | Offline Hive / Artifact Parsing | N/A (Read-Only) |
| `fs2rust` | 32 | 24 | 8 | Active FS & Handle Inspection | `/mnt/evidence` Static Scans | `-32003` on Write |
| `sys2rust` | 70 | 48 | 22 | Live Process / Driver Telemetry | Offline HKLM / System Triage | `-32003` on Mutate |
| `winctl2rust` | 40 | 24 | 16 | Win32 Service / Policy Config | Offline SAM / SYSTEM Registry | `-32003` on Mutate |
| `robocopy2rust` | 9 | 6 | 3 | Real-Time Mirror / Sync | Offline Image Stream Extract | `-32003` on Copy/Del |
| `net2rust` | 68 | 55 | 13 | Active Socket / Packet Capture | Offline PCAP / Net Config | `-32003` on Interface Mod |
| `chrome2rust` | 29 | 27 | 2 | Running Profile Extraction | Offline SQLite History / Cache | `-32003` on Mutate |
| `mail2rust` | 15 | 8 | 7 | Live MAPI / OST Telemetry | Offline PST / OST / Mbox | `-32003` on Mutate |
| `mail2mail` | 8 | 4 | 4 | Relay Transport Inspection | EML / MSG Stream Analysis | `-32003` on Mutate |
| `android2rust` | 13 | 9 | 4 | Active ADB Stream Audit | Static Physical / Backup Audit | `-32003` on Mutate |
| **Totals** | **329** | **250** | **79** | **Full System Access (Approval-Gated)** | **Read-Only Non-Destructive** | **Enforced `-32003`** |

> Note: Under `R4-BASELINE-CHROME`, `chrome2rust` offline user-supplied-key / Linux `"peanuts"` forensic decryption is retained without Windows DPAPI (`CryptUnprotectData`) or OS keyring extraction.

---

## 4. Ecosystem Crate Architecture

### Flagship Appliance (`guap` — 7 Crates)
- `guap-catalog`: Suite discovery, tool schema indexing, pre-spawn `validate_against_schema()` validation (`SuiteAvailability::Ready`), `target_mode` profile filtering, and `guap/rollback` dispatch (`rollback_tool()`).
- `guap-runbooks`: Deterministic triage runbooks (6 live-host runbooks + Runbook #7 `usb_offline_triage`).
- `guap-router`: Token-frugal 6-meta-tool (`< 4,800`-byte / `~800`-token) lazy MCP gateway (`guap_host_summary`, `guap_run_runbook`, `guap_find_tools` with `available_only`, `guap_call_readonly`, `guap_stage_fix`, `guap_manage_schedule`), policy enforcement, `rollback_card()` compensating rollback with `verify_custody_manifest_strict()`, and `GuapFlagshipHost` cockpit `Approve` / `1-Click Undo` (`RollbackCardGuiAction`).
- `guap-llm`: `#![forbid(unsafe_code)]` loopback-only (`127.0.0.1` / `localhost` / `::1`) local `llama-server` client.
- `guap-cli`: Unified `guap` CLI (`status`, `suites`, `tools`, `call`, `runbook`, `stage`, `approvals` including `rollback`, `job`, `custody`, `ask`, `mcp`, `bundle`) and `guap-mcp` binary.
- `guap-win32`: Zero-GPU native Windows `SysListView32` console (`WinSafe`).
- `guap-iced`: Cross-platform `iced 0.14` console with `tiny-skia` software rendering support.

### Shared Infrastructure (`guap-kit` — 6 Crates) & Verification (`guap-e2e` — 4 Crates)
- **`guap-kit`**: `guap-table`, `guap-export`, `guap-gui-win32`, `guap-gui-iced`, `guap-mcp`, `guap-volume`.
- **`guap-e2e`**: `e2e-fixtures`, `e2e-tiers`, `e2e-r4`, `e2e-runner`.

---

## 5. Phased Implementation Roadmap (Implemented; `VOLUME_ENCRYPTED` Planned)

```text
+-----------------------+     +-----------------------+     +-----------------------+
|        Phase 1        |     |        Phase 2        |     |        Phase 3        |
| Target-Mode Metadata  | --> | Policy Lock, Mounts & | --> | Bundle Packaging,     |
| & Catalog Filtering   |     |   Custody Chaining    |     | Runbook #7 & E2E      |
+-----------------------+     +-----------------------+     +-----------------------+
```

### Phase 1: Target-Mode Metadata & Capability Classification
- [x] Extend `metadata.json` schema across all 10 domain suites with `target_mode` (`live-host` | `offline-artifact` | `dual`), `offline_args`, `supported_os`, `requires_elevation_live`, and `unavailable_reason_offline`.
- [x] Extend `guap-catalog` with `TargetMode` parsing and `tools_for_profile()` filtering (`live-host` vs. `usb-forensics`).
- [x] Update `guap_find_tools` in `guap-router` to label `live-only` tools when running under `usb-forensics` mode.
- [x] Render mode-compatibility indicators in `guap-table`, `guap-gui-win32`, and `guap-gui-iced` (`guap-kit`).

### Phase 2: `usb-forensics` Profile, Policy Locks & Custody Chaining
- [x] Enforce `PolicyMode::ReadOnlyOnly` in `guap-mcp` and `guap-router` when `--profile usb-forensics` is active, returning JSON-RPC `-32003` for `guap_stage_fix`, `guap_manage_schedule`, and mutating suite actions.
- [x] Add runtime verification confirming read-only mount flags (`ro,noatime,nodev,noexec,nosuid`) on `--evidence-root` (via `/proc/mounts` on Linux; `FILE_READ_ONLY_VOLUME` + `IOCTL_DISK_IS_WRITABLE` via `guap-volume` on Windows).
- [x] Add write-separation checks in `guap-cli` preventing `--custody-dir` from overlapping with `--evidence-root`.
- [x] Integrate pre-boot to post-boot dual SHA-256 + SHA-512 Merkle chain linking via `guap custody chain` and `guap custody verify`.

### Phase 3: Live-Boot-USB Bundle, Runbook #7 & `guap-e2e` Verification
- [x] Implement Runbook #7 (`usb_offline_triage`) in `guap-runbooks` (`verify_mounts` -> `parse_sys_hives` -> `audit_event_logs` -> `extract_browser` -> `generate_manifest`).
- [x] Implement edge-case status reporting (`SYSTEM_HIVE_MISSING`, `HIBERNATION_ACTIVE`, `LIVE_ONLY_SKIPPED`). Note: `SYSTEM_HIVE_MISSING` is raised when the SYSTEM hive is missing; no BitLocker/LUKS/FileVault detection (`VOLUME_ENCRYPTED`) exists yet.
- [x] Make Runbook #7's hive, event log and browser steps call real parsers instead of file-existence checks.
- [x] Extend `guap bundle create --profile usb-forensics` and `guap bundle verify` with `live-host.toml` / `usb-forensics.toml` profile layouts.
- [x] Update `guap-iced` and `guap-win32` to display active profile badges and `RO PASS` / `RW ALERT` / `UNVERIFIED` mount indicators (wired via `guap-kit` `Win32CockpitWindow` and `IcedCockpitApp`).
- [x] Add Tier-4 `guap-e2e` verification checks for catalog parity (`329` tools), `-32003` policy refusal, zero-write block-checksum integrity, and cross-OS R4 compliance.

---

## 6. Planned Schema & CLI Reference

### Tool Metadata Schema Extension (`metadata.json`)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "GuapToolMetadata",
  "type": "object",
  "properties": {
    "tool_id": { "type": "string" },
    "suite": { "type": "string" },
    "description": { "type": "string" },
    "target_mode": {
      "type": "string",
      "enum": ["live-host", "offline-artifact", "dual"]
    },
    "is_mutating": { "type": "boolean" },
    "offline_args": {
      "type": "array",
      "items": { "type": "string" }
    },
    "supported_os": {
      "type": "array",
      "items": { "type": "string", "enum": ["windows", "linux", "macos"] }
    },
    "requires_elevation_live": { "type": "boolean" },
    "unavailable_reason_offline": { "type": ["string", "null"] }
  },
  "required": [
    "tool_id",
    "suite",
    "target_mode",
    "is_mutating",
    "supported_os",
    "requires_elevation_live"
  ]
}
```

> Note: `"macos"` is retained in the `supported_os` schema enum for compatibility, but macOS is currently unsupported and untested in CI.

### Planned `usb-forensics` CLI Commands

```bash
# 1. Generate a self-contained Live-Boot-USB deployment bundle
guap bundle create \
  --profile usb-forensics \
  --out ./dist/guap-usb-forensics

# 2. Verify bundle binaries, profiles, and Merkle digests
guap bundle verify --dir ./dist/guap-usb-forensics

# 3. Inspect target evidence mount & profile status
guap status \
  --profile usb-forensics \
  --evidence-root /mnt/evidence/CASE-001 \
  --custody-dir /custody/CASE-001

# 4. Execute non-destructive offline triage (Runbook #7)
guap runbook run usb_offline_triage \
  --profile usb-forensics \
  --evidence-root /mnt/evidence/CASE-001 \
  --custody-dir /custody/CASE-001

# 5. Chain a pre-boot live baseline manifest to a post-boot USB manifest and verify
guap custody chain \
  --baseline /custody/CASE-001/preboot_baseline.json \
  --manifest /custody/CASE-001/custody_manifest.json \
  --out /custody/CASE-001/chained_custody.json

guap custody verify --chain /custody/CASE-001/chained_custody.json
```
