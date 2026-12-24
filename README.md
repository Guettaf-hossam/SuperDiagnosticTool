# SuperDiagnosticTool

<p align="center">
  <img src="docs/icon.png" alt="SuperDiagnosticTool Icon" width="200"/>
</p>

<p align="center">
  <strong>AI-Assisted Windows Diagnostic &amp; Safe Remediation Tool</strong>
</p>

<p align="center">
  <a href="https://github.com/Guettaf-hossam/SuperDiagnosticTool/releases"><img src="https://img.shields.io/github/v/release/Guettaf-hossam/SuperDiagnosticTool?style=flat-square" alt="Release"></a>
  <a href="https://github.com/Guettaf-hossam/SuperDiagnosticTool/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-GPL%20v3.0-blue.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/Guettaf-hossam/SuperDiagnosticTool/stargazers"><img src="https://img.shields.io/github/stars/Guettaf-hossam/SuperDiagnosticTool?style=flat-square" alt="Stars"></a>
</p>

SuperDiagnosticTool collects Windows system telemetry using native Python (`psutil`, `winreg`, `socket`) plus at most one batched PowerShell 5.1 call, evaluates 6 deterministic local rules, and optionally sends PII-pseudonymized, secret-scrubbed telemetry to Google Gemini (`google-genai`) for structured JSON analysis. Automated repairs are restricted to a pre-audited 8-action registry — Gemini cannot author or execute arbitrary PowerShell scripts.

---

## Screenshots

<p align="center">
  <img src="docs/screenshot_main.png" alt="Main Interface" width="800"/>
</p>

*Main interface showing scan mode selection and problem description input*

---

## Key Features

### Low-Overhead Telemetry & Offline Diagnostics
- **Native Python + Single Batched PowerShell 5.1 Call:** OS, CPU (start/end priming), RAM, disks, startup keys (64-bit + `WOW6432Node`), pending-reboot markers, and DNS/TCP checks run natively without subprocesses. Remaining Windows queries (Defender, Firewall, HotFixes, SMART, GPU, Battery, Bluetooth, Wi-Fi, failed services, and separate Level 1/Level 2 72 h Event Logs) run in at most one UTF-8 JSON PowerShell 5.1 batch (`15 s` timeout, `Ctrl+C` cancellable).
- **Never collects command lines:** Neither `Win32_Process.CommandLine` nor `psutil` `cmdline` is ever collected.
- **Offline Mode (`--offline`):** Run complete diagnostics with no API key or internet connection. Also supports interactive **Continue in Offline Mode** and automatic fallback to local rules on Gemini network, auth, quota, timeout, or schema-validation errors.
- **6 Deterministic Offline Rules (`src/rules.py`):**
  1. `low_disk_space` (`C:` free `< 10%` / `< 10 GiB` warning; `< 5%` / `< 5 GiB` critical)
  2. `high_memory_pressure` (RAM `>= 90%`)
  3. `sustained_cpu_saturation` (CPU `>= 90%` across both start and end scan samples)
  4. `network_dns_failure` (DNS lookup failure; TCP `:53`-only blocks emit an info note without recommending `reset_winsock`)
  5. `critical_event_errors` (Level 1 Critical events in last 72 h; skips gracefully if the batch timed out/errored)
  6. `pending_reboot_detected` (`CBS\RebootPending`, `RebootRequired`, lower-confidence `PendingFileRenameOperations`)

### Declarative 8-Action Registry & Safety Architecture
- **Zero arbitrary LLM PowerShell:** Gemini returns strict split-field Pydantic JSON (`simple_actions` + `service_restart_actions` + read-only `advisory_steps`). All actions execute via native Python or `subprocess.Popen(..., shell=False)` with explicit per-action timeouts and deterministic `preview()`.
- **8 Pre-Audited Actions:**
  - *Reversible:* `flush_dns`, `renew_dhcp_lease`, `clear_temp_files` (strict `%TEMP%` / `C:\Windows\Temp` root validation, Python 3.11.9-safe `islink` OR `FILE_ATTRIBUTE_REPARSE_POINT` pruning before descent, `os.path.commonpath`), `restart_safe_service` (strict 7-service allowlist: `Spooler`, `WSearch`, `wuauserv`, `bits`, `Dhcp`, `AudioSrv`, `bthserv` — excluding `WinDefend`, `mpssvc`, `EventLog`, and non-stoppable `Dnscache`).
  - *Requires Restore Point:* `run_sfc_scan` (`utf-16-le` decode), `run_dism_restorehealth`, `reset_winsock` (`reboot_required`), `reset_tcpip_stack` (`reboot_required`, partial-reset exit `1` warning).
- **Verify-or-Create System Restore Point Gate:** Never alters `SystemRestorePointCreationFrequency`. Verifies any `< 24 h` restore point via `Get-ComputerRestorePoint` (DMTF `CreationTime` -> UTC ISO-8601, comparing pre/post `SequenceNumber`). If System Protection is disabled or unverified, high-risk actions are downgraded to read-only `advisory_steps`.
- **Advisory Guard (`src/safety/advisory_guard.py`):** Every LLM-suggested `manual_command` shows a default caution banner, plus escalated highlighting for high-severity patterns (`iex`, `Invoke-Expression`, `-enc`/`-EncodedCommand`, `certutil`, `mshta`, `vssadmin`, `bcdedit`, `Set-MpPreference`).
- **Rotating Audit Log:** Every proposed, executed, failed, declined, rejected, or downgraded action is recorded to `%LOCALAPPDATA%\SuperDiagnosticTool\logs\audit.jsonl` (5 MB max, 3 backups).

### Hardened HTML Reports
- **Zero raw LLM HTML:** Every dynamic string is escaped with `html.escape(..., quote=True)` and protected by a strict Content Security Policy (`default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none';`).
- **Local secret scrubbing:** Secrets (`AIza...`, Bearer/JWT, AWS key IDs, `password`/`token`/`secret`/`api_key`) are replaced with `<REDACTED_SECRET>` even in local reports, accompanied by a privacy notice banner.
- **Reports directory:** Saved under `%LOCALAPPDATA%\SuperDiagnosticTool\AI_Reports` (accessible via **Start Menu → Super Diagnostic Tool → Open Diagnostic Reports**). When UAC elevates under a separate administrator account, reports and logs are written to that elevated account's `%LOCALAPPDATA%` profile; the CLI prints both exact paths on exit.

---

## Quick Start

### Download

**[Download SuperDiagnosticTool_Setup_v1.1.0.exe](https://github.com/Guettaf-hossam/SuperDiagnosticTool/releases/latest)** — Official Windows Installer (no Python required)

> **Verify download integrity** using `SHA256SUMS.txt`:
> ```powershell
> Get-FileHash .\SuperDiagnosticTool_Setup_v1.1.0.exe -Algorithm SHA256
> ```
> Compare the output hash with `SHA256SUMS.txt`. The installer is unsigned; see [TRUST_GUIDE.md](TRUST_GUIDE.md) for SmartScreen guidance.

### Requirements

- Windows 10 or Windows 11 (64-bit)
- Administrator privileges (required for system diagnostics and repairs; `--version`, `--self-test`, and `--open-reports` run pre-UAC)
- Optional: Google Gemini API Key ([Get free key](https://aistudio.google.com/app/apikey)) — not required in `--offline` mode

### Usage

```powershell
# Interactive mode (prompts for Gemini key or Continue in Offline Mode)
SuperDiagnosticTool.exe

# Offline mode (skips API key lookup and cloud calls; runs 6 local rules)
SuperDiagnosticTool.exe --offline

# Pre-UAC utility flags (no admin prompt)
SuperDiagnosticTool.exe --version
SuperDiagnosticTool.exe --self-test
SuperDiagnosticTool.exe --open-reports
```

---

## Installation (For Developers)

### Prerequisites
- Python 3.11+ (Windows)
- pip

### Install Dependencies & Run from Source

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python super_diagnose_v2.py
```

### API Key Configuration

1. **`GEMINI_API_KEY` environment variable** (optional override)
2. **Windows Credential Manager (`CredentialVault`)** — DPAPI-encrypted per-user storage via `keyring`
3. **One-time legacy migration** — an older `gemini.key` file is validated, migrated into Credential Manager (without overwriting a valid vault key), and removed
4. **Interactive prompt** — choose `[1] Enter Google Gemini API Key` or `[2] Continue in Offline Mode`

Optional model override: set `GEMINI_MODEL` (default: `gemini-2.5-flash`). Optional log level: set `SDT_LOG_LEVEL` (default: `INFO`).

### Scan Modes

| Mode | Scope | Use Case |
|------|-------|----------|
| **Quick Scan** | Native Python only (zero PowerShell spawns) | Fast CPU/RAM/disk/network check |
| **Deep Scan** | Native + batched PS (Defender, Firewall, HotFixes, services, Wi-Fi, Bluetooth, 72 h Event Logs) | Everyday troubleshooting |
| **Complete Scan** | All of the above + PhysicalDisk SMART & GPU | Full system audit |

---

## Testing, Building & Verification

```powershell
# Unit & adversarial tests
python -m pytest -v

# Runtime integrity self-test
python -m src.selftest
python super_diagnose_v2.py --self-test

# Isolated build (PyInstaller --onedir + Inno Setup 6)
python build.py --fresh-venv

# Release verification (checks <= 40 MB ceiling, PE metadata, SHA256SUMS.txt, silent install/uninstall)
python scripts\verify_release.py --version 1.1.0 --install-test
```

Outputs are strictly separated:
- `dist\SuperDiagnosticTool\` — Raw PyInstaller `--onedir` bundle (**internal only, never publish**)
- `release_installer\SuperDiagnosticTool_Setup_v1.1.0.exe` — Distributable Windows installer (`<= 40 MB`)
- `release_installer\SHA256SUMS.txt` — SHA256 checksum file

### Repository Layout

```text
SuperDiagnosticTool/
├── super_diagnose_v2.py          # Thin pre-UAC & UAC entrypoint shim
├── build.py                      # Reproducible isolated .build-venv + PyInstaller build
├── setup_config.iss              # Inno Setup 6 installer config
├── requirements.txt              # Runtime deps (psutil, google-genai, pydantic, rich, keyring)
├── requirements-build.txt        # Pinned PyInstaller build deps
├── scripts/verify_release.py     # Release hygiene, <= 40 MB check, SHA256SUMS, install-test
├── .github/workflows/
│   ├── ci.yml                    # PR/push pytest + python -m src.selftest on windows-latest
│   └── release.yml               # Tag-triggered installer build & GitHub Release
├── src/
│   ├── version.py                # Single version source of truth (1.1.0)
│   ├── paths.py                  # resource_dir, app_dir, user_data_dir, reports_dir, logs_dir
│   ├── selftest.py               # Non-interactive JSON runtime & schema self-test
│   ├── cli.py                    # Interactive CLI, --offline, action confirmation & audit wiring
│   ├── rules.py                  # 6 deterministic pure-Python offline rules
│   ├── redactor.py               # Outbound PII pseudonymizer + shared scrub_secrets()
│   ├── reporting.py              # Escaped CSP-hardened HTML report renderer
│   ├── collectors/               # native.py (psutil/winreg/socket) + ps_batch.py (single PS 5.1)
│   ├── ai/                       # schemas.py (split-field Pydantic) + gemini_client.py (google-genai)
│   ├── actions/                  # process.py (Popen runner), registry.py, catalog.py (8 actions)
│   ├── safety/                   # restore_point.py, advisory_guard.py, audit.py
│   └── security/                 # credential_vault.py (DPAPI via keyring)
└── tests/                        # Unit & adversarial pytest suites
```

---

## Disclaimer

Automated actions modify Windows settings, temporary files, network stacks, or allowlisted services. Review every action preview before confirming, back up critical data before running `requires_restore_point` repairs, and review any manual command carefully before running it as Administrator.

## License

Licensed under the **GNU General Public License v3.0** — see [LICENSE](LICENSE).

Copyright (C) 2026 GUETTAF HOUSSEM EDDINE

## Author

**Guettaf Houssem Eddine**
Akli Mohand Oulhadj University, Bouira, Algeria
Email: hossam.guettaf@proton.me
GitHub: [@Guettaf-hossam](https://github.com/Guettaf-hossam)
