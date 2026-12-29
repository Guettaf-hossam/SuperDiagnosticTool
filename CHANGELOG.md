# Changelog

All notable changes to SuperDiagnosticTool will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.1] - 2026-12-29

### Fixed
- **Gemini API Key Validation (`src/security/credential_vault.py`, `src/cli.py`):** Removed the hardcoded `AIza` prefix requirement that rejected Google AI Studio's new `AQ.` Auth Keys (introduced May 2026). Added `CredentialVault.normalize_api_key()` to cleanly strip whitespace, invisible BOM/zero-width chars, surrounding quotes, and pasted `GEMINI_API_KEY=` / `GOOGLE_API_KEY=` prefixes; validates printable ASCII keys of length 20–512 without spaces.
- **Secret Scrubbing (`src/redactor.py`):** Added `AQ.` Auth Key scrubbing alongside legacy `AIza` keys so surfaced errors and HTML reports never leak new-format Gemini keys.
- **401 Activation Hint (`src/ai/gemini_client.py`):** Added a concise hint on HTTP `401` responses noting that newly generated `AQ.` keys may take ~60 seconds to activate.
- **Environment Variable Fallback (`src/cli.py`):** Added `GOOGLE_API_KEY` env var fallback alongside `GEMINI_API_KEY`.

## [1.1.0] - 2026-12-24

### Added
- **Modular Architecture (`src/`):** Split the 1,060-line `super_diagnose_v2.py` monolith into focused modules (`src/collectors/`, `src/rules.py`, `src/redactor.py`, `src/ai/`, `src/actions/`, `src/safety/`, `src/reporting.py`, `src/cli.py`), reducing `super_diagnose_v2.py` to a thin pre-UAC / UAC entrypoint shim with lazy imports.
- **Declarative 8-Action Registry (`src/actions/`):** Replaced free-form LLM-authored PowerShell execution with 8 pre-audited actions (`flush_dns`, `renew_dhcp_lease`, `clear_temp_files`, `restart_safe_service`, `run_sfc_scan`, `run_dism_restorehealth`, `reset_winsock`, `reset_tcpip_stack`) using a shared binary-mode `Popen` cancellable runner (`shell=False`, explicit per-action timeouts, `utf-16-le` decoding for `sfc.exe`, partial-reset warning handling for `netsh int ip reset`, `reboot_required` banners).
- **Strict Parameter & Path Containment:** `restart_safe_service` enforces a positive 7-service allowlist (`Spooler`, `WSearch`, `wuauserv`, `bits`, `Dhcp`, `AudioSrv`, `bthserv` — excluding `WinDefend`, `mpssvc`, `EventLog`, and non-stoppable `Dnscache`) with async `sc.exe stop`/poll/`start`. `clear_temp_files` validates `%TEMP%` roots, prunes symlink/reparse directories in-place in `os.walk(..., topdown=True, followlinks=False)` using Python 3.11.9-safe `islink` OR `FILE_ATTRIBUTE_REPARSE_POINT`, and enforces `os.path.commonpath` containment.
- **Verify-or-Create System Restore Point Gate (`src/safety/restore_point.py`):** Never modifies `SystemRestorePointCreationFrequency`. Converts WMI DMTF `CreationTime` to UTC ISO-8601, checks all `< 24 h` restore points (no `*SuperDiagnostic*` filter), compares pre/post `SequenceNumber` to distinguish `created` vs `verified`, and downgrades `requires_restore_point` actions to read-only `advisory_steps` when System Protection is disabled or unverified.
- **Outbound PII Redaction & Local Secret Scrubbing (`src/redactor.py`):** Deterministic session-scoped pseudonymization (`<USER_1>`, `<USER_2>+`, `<HOST_1>`, `<UNC_N>`, `<IP_N>`, `<MAC_N>`, `<EMAIL_N>`) on outbound Gemini payloads only, supporting usernames with spaces and non-active profiles while preserving system paths (`Public`, `Default`, `Default User`, `All Users`) and DNS/loopback IPs. `scrub_secrets()` (`<REDACTED_SECRET>`) runs on both outbound payloads and local HTML reports/exception logs.
- **Structured `google-genai` Integration (`src/ai/`):** Migrated from `google-generativeai` to `google-genai>=3.12.0,<4.0.0` (with `httpx2`/`httpcore2`, `pydantic>=2.0.0`) using a split-field OpenAPI-safe Pydantic schema (`simple_actions` + `service_restart_actions`), `HttpOptions(timeout=30_000)`, `GEMINI_MODEL` override, 2 retries (`2 s`/`4 s`) on transient `429`/`5xx`, and automatic fallback to local rules.
- **Offline Diagnostics & Low-Overhead Collection:** Added `--offline` CLI flag, interactive `Continue in Offline Mode` prompt option, `evaluate_rules()` with 6 deterministic pure-Python rules (`low_disk_space`, `high_memory_pressure`, `sustained_cpu_saturation`, `network_dns_failure`, `critical_event_errors`, `pending_reboot_detected`), and native `psutil`/`winreg`/`socket` collectors (zero `cmdline`) plus at most 1 batched PowerShell 5.1 UTF-8 JSON call (`UTF8Encoding($false)`, `NoMatchingEventsFound,*` -> `[]`, separate Level `1` vs Level `2` 72 h Event Log queries).
- **Read-Only Advisory Guard & Rotating Audit Log:** Added `src/safety/advisory_guard.py` (default banner on every LLM `manual_command` + high-severity pattern highlighter) and `src/safety/audit.py` writing append-only UTF-8 JSONL to `%LOCALAPPDATA%\SuperDiagnosticTool\logs\audit.jsonl` via stdlib `RotatingFileHandler` (5 MB max, 3 backups).
- **Release & CI Hardening:** Added `[InstallDelete]` for `{app}\_internal` in `setup_config.iss` (cleaning stale `v1.0.7` DLLs on upgrade), enforced `<= 40 MB` installer ceiling (`MAX_INSTALLER_BYTES`) in `scripts/verify_release.py`, added `python -m src.selftest` to `.github/workflows/ci.yml`, and added offline `DiagnosticResponse.model_json_schema()` + `certifi.where()` checks to `src/selftest.py`.

### Changed
- **HTML Reporting (`src/reporting.py`):** Zero raw LLM HTML (`html.escape(..., quote=True)` on all fields, strict CSP meta tag, privacy notice banner, `src.version.__version__` footer, removed legacy `.replace('"', '')` artifact).
- **Credential Vault (`src/security/credential_vault.py`):** `migrate_from_file()` validates legacy keys before storing, refuses to overwrite an existing valid vault key, and logs a loud security warning if plaintext cleanup fails.
- **Build Pipeline (`build.py`):** Switched PyInstaller bundling to `google.genai`, `pydantic_core`, `pydantic`, `httpx2`, `httpcore2`, `anyio._backends._asyncio`, and `certifi`, dropping `grpc`/`proto`, with stale `google-generativeai` cleanup in reused `.build-venv`.
- **Documentation:** Updated `README.md`, `SECURITY.md`, and `TRUST_GUIDE.md` for `v1.1.0` and removed stale `gemini.key`, `setup_trust.ps1`, and `dist\SuperDiagnosticTool.exe` guidance.

### Removed
- Atomically retired `src/safety/validator.py` (`ScriptValidator`, `CriticalPathInterceptor`), `src/safety/sandbox.py`, `src/safety/dry_run.py`, `src/safety/enhanced_monitoring.py`, `src/safety/knowledge_base.py`, `_save_readonly_script()`, unused legacy `RestorePointManager` methods, and `tests/test_validator.py`.

## [1.0.7] - 2026-12-24

### Security
- **Fail-Closed AST Validation (`src/safety/validator.py`):** Replaced fail-open regex fallback and temp-file AST parsing with in-memory UTF-8 `stdin` -> `Parser::ParseInput` inspection (zero temp `.ps1` files on disk, explicit PowerShell 5.1 `@(...)` JSON serialization and `-Depth 5`).
- **Closed Verified v1.0.6 Bypasses:** Hard-blocks parse errors/timeouts, `.NET` type/method invocations (`InvokeMemberExpressionAst`, `TypeExpressionAst`), `FileRedirectionAst`, drive-qualified assignments, zero-command scripts, aliases, backticks (command head and args), non-literal destructive arguments (positive AST node allowlist), pipeline-fed destructive commands, `..` path traversal, forward-slash/bare-root/relative-wildcard `Remove-Item` targets, shell escapes, and critical Windows services/processes (`WinDefend`, `mpssvc`, `EventLog`, `SecurityHealthService`, `wscsvc`, `BFE`, `RpcSs`, `lsass`, `csrss`, `wininit`).
- **Removed Elevated Override (`super_diagnose_v2.py`):** Removed the `CONFIRM` override prompt in the `CriticalPathInterceptor` path and removed pre-validation `re.sub` mutations on `fix_script` (lines 814–815).
- **Read-Only Remediation Artifacts:** Routed all five unexecuted script save paths (intercepted, blocked, declined, restore-point declined, and manual selective rollback) through `_save_readonly_script(...)` producing collision-safe read-only (`stat.S_IREAD`) UTF-8 `.txt` files instead of executable `.ps1`.
- **HTML Report Hardening:** Escaped all `collected_data` keys and values with `html_lib.escape(..., quote=True)` in `generate_super_html()` and added a strict CSP meta tag (`default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none';`).

### Added
- Adversarial `pytest` suites (`tests/test_validator.py` and `tests/test_report_and_artifacts.py`) replacing untracked root `test_security.py`.
- GitHub Actions PR/push CI workflow (`.github/workflows/ci.yml`) running `python -m pytest -v` on `windows-latest`.
- `.gitattributes` to enforce consistent LF/CRLF line endings across platforms.

### Changed
- Updated `.github/workflows/release.yml` to run `python -m pytest -v` in the runner's Python environment (outside `.build-venv`) before `python build.py`.
- Bumped `src/version.py` from `1.0.6` to `1.0.7`.

## [1.0.6] - 2026-12-24

### Fixed
- **Release Packaging (supersedes v1.0.5):** Shipped a proper Inno Setup 6 Windows installer (`SuperDiagnosticTool_Setup_v1.0.6.exe`) instead of the raw standalone PyInstaller binary accidentally published on release `1.0.5`.
- **Frozen Path Resolution:** Added `src/paths.py` so bundled assets (`sys._MEIPASS`), executable directory, and writable user data no longer resolve to the temporary `_MEIxxxx` extraction directory.
- **Frozen UAC Relaunch:** Fixed `ShellExecuteW("runas")` relaunch so frozen builds pass only properly quoted `sys.argv[1:]` (never passing `sys.executable` back to itself) and handle UAC cancellation gracefully instead of exiting silently.
- **Version Single Source of Truth:** Added `src/version.py` so the banner, PyInstaller PE metadata, Inno Setup installer, and CI release gate all share the same version string.

### Added
- Pre-UAC CLI flags: `--version`, `--self-test` (JSON runtime/import/asset/path verification), and `--open-reports`.
- Reproducible isolated `.build-venv` build pipeline (`build.py` + `requirements-build.txt`) using PyInstaller `--onedir` wrapped in Inno Setup 6.
- Automated pre-release verification script (`scripts/verify_release.py`) that blocks raw binaries, validates Inno Setup signature and PE version metadata, generates `SHA256SUMS.txt`, and runs a silent `/CURRENTUSER` install/uninstall test.
- Start Menu shortcut **Open Diagnostic Reports** to open the per-user reports folder directly.
- Updated `.github/workflows/release.yml` with strict tag/version validation and installer-only asset publishing.

### Changed
- Diagnostic reports and remediation/rollback scripts are now stored in `%LOCALAPPDATA%\SuperDiagnosticTool\AI_Reports` (avoiding Program Files permission errors, OneDrive sync locks, and Defender Controlled Folder Access).
- Includes AST-based PowerShell script validation improvements and removal of the unused `watermark.py` module from commits since `1.0.5`.

---

## [1.0.2] - 2026-02-10

### Enhanced
- **API Key Validation:** Improved validation logic to prevent over-sanitization while ensuring key integrity
  - Added `validate_key()` function to verify API key format
  - Removed aggressive regex sanitization that could corrupt keys
  - Better error messages when saved keys are invalid
  - Automatic cleanup of corrupted key files
  
- **HTML Report Security:** Enhanced HTML report generation with proper sanitization
  - Added `sanitize_ai_html()` function to safely handle AI-generated content
  - Removes potentially dangerous script and style tags from AI responses
  - Strips event handlers (onclick, onload, etc.) from HTML content
  - Uses `html.escape()` for user input to prevent XSS attacks
  - Maintains readability while ensuring security

### Fixed
- API key loading now properly validates before use
- HTML reports are now secure against potential XSS vulnerabilities from AI responses

### Technical
- Implemented proper HTML sanitization regex patterns
- Added content security measures for AI-generated HTML
- Enhanced key validation with format checking

---

## [1.0.1] - 2026-01-25

### Fixed
- **CRITICAL:** API key not persisting between program sessions
  - **Root Cause 1:** Over-aggressive regex sanitization (`re.sub`) was corrupting API keys during save
  - **Root Cause 2:** Script used `os.getcwd()` instead of script directory, causing keys to be saved in different locations
  - **Root Cause 3:** Old/invalid API key stored in Windows Environment Variable took precedence over file
  - Removed destructive regex sanitization - now uses simple `.strip()` only
  - Changed to use `SCRIPT_DIR` instead of current working directory
  - Added UTF-8 encoding to all file operations
  - Improved error messages and added detailed logging

### Changed
- API key input now shows characters (visible input) to support Ctrl+V paste on Windows
- Added validation loop - program won't proceed with empty/invalid key
- Enhanced file I/O operations with explicit UTF-8 encoding
- Added automatic deletion of corrupted key files
- Improved error handling with user-friendly messages
- Added validation before `genai.configure()` to prevent silent failures

### Security
- Added internal integrity verification system
- Implemented memory-safe execution patterns
- Enhanced code signing readiness
- Added core logic validation signatures
- Debug logging to track API key loading process
- Better user feedback during key input process

### Added
- New validation function `validate_key()` to check API key format
- Error handling for environment variable conflicts

### Technical
- Replaced `re.sub(r'[^a-zA-Z0-9\-\._]', '', key)` with `.strip()`
- Added `SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))`
- Added `encoding="utf-8"` parameter to all `open()` calls
- Replaced `except: pass` with proper exception handling
- Changed `return ""` to `sys.exit(1)` for invalid input
- Added environment variable validation before using `os.getenv()`


---

## [1.0.0] - 2026-01-24

### Added
- Initial production release
- AI-powered system diagnostics using Google Gemini 2.5 Flash
- Universal hardware support (1-128+ CPU cores)
- Automated PowerShell remediation scripts
- Professional HTML reports with dark theme
- Security-first architecture with 6-layer validation
- Automatic system restore point creation
- Custom diagnostic icon with "Pulse" design
- Comprehensive system scanning:
  - CPU, RAM, Disk health
  - Network diagnostics
  - Security integrity checks
  - Event log analysis
  - Bluetooth status
  - GPU information
  - Startup applications
  - Failed services detection

### Security
- Multi-level script validation before execution
- Dry-run simulation mode
- User confirmation required for all changes
- System restore point integration
- Monitored execution with change detection

---

## Release Types

- **Major (X.0.0):** Breaking changes, major new features
- **Minor (1.X.0):** New features, backward compatible
- **Patch (1.0.X):** Bug fixes, security patches

---

[1.0.2]: https://github.com/Guettaf-hossam/SuperDiagnosticTool/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Guettaf-hossam/SuperDiagnosticTool/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Guettaf-hossam/SuperDiagnosticTool/releases/tag/v1.0.0
