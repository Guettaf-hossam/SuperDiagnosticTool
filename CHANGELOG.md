# Changelog

All notable changes to SuperDiagnosticTool will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
