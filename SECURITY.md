# Security Notice

## API Key Protection

**IMPORTANT:** This repository does NOT include any API keys.

### First-Time Setup

When you run `SuperDiagnosticTool.exe` for the first time, you can either:
1. Enter your Google Gemini API key (stored securely in Windows Credential Manager via DPAPI), or
2. Select **Continue in Offline Mode** (or launch with `--offline`) to run local diagnostics and the 6 deterministic rules with zero cloud calls.

### How to Get Your API Key

1. Visit: https://aistudio.google.com/app/apikey
2. Sign in with your Google account
3. Click "Create API Key"
4. Copy the generated key

### Key Storage

Your API key is stored securely in **Windows Credential Manager** (DPAPI-encrypted per user account) via `CredentialVault` (`keyring`).

- **Environment variable override:** `GEMINI_API_KEY` is checked before the vault.
- **One-time legacy migration:** If an older plaintext `gemini.key` file is present next to the executable or under `%LOCALAPPDATA%\SuperDiagnosticTool`, it is validated, migrated into Windows Credential Manager (without overwriting an already-valid vault key), and deleted. If deletion fails due to permissions or locks, a `SECURITY WARNING` is logged.

### Privacy, Redaction & Safe Remediation

- **Outbound PII pseudonymization:** Before any call to Google Gemini (`google-genai`), active and non-active user profile paths, hostnames, UNC shares, emails, MAC addresses, and non-allowlisted IPs are replaced with session-scoped placeholders (`<USER_1>`, `<USER_2>+`, `<HOST_1>`, `<UNC_N>`, `<IP_N>`, `<MAC_N>`, `<EMAIL_N>`). Process command lines (`Win32_Process.CommandLine` / `psutil` `cmdline`) are never collected.
- **Secret scrubbing:** Credential patterns (`AIza...`, `Bearer`/JWT tokens, AWS access key IDs, and `password`/`token`/`secret`/`api_key` values) are replaced with `<REDACTED_SECRET>` in both outbound payloads and local HTML reports/exception logs.
- **Zero arbitrary LLM PowerShell execution:** Gemini cannot author or execute free-form PowerShell scripts. Automated actions are restricted to a pre-audited 8-action registry (`shell=False`, strict 7-service allowlist excluding `WinDefend`, `mpssvc`, `EventLog`, and `Dnscache`, canonical path and reparse-point containment for `%TEMP%` cleanup, and verify-or-create System Restore Point gating).
- **Advisory commands:** Every LLM-suggested `manual_command` is rendered as escaped plain text with a default caution banner, plus escalated highlighting from `src/safety/advisory_guard.py` for suspicious patterns.
- **Audit logging:** Action proposals, approvals, declines, downgrades, rejections, and outcomes are appended to `%LOCALAPPDATA%\SuperDiagnosticTool\logs\audit.jsonl` (5 MB rotation, 3 backups).
- **Elevated `LOCALAPPDATA` note:** If UAC elevates under a separate administrator account, reports and logs are written under that elevated account's `%LOCALAPPDATA%\SuperDiagnosticTool` directory; the CLI prints both exact paths at the end of each scan.

### Security Best Practices

- **Never share your API key** with others
- **Review HTML reports before sharing publicly** (secrets are scrubbed, but local file paths and device names remain readable locally)
- **Regenerate your key** if you suspect it has been compromised

---

**Note:** The developer's personal API key is NOT included in this repository or any releases.
