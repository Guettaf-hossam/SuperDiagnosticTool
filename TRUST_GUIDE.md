# How to Verify & Handle "Unknown Publisher" Warnings

Because SuperDiagnosticTool is a free, open-source project without a paid commercial code-signing certificate, Windows SmartScreen may display an **"Unknown Publisher"** prompt on first launch.

## Step 1: Verify Download Integrity (Recommended)

Always download only the official Inno Setup installer (`SuperDiagnosticTool_Setup_v<version>.exe`) and `SHA256SUMS.txt` from the [GitHub Releases](https://github.com/Guettaf-hossam/SuperDiagnosticTool/releases) page, then verify the SHA256 hash in PowerShell:

```powershell
Get-FileHash .\SuperDiagnosticTool_Setup_v1.1.0.exe -Algorithm SHA256
```

Confirm the printed hash matches the entry in `SHA256SUMS.txt`. Never run or trust raw standalone PyInstaller binaries from third-party mirrors.

## Step 2: Proceed Past SmartScreen (Local Run)

When you see the **"Windows protected your PC"** popup after verifying the checksum:
1. Click **"More info"**.
2. Click **"Run anyway"**.
3. Run the installer to install SuperDiagnosticTool and register the Start Menu shortcuts (**Super Diagnostic Tool**, **Open Diagnostic Reports**, **Uninstall Super Diagnostic Tool**).

## Step 3: Submit to Microsoft (Global SmartScreen Reputation)

To help reduce false-positive SmartScreen warnings for all users, you can submit the official installer to Microsoft Security Intelligence:

1. Go to: **[Microsoft Security Intelligence - Submit a File](https://www.microsoft.com/en-us/wdsi/filesubmission)**
2. Select **"Software developer"** (recommended for tracking) or **"Home customer"**.
3. Upload `SuperDiagnosticTool_Setup_v<version>.exe`.
4. Select **"Incorrectly detected as malware/malicious"**.
5. Add a note such as:
   > "Open-source Windows diagnostic tool built from public source on GitHub (https://github.com/Guettaf-hossam/SuperDiagnosticTool). Please analyze and remove false-positive SmartScreen warning."
6. Microsoft typically completes review within 2–24 hours.

## Notes

- **Per-release hashes:** Every new release produces a new installer hash and updated `SHA256SUMS.txt`.
- **Preserved user data:** Upgrades and uninstalls remove `{app}` (and clean stale `{app}\_internal` binaries on upgrade) while preserving `%LOCALAPPDATA%\SuperDiagnosticTool\AI_Reports` and `%LOCALAPPDATA%\SuperDiagnosticTool\logs`.
- **Source transparency:** You can inspect the full codebase and build the installer yourself with `python build.py` and `python scripts\verify_release.py --version 1.1.0 --install-test`.
