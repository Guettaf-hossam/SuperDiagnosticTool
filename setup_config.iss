; Inno Setup Configuration for Super Diagnostic Tool
; Author: Hossam Guettaf
; Compiled by build.py with: ISCC /DAppVersion=X.Y.Z setup_config.iss

#ifndef AppVersion
  #error AppVersion must be passed via /DAppVersion=x.y.z
#endif

[Setup]
AppId={{BF55FDB3-1A6E-48F7-A3C7-5B9554907A0C}
AppName=Super Diagnostic Tool
AppVersion={#AppVersion}
AppVerName=Super Diagnostic Tool {#AppVersion}
AppPublisher=Hossam Guettaf - Open Source
AppPublisherURL=https://github.com/Guettaf-hossam/SuperDiagnosticTool
AppSupportURL=https://github.com/Guettaf-hossam/SuperDiagnosticTool/issues
AppUpdatesURL=https://github.com/Guettaf-hossam/SuperDiagnosticTool/releases
VersionInfoVersion={#AppVersion}.0
VersionInfoProductVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoTextVersion={#AppVersion}
VersionInfoCompany=Hossam Guettaf - Open Source
VersionInfoDescription=Super Diagnostic Tool Setup
VersionInfoProductName=Super Diagnostic Tool
DefaultDirName={autopf}\SuperDiagnosticTool
DefaultGroupName=Super Diagnostic Tool
DisableProgramGroupPage=yes
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=commandline
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\SuperDiagnosticTool.exe
UninstallDisplayName=Super Diagnostic Tool {#AppVersion}
LicenseFile=LICENSE
OutputDir=release_installer
OutputBaseFilename=SuperDiagnosticTool_Setup_v{#AppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
DisableWelcomePage=no
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "dist\SuperDiagnosticTool\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "TRUST_GUIDE.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Super Diagnostic Tool"; Filename: "{app}\SuperDiagnosticTool.exe"
Name: "{group}\Open Diagnostic Reports"; Filename: "{app}\SuperDiagnosticTool.exe"; Parameters: "--open-reports"
Name: "{group}\Uninstall Super Diagnostic Tool"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Super Diagnostic Tool"; Filename: "{app}\SuperDiagnosticTool.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\SuperDiagnosticTool.exe"; Description: "Launch Super Diagnostic Tool"; Flags: postinstall nowait skipifsilent shellexec unchecked

[InstallDelete]
; Clean stale PyInstaller _internal binaries from prior versions on in-place upgrade
Type: filesandordirs; Name: "{app}\_internal"

[UninstallDelete]
; Remove installed application directory contents; preserve user data in %LOCALAPPDATA%\SuperDiagnosticTool\AI_Reports and %LOCALAPPDATA%\SuperDiagnosticTool\logs
Type: filesandordirs; Name: "{app}"
