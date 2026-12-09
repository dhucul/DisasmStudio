; Inno Setup script for DisasmStudio.
; Packages the self-contained Release publish (no .NET runtime prerequisite).
;
; Build the payload first, then compile this script:
;   dotnet publish src\DisasmStudio.Wpf -c Release -r win-x64 --self-contained true -o installer\payload -p:PublishSingleFile=false -p:DebugType=none
;   "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" installer\DisasmStudio.iss
; Output: installer\Output\DisasmStudio-Setup-<version>.exe
; (installer\build-installer.ps1 does both. The payload lives in installer\payload — NOT in bin\ — so it never
;  clutters bin\Release\net10.0-windows\ next to the framework-dependent dev-run exe.)

#define MyAppName "DisasmStudio"
#define MyAppVersion "2.38.20"
#define MyAppPublisher "David Hucul"
#define MyAppExeName "DisasmStudio.exe"
#define PublishDir "payload"
#define IconFile "..\src\DisasmStudio.Wpf\DisasmStudio.ico"

[Setup]
AppId={{A7F3C2E1-9B4D-4E6A-8C1F-2D5B7E9A1C3F}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
; Stamp the setup .exe's own version resource (Explorer Properties -> Details); AppVersion alone doesn't.
VersionInfoVersion={#MyAppVersion}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription={#MyAppName} Setup
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\{#MyAppExeName}
OutputDir=Output
OutputBaseFilename=DisasmStudio-Setup-{#MyAppVersion}
SetupIconFile={#IconFile}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; All-users (Program Files) by default; the user can choose "just me" on the privileges dialog.
PrivilegesRequired=admin
PrivilegesRequiredOverridesAllowed=dialog

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#PublishDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
Type: files; Name: "{app}\mdbghost\win-x64\ClrDebug.dll"
Type: files; Name: "{app}\mdbghost\win-x86\ClrDebug.dll"
Type: files; Name: "{app}\ICSharpCode.Decompiler.dll"
Type: files; Name: "{app}\Gee.External.Capstone.dll"
Type: files; Name: "{app}\capstone.dll"
Type: files; Name: "{app}\Iced.dll"

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall skipifsilent
