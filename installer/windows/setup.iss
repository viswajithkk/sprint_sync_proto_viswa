; Windows installer for the desktop agent. Built by build.ps1, which passes AppVersion and AppNumber.
#ifndef AppVersion
  #error Run build.ps1 instead of compiling this file directly
#endif

[Setup]
AppId={{7D0B9C52-6E0B-4C7E-9A43-2B7B0D5C1E64}
AppName=Secure Data Wipe
AppVersion={#AppVersion}
AppVerName=Secure Data Wipe {#AppVersion}
AppPublisher=Secure Data Wipe
VersionInfoVersion={#AppNumber}
DefaultDirName={autopf}\Secure Data Wipe
; Installs for the current user, so it needs no administrator rights
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
AppMutex=SecureDataWipeAgent
SetupIconFile=..\..\secure-data-wipe-agent\icon.ico
UninstallDisplayIcon={app}\Secure Data Wipe.exe
UninstallDisplayName=Secure Data Wipe
OutputDir=..\..\dist
OutputBaseFilename=SecureDataWipe-Agent-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked

[InstallDelete]
; An update must not leave old program files behind
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\..\build\windows\app\Secure Data Wipe\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion
Source: "..\..\build\windows\THIRD-PARTY-LICENSES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Secure Data Wipe"; Filename: "{app}\Secure Data Wipe.exe"
Name: "{autodesktop}\Secure Data Wipe"; Filename: "{app}\Secure Data Wipe.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Secure Data Wipe.exe"; Description: "Open Secure Data Wipe"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Remove the secret enrollment token and the settings. Certificates that are not uploaded yet stay: they are the only proof of those wipes.
Type: files; Name: "{localappdata}\SecureDataWipe\agent_state.json"
Type: files; Name: "{localappdata}\SecureDataWipe\agent_config.json"
Type: files; Name: "{localappdata}\SecureDataWipe\certificates\submissions.json"
Type: dirifempty; Name: "{localappdata}\SecureDataWipe\certificates"
Type: dirifempty; Name: "{localappdata}\SecureDataWipe"
