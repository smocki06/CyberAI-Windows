#define MyAppName "Cyber AI"
#define MyAppVersion "1.2.0"
#define MyAppPublisher "Cyber AI"
#define MyAppExeName "CyberAI.exe"
[Setup]
AppId={{B56F4A8B-2E5A-4C18-9F27-CA9B0B5A1A91}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Cyber AI
DefaultGroupName=Cyber AI
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=CyberAI-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UninstallDisplayIcon={app}\{#MyAppExeName}
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: checkedonce
[Files]
Source: "..\dist\CyberAI\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\Cyber AI"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\Cyber AI"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon
[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch Cyber AI"; Flags: nowait postinstall skipifsilent
