[Setup]
AppId={{B56F4A8B-2E5A-4C18-9F27-CA9B0B5A1A91}
AppName=Cyber AI
AppVersion=1.2.0
AppPublisher=Cyber AI
DefaultDirName={localappdata}\Programs\Cyber AI
DefaultGroupName=Cyber AI
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=CyberAI-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
SetupLogging=yes
UninstallDisplayIcon={app}\CyberAI.exe
[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: checkedonce
[Files]
Source: "..\dist\CyberAI\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\Cyber AI"; Filename: "{app}\CyberAI.exe"
Name: "{autodesktop}\Cyber AI"; Filename: "{app}\CyberAI.exe"; Tasks: desktopicon
[Run]
Filename: "{app}\CyberAI.exe"; Description: "Launch Cyber AI"; Flags: nowait postinstall skipifsilent

