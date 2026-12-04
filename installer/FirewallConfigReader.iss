; Inno Setup 6 script for Firewall Config Reader (Option 2: Embedded Python)

#define MyAppName "Firewall Config Reader"
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif
#define MyAppPublisher "Firewall Config Reader"
#define MyAppURL "https://github.com/udin321/firewall-config-reader"
#define MyAppExe "python\pythonw.exe"
#define MyAppParams """{app}\app\windows_desktop_launcher.py"""

[Setup]
AppId={{8F9C3F7D-6D8E-4E2A-B4E9-5B17E9C4A102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={localappdata}\Programs\FirewallConfigReader
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
DisableProgramGroupPage=yes
OutputDir=..\dist
OutputBaseFilename=FirewallConfigReader-Setup
Compression=lzma2/normal
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName={#MyAppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\build\windows_embed\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Parameters: {#MyAppParams}; WorkingDir: "{app}\app"
Name: "{group}\{#MyAppName} (Debug Console)"; Filename: "{app}\LaunchFirewallConfigReader.bat"; Parameters: "--debug"; WorkingDir: "{app}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Parameters: {#MyAppParams}; WorkingDir: "{app}\app"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExe}"; Parameters: {#MyAppParams}; WorkingDir: "{app}\app"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
