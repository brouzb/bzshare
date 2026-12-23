#define MyAppName "BZShare"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "BZShare"
#define MyAppExeName "bzshare.exe"

[Setup]
AppId={{7D3A9C14-5B2E-4F81-A609-3E8C1B4D92F1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=BZShare_Setup_v{#MyAppVersion}
SetupIconFile=..\assets\bzshare.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""BZShare Discovery (Private)"""; Flags: runhidden; StatusMsg: "Configuring Private network discovery rule..."
Filename: "netsh.exe"; Parameters: "advfirewall firewall add rule name=""BZShare Discovery (Private)"" dir=in action=allow program=""{app}\{#MyAppExeName}"" protocol=UDP localport=45879 profile=private"; Flags: runhidden; StatusMsg: "Configuring Private network discovery rule..."
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent shellexec runascurrentuser

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM {#MyAppExeName}"; Flags: runhidden; RunOnceId: "KillBZShare"
Filename: "schtasks.exe"; Parameters: "/Delete /TN ""BZShare AutoStart"" /F"; Flags: runhidden; RunOnceId: "DelAutoStart"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$ErrorActionPreference='SilentlyContinue'; Get-SmbShare -Name 'BZShare' | Remove-SmbShare -Force; if(Get-LocalUser -Name 'BZShareUser'){{ Disable-LocalUser -Name 'BZShareUser' }; foreach($r in @('BZShare SMB (Private)','BZShare Web (Private)','BZShare Discovery (Private)')){{ Get-NetFirewallRule -DisplayName $r | Remove-NetFirewallRule }"""; Flags: runhidden; RunOnceId: "CleanupBZShare"
