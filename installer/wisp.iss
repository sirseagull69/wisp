; Inno-Setup-Skript für Wisp – wird vom GitHub-Build aufgerufen:  iscc /DMyVersion=1.2.3 installer\wisp.iss
#ifndef MyVersion
  #define MyVersion "0.0.0"
#endif

[Setup]
AppId={{6B1E2C7A-4F5D-4E2B-9A8C-57A1D0B3E9F1}
AppName=Wisp
AppVersion={#MyVersion}
AppPublisher=Nils Pohler
AppPublisherURL=https://github.com/sirseagull69/wisp
DefaultDirName={localappdata}\Programs\Wisp
DefaultGroupName=Wisp
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=Wisp-Setup
SetupIconFile=..\wisp.ico
UninstallDisplayIcon={app}\Wisp.exe
UninstallDisplayName=Wisp KI-Antivirus
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
RestartApplications=no

[Languages]
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "desktopicon"; Description: "Symbol auf dem Desktop anlegen"; GroupDescription: "Zusätzlich:"

[Files]
Source: "..\dist\Wisp\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Wisp"; Filename: "{app}\Wisp.exe"
Name: "{userdesktop}\Wisp"; Filename: "{app}\Wisp.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Wisp.exe"; Description: "Wisp jetzt starten"; Flags: nowait postinstall skipifsilent
Filename: "{app}\Wisp.exe"; Flags: nowait runasoriginaluser; Check: WizardSilent

[UninstallRun]
Filename: "{cmd}"; Parameters: "/c taskkill /im Wisp.exe /f"; Flags: runhidden; RunOnceId: "KillWisp"

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "Wisp"; Flags: uninsdeletevalue dontcreatekey
