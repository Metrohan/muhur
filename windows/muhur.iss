[Setup]
AppId={{8E9B7D4A-3F1C-4B8E-9A2D-5C6F1E0A2B3C}
AppName=Mühür
AppVersion=0.3.1
AppPublisher=Metrohan
AppPublisherURL=https://github.com/Metrohan/muhur
DefaultDirName={localappdata}\Muhur
DefaultGroupName=Mühür
PrivilegesRequired=lowest
OutputDir=..\dist\windows
OutputBaseFilename=Muhur-Setup
SetupIconFile=muhur.ico
UninstallDisplayIcon={app}\Muhur.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Masaüstü kısayolu oluştur"; GroupDescription: "Kısayollar:"
Name: "autostart"; Description: "Windows açılışında Mühür tarayıcı köprüsünü arka planda başlat"; GroupDescription: "Otomatik Başlatma:"

[Files]
Source: "..\dist\Muhur\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Mühür"; Filename: "{app}\Muhur.exe"
Name: "{autodesktop}\Mühür"; Filename: "{app}\Muhur.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Muhur"; ValueData: """{app}\Muhur.exe"" --headless"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\Muhur.exe"; Description: "Mühür'ü şimdi başlat"; Flags: nowait postinstall skipifsilent
