#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif

[Setup]
AppId=HydratClient
AppName=Hydrat
AppVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\Hydrat
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os or arm64
ArchitecturesInstallIn64BitMode=x64os or arm64
MinVersion=10.0
OutputBaseFilename=hydrat-client-windows-setup
Compression=lzma2
SolidCompression=yes
UninstallDisplayIcon={app}\hydrat-client.exe

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Files]
Source: "..\installer-input\amd64\*"; DestDir: "{app}"; Flags: ignoreversion; Check: not IsArm64
Source: "..\installer-input\arm64\*"; DestDir: "{app}"; Flags: ignoreversion; Check: IsArm64

[Icons]
Name: "{userprograms}\Hydrat"; Filename: "{app}\hydrat-client.exe"; WorkingDir: "{app}"
Name: "{userdesktop}\Hydrat"; Filename: "{app}\hydrat-client.exe"; WorkingDir: "{app}"
