#define AppVersion "0.1.0"
[Setup]
AppId=PersonalCodingLab.BitChatWindows
AppName=BitChat Windows
AppVersion={#AppVersion}
DefaultDirName={localappdata}\Programs\BitChat Windows
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\..\release-output
OutputBaseFilename=BitChatWindows-{#AppVersion}-win-x64-Setup
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\BitchatWindows.exe
AppSupportURL=https://github.com/personal-coding-lab/bitchat-pc-version/issues
[Files]
Source: "..\..\release-publish\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs; Excludes: "*.pdb"
[Icons]
Name: "{userprograms}\BitChat Windows"; Filename: "{app}\BitchatWindows.exe"
[Run]
Filename: "{app}\BitchatWindows.exe"; Description: "Launch BitChat Windows"; Flags: nowait postinstall skipifsilent
