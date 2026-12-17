[Setup]
AppName=PIN Verification
AppVersion=1.0
DefaultDirName={autopf}\PinVerification
OutputDir=installer
OutputBaseFilename=PinVerificationSetup

[Files]
Source: "dist\PinVerification\*"; DestDir: "{app}"; Flags: recursesubdirs

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"

[Icons]
Name: "{autoprograms}\PIN Verification"; Filename: "{app}\PinVerification.exe"
Name: "{autodesktop}\PIN Verification"; Filename: "{app}\PinVerification.exe"; Tasks: desktopicon