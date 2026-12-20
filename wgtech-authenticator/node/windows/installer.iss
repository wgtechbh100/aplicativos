; WG TECH Authenticator — instalador do servidor para Windows (Inno Setup 6)
; Compilado pelo GitHub Actions: ISCC /DDist=<pasta dist> /DOutDir=<saida> installer.iss
; dist\app      = pasta node\ com node_modules
; dist\runtime  = node.exe (Node.js LTS portátil)
; dist\mariadb  = MariaDB portátil (banco interno)

#ifndef Dist
  #define Dist "..\..\dist"
#endif
#ifndef OutDir
  #define OutDir "..\..\out"
#endif
#ifndef AppVer
  #define AppVer "1.0.0"
#endif

[Setup]
AppId={{90A375FA-3A17-4B14-AF20-540BA7D2CEE9}
AppName=WG TECH Authenticator
AppVersion={#AppVer}
AppVerName=WG TECH Authenticator {#AppVer}
AppPublisher=WG TECH
DefaultDirName=C:\WGTech\Authenticator
DefaultGroupName=WG TECH Authenticator
DisableProgramGroupPage=yes
OutputDir={#OutDir}
OutputBaseFilename=WGTECH-Authenticator-Servidor-Setup-{#AppVer}
SetupIconFile=wgtech.ico
UninstallDisplayIcon={app}\wgtech.ico
Compression=lzma2/max
SolidCompression=yes
PrivilegesRequired=admin
; Sem trava de arquitetura: instala em Windows 32 e 64 bits (escolhe os arquivos certos).
ArchitecturesInstallIn64BitMode=x64
WizardStyle=modern
CloseApplications=no

[Languages]
Name: "ptbr"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "desktopicon"; Description: "Criar atalho ""Abrir painel"" na Área de Trabalho"; GroupDescription: "Atalhos:"

[Files]
Source: "{#Dist}\app\*"; DestDir: "{app}\app"; Flags: recursesubdirs createallsubdirs ignoreversion; Excludes: "config\config.js,logs\*,storage\*,tests\*"
Source: "{#Dist}\runtime-x64\*"; DestDir: "{app}\runtime"; Flags: recursesubdirs createallsubdirs ignoreversion; Check: Is64BitInstallMode
Source: "{#Dist}\runtime-x86\*"; DestDir: "{app}\runtime"; Flags: recursesubdirs createallsubdirs ignoreversion; Check: not Is64BitInstallMode
Source: "{#Dist}\mariadb-x64\*"; DestDir: "{app}\mariadb"; Flags: recursesubdirs createallsubdirs ignoreversion; Check: Is64BitInstallMode
Source: "{#Dist}\mariadb-x86\*"; DestDir: "{app}\mariadb"; Flags: recursesubdirs createallsubdirs ignoreversion; Check: not Is64BitInstallMode
Source: "wgtech.ico"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
Name: "{group}"
Name: "{app}\data"; Flags: uninsneveruninstall
Name: "{app}\app\logs"

[INI]
Filename: "{group}\Abrir painel.url"; Section: "InternetShortcut"; Key: "URL"; String: "http://localhost:8088/login.php"
Filename: "{group}\Abrir painel.url"; Section: "InternetShortcut"; Key: "IconFile"; String: "{app}\wgtech.ico"
Filename: "{group}\Abrir painel.url"; Section: "InternetShortcut"; Key: "IconIndex"; String: "0"
Filename: "{autodesktop}\WG TECH Painel.url"; Section: "InternetShortcut"; Key: "URL"; String: "http://localhost:8088/login.php"; Tasks: desktopicon
Filename: "{autodesktop}\WG TECH Painel.url"; Section: "InternetShortcut"; Key: "IconFile"; String: "{app}\wgtech.ico"; Tasks: desktopicon
Filename: "{autodesktop}\WG TECH Painel.url"; Section: "InternetShortcut"; Key: "IconIndex"; String: "0"; Tasks: desktopicon

[Icons]
Name: "{group}\Configurar WG TECH Authenticator"; Filename: "{app}\app\windows\configurar.cmd"; WorkingDir: "{app}\app"; IconFilename: "{app}\wgtech.ico"
Name: "{group}\Verificar WhatsApp"; Filename: "{app}\app\windows\configurar.cmd"; Parameters: "--whatsapp"; WorkingDir: "{app}\app"; IconFilename: "{app}\wgtech.ico"
Name: "{group}\Trocar endereços dos motores"; Filename: "{app}\app\windows\configurar.cmd"; Parameters: "--motores"; WorkingDir: "{app}\app"; IconFilename: "{app}\wgtech.ico"
Name: "{group}\Ver status do servidor"; Filename: "{app}\app\windows\ver-status.bat"; WorkingDir: "{app}\app"; IconFilename: "{app}\wgtech.ico"
Name: "{group}\Pasta de logs"; Filename: "{app}\app\logs"
Name: "{group}\Desinstalar WG TECH Authenticator"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\app\windows\configurar.cmd"; WorkingDir: "{app}\app"; Description: "Abrir o assistente de configuração (recomendado)"; Flags: postinstall waituntilterminated skipifsilent

[UninstallRun]
Filename: "{app}\app\windows\desinstalar.cmd"; Flags: runhidden waituntilterminated; RunOnceId: "ParaServicos"

[UninstallDelete]
Type: files; Name: "{group}\Abrir painel.url"
Type: files; Name: "{autodesktop}\WG TECH Painel.url"

[Code]
function InitializeSetup(): Boolean;
var V: TWindowsVersion;
begin
  GetWindowsVersionEx(V);
  Result := True;
  if V.Major < 10 then
  begin
    MsgBox('O WG TECH Authenticator precisa do Windows 10 ou Windows 11 (32 ou 64 bits).' + #13#10 + #13#10 +
      'Este computador está com uma versão anterior do Windows (' + IntToStr(V.Major) + '.' + IntToStr(V.Minor) + ').' + #13#10 +
      'O Node.js e o banco de dados usados pelo servidor não funcionam nela.', mbError, MB_OK);
    Result := False;
  end;
end;

procedure StopEverything();
var R: Integer;
begin
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "WG TECH Authenticator"', '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -Command "Get-NetTCPConnection -LocalPort 8088 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }"',
    '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop WGTechAuthDB', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(2500);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  // Atualização: para o servidor e o banco para poder substituir os arquivos.
  StopEverything();
  Result := '';
end;
