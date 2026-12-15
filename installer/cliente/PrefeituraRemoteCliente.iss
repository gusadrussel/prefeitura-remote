#define MyAppName "Vyntra"
#define MyAppVersion "1.5.0"
#define MyAppExeName "Vyntra.exe"
#define PublicServerUrl "https://prefeitura-remote.onrender.com"

[Setup]
AppId={{E5197E7E-B820-4DD9-853E-55A8CDAA26CF}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Vyntra
SetupIconFile=Vyntra.ico
WizardStyle=modern
WizardImageFile=vyntra-wizard.bmp
WizardSmallImageFile=vyntra-wizard-small.bmp
DefaultDirName={autopf}\PrefeituraRemoteManaged
DefaultGroupName=Vyntra
OutputDir=..\..\dist
OutputBaseFilename=Vyntra-Setup
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
AppMutex=Global\PrefeituraRemote.ManagedAgent
CloseApplications=no
RestartApplications=no
DisableProgramGroupPage=yes
DisableDirPage=yes
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoProductName=Vyntra
VersionInfoProductVersion={#MyAppVersion}

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

[Tasks]
Name: "autostart"; Description: "Iniciar o Vyntra automaticamente ao entrar no Windows"; Flags: unchecked

[Files]
Source: "..\..\dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion; AfterInstall: ProvisionManagedProfile
#ifdef VyntraIncludeUpdater
; The helper is installed only when the build also supplies a separately
; verified trust key; the post-install code provisions ACLs and the SYSTEM task.
Source: "..\..\dist\VyntraUpdater\*"; DestDir: "{app}\VyntraUpdater"; Flags: ignoreversion recursesubdirs createallsubdirs
#ifdef VyntraIncludeUpdateKey
; Provisioning verifies the fixed location, ACL and existing trust state.
Source: "update-public-key.bin"; DestDir: "{app}\VyntraUpdater"; Flags: ignoreversion; AfterInstall: ProvisionUpdateKey
#endif
#ifdef VyntraIncludeUpdatePolicy
Source: "update-root-key.bin"; DestDir: "{app}\VyntraUpdater"; Flags: ignoreversion
Source: "update-trust-policy.json"; DestDir: "{app}\VyntraUpdater"; Flags: ignoreversion; AfterInstall: ProvisionUpdatePolicy
#endif
#ifdef VyntraIncludeNativeGuard
Source: "..\..\dist\VyntraNativeGuard.dll"; DestDir: "{app}"; Flags: ignoreversion
#endif
#endif

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "PrefeituraRemoteManaged"; Flags: deletevalue
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Vyntra"; ValueData: """{app}\{#MyAppExeName}"" --managed"; Flags: uninsdeletevalue; Tasks: autostart
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "Vyntra"; Flags: deletevalue; Tasks: not autostart

[Icons]
Name: "{autoprograms}\Vyntra"; Filename: "{app}\{#MyAppExeName}"; Parameters: "--managed --show-startup-errors"

[Run]
Filename: "{app}\{#MyAppExeName}"; Parameters: "--managed --show-startup-errors"; Description: "Abrir o Vyntra"; Flags: postinstall nowait skipifsilent runasoriginaluser

#ifdef VyntraIncludeUpdater
[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""VyntraUpdate"" /F"; Flags: runhidden
#endif

[Code]
function ProfileFile: String;
begin
  Result := ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\config.json');
end;

function PackageVersion(var HighPart, LowPart: Cardinal): Boolean;
var
  Remaining, Component: String;
  Values: array[0..2] of Cardinal;
  I, Dot, Number: Integer;
begin
  Result := False;
  Remaining := '{#MyAppVersion}.';
  for I := 0 to 2 do begin
    Dot := Pos('.', Remaining);
    if Dot = 0 then Exit;
    Component := Copy(Remaining, 1, Dot - 1);
    Delete(Remaining, 1, Dot);
    Number := StrToIntDef(Component, -1);
    if (Number < 0) or (Number > 65535) then Exit;
    Values[I] := Number;
  end;
  if Remaining <> '' then Exit;
  HighPart := (Values[0] shl 16) or Values[1];
  LowPart := Values[2] shl 16;
  Result := True;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  VersionHigh, VersionLow, PackageHigh, PackageLow: Cardinal;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\PrefeituraRemoteManaged')) <> 0 then begin
    Result := 'O executável gerenciado deve permanecer no diretório protegido padrão de Program Files.';
    Exit;
  end;
  { The installed executable is not an authority for the anti-downgrade
    floor: it can be absent or older after a crash. Inno does not validate the
    protected journal and ACL before loading the application. Refuse an
    in-place install when update state exists rather than resetting its floor
    or executing the old binary to ask it for permission. }
  if FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\version-floor.json')) or
     DirExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\version-floor.json')) or
     FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\trusted-ed25519.pub')) or
     DirExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\trusted-ed25519.pub')) or
     FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\trust-policy.json')) or
     DirExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\trust-policy.json')) or
     FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\transaction.json')) or
     DirExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\transaction.json')) or
     FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\recovery-state.json')) or
     DirExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\updates\recovery-state.json')) or
     FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\update-public-key.bin')) or
     DirExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\update-public-key.bin')) or
     FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\update-trust-policy.json')) or
     DirExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\update-trust-policy.json')) then begin
    Result := 'Esta instalação possui estado protegido de atualização. A reinstalação foi bloqueada para preservar a proteção contra regressão. Consulte a TI; seus dados foram preservados.';
    Exit;
  end;
  if not PackageVersion(PackageHigh, PackageLow) then begin
    Result := 'A versão deste instalador é inválida. Os arquivos existentes foram preservados.';
    Exit;
  end;
  if FileExists(ExpandConstant('{app}\{#MyAppExeName}')) then begin
    if not GetVersionNumbers(ExpandConstant('{app}\{#MyAppExeName}'), VersionHigh, VersionLow) then begin
      Result := 'Não foi possível confirmar a versão instalada. Os arquivos existentes foram preservados.';
      Exit;
    end;
    if (VersionHigh > PackageHigh) or
       ((VersionHigh = PackageHigh) and (VersionLow > PackageLow)) then begin
      Result := 'Uma versão mais recente do Vyntra já está instalada. A instalação foi interrompida para evitar uma regressão.';
      Exit;
    end;
  end;
  if RegValueExists(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Run', 'PrefeituraRemote') or
     FileExists(ExpandConstant('{autopf}\PrefeituraRemote\PrefeituraRemoteCliente.exe')) or
     RegKeyExists(HKLM, 'Software\Microsoft\Windows\CurrentVersion\Uninstall\{8F4D8B7C-7C1A-4C3A-9E5A-PREFEITURAREMOTE}_is1') then begin
    Result := 'Instalação legada detectada. Encerre/revogue e migre a identidade conforme o roteiro, sem apagar os dados existentes.';
    Exit;
  end;
  if WizardSilent and not FileExists(ProfileFile) then
    Result := 'Abra o assistente para ativar este computador com o código fornecido pela TI.';
end;

procedure ProvisionManagedProfile;
var
  Params: String;
  ResultCode: Integer;
  ExistingProfile: Boolean;
begin
  ExistingProfile := FileExists(ProfileFile);
  if ExistingProfile then
    Params := '--verify-managed-install'
  else
    Params := '--activate-managed "{#PublicServerUrl}"';
  if not Exec(ExpandConstant('{app}\{#MyAppExeName}'), Params, '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) then
    RaiseException('Não foi possível executar a verificação/provisão do perfil.');
  if ResultCode = 2 then
    RaiseException('Ativação cancelada. Abra o instalador novamente quando tiver um código da TI.');
  if ExistingProfile and (ResultCode <> 0) then
    RaiseException('Perfil gerenciado reprovado. Agente não iniciado; instalação exige revisão administrativa.');
  if ResultCode <> 0 then
    RaiseException('A ativação não foi concluída. Confira a mensagem de ativação e tente novamente.');
end;

#ifdef VyntraIncludeUpdateKey
procedure ProvisionUpdateKey;
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--provision-managed-update-key', '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) then
    RaiseException('Não foi possível configurar a chave pública de atualizações. A instalação automática de atualizações permanece indisponível.');
  if ResultCode <> 0 then
    RaiseException('A chave pública de atualizações não foi confirmada. A chave anterior e os dados existentes foram preservados.');
end;
#endif

#ifdef VyntraIncludeUpdatePolicy
procedure ProvisionUpdatePolicy;
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--provision-managed-update-policy', '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) then
    RaiseException('NÃ£o foi possÃ­vel configurar a raiz de confianÃ§a das atualizaÃ§Ãµes.');
  if ResultCode <> 0 then
    RaiseException('A polÃ­tica assinada de atualizaÃ§Ãµes nÃ£o foi confirmada; o atualizador permanece bloqueado.');
end;
#endif

#ifdef VyntraIncludeUpdater
procedure ProvisionUpdateTask;
var
  ResultCode: Integer;
  Params: String;
begin
  Params := '/Create /TN "VyntraUpdate" /SC ONSTART /RU SYSTEM /RL HIGHEST /TR """' +
            ExpandConstant('{app}\VyntraUpdater\VyntraUpdater.exe') + '""" /F';
  if not Exec(ExpandConstant('{sys}\schtasks.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    RaiseException('NÃ£o foi possÃ­vel preparar a recuperaÃ§Ã£o automÃ¡tica das atualizaÃ§Ãµes.');
  if ResultCode <> 0 then
    RaiseException('A tarefa protegida de atualizaÃ§Ã£o nÃ£o foi registrada. A instalaÃ§Ã£o foi interrompida.');
end;
#endif

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then begin
    DeleteFile(ExpandConstant('{commonprograms}\Prefeitura Remote - Cliente.lnk'));
    DeleteFile(ExpandConstant('{app}\PrefeituraRemoteCliente.exe'));
#ifdef VyntraIncludeUpdater
#ifdef VyntraIncludeUpdateKey
    ProvisionUpdateTask;
#endif
#endif
#ifdef VyntraIncludeUpdater
#ifdef VyntraIncludeUpdateKey
    if not WizardSilent then
      MsgBox('As atualizações automáticas foram preparadas. O Vyntra verificará novas versões pelo canal autenticado.', mbInformation, MB_OK);
#else
    if not WizardSilent then
      MsgBox('O auxiliar foi instalado sem uma chave de atualização; as atualizações permanecem bloqueadas.', mbInformation, MB_OK);
#endif
#else
    if not WizardSilent then
      MsgBox('As atualizações automáticas não estão disponíveis nesta compilação.', mbInformation, MB_OK);
#endif
  end;
end;

function InitializeUninstall: Boolean;
begin
  Result := not UninstallSilent;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
  Prepared: Boolean;
begin
  if CurUninstallStep = usPostUninstall then begin
    if FileExists(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\uninstall-pending.json')) and
       not DeleteFile(ExpandConstant('{commonappdata}\PrefeituraRemoteManaged\uninstall-pending.json')) then
      MsgBox('O Vyntra foi removido, mas não foi possível limpar o comprovante de desinstalação. Consulte a TI antes de uma nova instalação.', mbError, MB_OK);
    Exit;
  end;
  if CurUninstallStep <> usAppMutexCheck then
    Exit;
  Prepared := False;
  if Exec(ExpandConstant('{app}\{#MyAppExeName}'), '--prepare-managed-uninstall', '', SW_SHOWNORMAL, ewWaitUntilTerminated, ResultCode) then
    Prepared := ResultCode = 0;
  if not Prepared then begin
    MsgBox('A desinstalação não foi concluída. O perfil e os arquivos foram preservados; verifique a mensagem anterior e tente novamente.', mbError, MB_OK);
    Abort;
  end;
end;
