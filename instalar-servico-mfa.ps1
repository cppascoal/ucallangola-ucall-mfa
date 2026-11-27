# Instala o UCALL MFA como serviço do Windows (arranque automático e reinício em caso de falha).
# Executar como Administrador, na pasta mfa-app:
#   powershell -ExecutionPolicy Bypass -File .\instalar-servico-mfa.ps1 -Action Install
#   powershell -ExecutionPolicy Bypass -File .\instalar-servico-mfa.ps1 -Action Remove
#
# Usa o NSSM (instalado com winget: NSSM.NSSM) para executar ucall-mfa.exe como serviço.
# A chave de administração fica em HKLM\SYSTEM\...\UCALL-MFA\Parameters (só administradores e SYSTEM).
# O mfa.env (configuração do RADIUS/LDAP) é lido pelo executável, como antes.

param(
    [ValidateSet('Install', 'Remove')][string]$Action = 'Install',
    [string]$NssmPath
)

$ErrorActionPreference = 'Stop'
$base = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $base 'ucall-mfa.exe'
$svcName = 'UCALL-MFA'
$logDir = Join-Path $base 'logs'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Execute como Administrador.'
}

function Get-Nssm {
    param([string]$Given)
    if ($Given) { return $Given }
    $pkg = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\NSSM.NSSM*" -Recurse -Filter nssm.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\win64\\' } | Select-Object -First 1
    if (-not $pkg) { throw 'NSSM não encontrado. Instale com: winget install --id NSSM.NSSM -e' }
    return $pkg.FullName
}

function Stop-ServiceIfExists {
    if (Get-Service -Name $svcName -ErrorAction SilentlyContinue) {
        & $script:nssm stop $svcName | Out-Null
        & $script:nssm remove $svcName confirm | Out-Null
        Write-Host "Serviço anterior removido."
    }
}

$script:nssm = Get-Nssm -Given $NssmPath

if ($Action -eq 'Remove') {
    Stop-ServiceIfExists
    Write-Host 'Serviço removido.'
    return
}

if (-not (Test-Path $exe)) { throw "Não encontrado: $exe" }

# NSSM copiado para um local fixo, para o serviço não depender do winget
$nssmDir = Join-Path $env:ProgramFiles 'UCALL\MFA'
New-Item -ItemType Directory -Force -Path $nssmDir | Out-Null
Copy-Item $script:nssm (Join-Path $nssmDir 'nssm.exe') -Force
$script:nssm = Join-Path $nssmDir 'nssm.exe'

# chave de administração (oculta)
$secure = Read-Host 'Chave de API de administração' -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $adminKey = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
if ([string]::IsNullOrEmpty($adminKey)) { throw 'A chave não pode ser vazia.' }

# parar a execução manual (ocupa a porta 8443)
Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue |
    ForEach-Object { Write-Host "A parar processo $($_.OwningProcess) na porta 8443"; Stop-Process -Id $_.OwningProcess -Force }
Get-Process -Name 'ucall-mfa' -ErrorAction SilentlyContinue | Stop-Process -Force

Stop-ServiceIfExists

New-Item -ItemType Directory -Force -Path $logDir | Out-Null
& $script:nssm install $svcName $exe | Out-Null
& $script:nssm set $svcName AppDirectory $base | Out-Null
& $script:nssm set $svcName AppEnvironmentExtra "ADMIN_API_KEY=$adminKey" | Out-Null
& $script:nssm set $svcName DisplayName 'UCALL MFA' | Out-Null
& $script:nssm set $svcName Description 'UCALL MFA: consola, API e RADIUS para FortiGate/VPN' | Out-Null
& $script:nssm set $svcName Start SERVICE_AUTO_START | Out-Null
& $script:nssm set $svcName AppExit Default Restart | Out-Null
& $script:nssm set $svcName AppRestartDelay 5000 | Out-Null
& $script:nssm set $svcName AppStdout (Join-Path $logDir 'servico.log') | Out-Null
& $script:nssm set $svcName AppStderr (Join-Path $logDir 'servico.log') | Out-Null
& $script:nssm set $svcName AppRotateFiles 1 | Out-Null
& $script:nssm set $svcName AppRotateOnline 1 | Out-Null
& $script:nssm set $svcName AppRotateBytes 10485760 | Out-Null

$adminKey = $null
& $script:nssm start $svcName | Out-Null
Start-Sleep -Seconds 8
$state = (Get-Service -Name $svcName).Status
Write-Host "Serviço $svcName : $state"
Write-Host 'Consola: https://localhost:8443/admin'
Write-Host "Registos: $logDir\servico.log"
