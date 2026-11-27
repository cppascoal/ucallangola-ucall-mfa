# Instala ou remove o Credential Provider UCALL MFA num servidor Windows.
# Executar como Administrador, numa VM de TESTE primeiro.
#
#   .\install-ucall-mfa.ps1 -Action Install -MfaHost 10.15.9.105 -AgentKey "chave" [-Port 8443] [-Domain UCALL]
#   .\install-ucall-mfa.ps1 -Action Uninstall
#
# Antes de instalar, garante que:
#  - tens uma conta local de administrador que não depende do MFA;
#  - sabes entrar em Modo de Segurança (para remover o provider se algo correr mal);
#  - o servidor MFA é acessível em HTTPS a partir deste servidor, e o certificado é de confiança.

param(
    [Parameter(Mandatory)][ValidateSet('Install', 'Uninstall')][string]$Action,
    [string]$MfaHost,
    [string]$AgentKey,
    [int]$Port = 8443,
    [string]$Domain = 'UCALL',
    [ValidateSet(0, 1)][int]$FailOpen = 0,
    [string]$DllPath
)

$ErrorActionPreference = 'Stop'
# caminho da DLL: ao lado deste script, se não for indicado outro
if (-not $DllPath) {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    $DllPath = Join-Path $here 'ucall_mfa_cp.dll'
}
$cpKey   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{6F1D2C3A-4B5E-4A9D-8C7E-2B1A90445566}'
$clsKey  = 'HKLM:\SOFTWARE\Classes\CLSID\{6F1D2C3A-4B5E-4A9D-8C7E-2B1A90445566}'
$cfgKey  = 'HKLM:\SOFTWARE\UCALL\MFA'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Execute como Administrador.'
}

if ($Action -eq 'Install') {
    if (-not $MfaHost -or -not $AgentKey) { throw 'Indique -MfaHost e -AgentKey.' }
    if ($AgentKey.Length -lt 24) { throw 'A chave de agente deve ter pelo menos 24 caracteres.' }
    if (-not (Test-Path $DllPath)) { throw "DLL não encontrada: $DllPath" }

    # 1. Copiar a DLL para um local protegido
    $target = Join-Path $env:ProgramFiles 'UCALL\MFA'
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    Copy-Item $DllPath (Join-Path $target 'ucall_mfa_cp.dll') -Force
    $dll = Join-Path $target 'ucall_mfa_cp.dll'

    # 2. Registar o COM e o provider
    New-Item -Path "$clsKey\InprocServer32" -Force | Out-Null
    Set-ItemProperty -Path $clsKey -Name '(default)' -Value 'UCALL MFA Credential Provider'
    Set-ItemProperty -Path "$clsKey\InprocServer32" -Name '(default)' -Value $dll
    Set-ItemProperty -Path "$clsKey\InprocServer32" -Name 'ThreadingModel' -Value 'Apartment'
    New-Item -Path $cpKey -Force | Out-Null
    Set-ItemProperty -Path $cpKey -Name '(default)' -Value 'UCALL MFA'

    # 3. Configuração, com a chave de agente visível só para administradores e SYSTEM
    New-Item -Path $cfgKey -Force | Out-Null
    Set-ItemProperty -Path $cfgKey -Name 'Host' -Value $MfaHost
    New-ItemProperty -Path $cfgKey -Name 'Port' -PropertyType DWord -Value $Port -Force | Out-Null
    Set-ItemProperty -Path $cfgKey -Name 'AgentKey' -Value $AgentKey
    Set-ItemProperty -Path $cfgKey -Name 'Domain' -Value $Domain
    New-ItemProperty -Path $cfgKey -Name 'FailOpen' -PropertyType DWord -Value $FailOpen -Force | Out-Null

    $acl = Get-Acl $cfgKey
    $acl.SetAccessRuleProtection($true, $false)
    # SIDs fixos: funcionam em qualquer idioma do Windows
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {   # Administradores, SYSTEM
        $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
            $identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $cfgKey -AclObject $acl

    Write-Host "Instalado. Reinicie o servidor e teste o logon com um utilizador de teste."
    if ($FailOpen -eq 1) {
        Write-Warning 'FailOpen=1: se o MFA estiver inacessível, o logon passa só com a palavra-passe. NÃO usar em produção.'
    }
}
else {
    Remove-Item -Path $cpKey -Recurse -ErrorAction SilentlyContinue
    Remove-Item -Path $clsKey -Recurse -ErrorAction SilentlyContinue
    Remove-Item -Path $cfgKey -Recurse -ErrorAction SilentlyContinue
    Write-Host 'Provider removido. Reinicie o servidor.'
}
