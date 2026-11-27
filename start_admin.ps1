# Arranca a API + consola em HTTPS (porta 8443).
# Uso: abrir o PowerShell nesta pasta e executar  .\start_admin.ps1
# A chave é pedida em modo oculto, por isso não há problemas com aspas ou símbolos.

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

$port = 8443

# 1. Parar qualquer servidor que esteja a ocupar a porta 8000 (versão HTTP antiga) ou a 8443
foreach ($p in @(8000, $port)) {
    Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue |
        ForEach-Object {
            Write-Host "A parar processo $($_.OwningProcess) na porta $p"
            Stop-Process -Id $_.OwningProcess -Force
        }
}

# 2. Verificar certificado
if (-not (Test-Path "certs\cert.pem") -or -not (Test-Path "certs\key.pem")) {
    throw "Certificado não encontrado em certs\. Gere-o com openssl (ver README)."
}

# 3. Pedir a chave (oculta)
$secure = Read-Host "Chave de API de administração" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $env:ADMIN_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
}
if ([string]::IsNullOrEmpty($env:ADMIN_API_KEY)) { throw "A chave não pode ser vazia." }
$env:MFA_DB = "mfa.db"

# 4. Arrancar
Write-Host ""
Write-Host "Consola: https://localhost:$port/admin"
Write-Host "Na rede: https://<IP-desta-maquina>:$port/admin"
Write-Host "Para parar: Ctrl+C"
Write-Host ""
python -m uvicorn app.main:app --host 0.0.0.0 --port $port `
    --ssl-keyfile certs\key.pem --ssl-certfile certs\cert.pem
