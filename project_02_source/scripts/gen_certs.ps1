# Sinh self-signed Root CA va chung chi Server TLS 1.3 cho localhost / LAN (Windows PowerShell).
param(
    [string]$OutDir = "certs",
    [string]$ExtraSan = "",
    [string]$OpenSslExe = "C:\msys64\ucrt64\bin\openssl.exe"
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path $OpenSslExe)) {
    $OpenSslExe = "openssl"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$san = "DNS:localhost,IP:127.0.0.1"
if ($ExtraSan) { $san = "$san,$ExtraSan" }

$caKey = Join-Path $OutDir "ca.key"
$caCrt = Join-Path $OutDir "ca.crt"
$srvKey = Join-Path $OutDir "server.key"
$srvCsr = Join-Path $OutDir "server.csr"
$srvCrt = Join-Path $OutDir "server.crt"
$extCnf = Join-Path $OutDir "server_ext.cnf"

& $OpenSslExe ecparam -name prime256v1 -genkey -noout -out $caKey
& $OpenSslExe req -x509 -new -key $caKey -sha256 -days 365 `
    -subj "/CN=SecNote Local Root CA" `
    -addext "basicConstraints=critical,CA:TRUE" `
    -addext "keyUsage=critical,keyCertSign,cRLSign" `
    -out $caCrt

& $OpenSslExe ecparam -name prime256v1 -genkey -noout -out $srvKey
& $OpenSslExe req -new -key $srvKey -subj "/CN=localhost" -out $srvCsr

@"
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$san
"@ | Set-Content -Encoding ASCII $extCnf

& $OpenSslExe x509 -req -in $srvCsr -CA $caCrt -CAkey $caKey -CAcreateserial `
    -out $srvCrt -days 365 -sha256 -extfile $extCnf

Remove-Item -Force -ErrorAction SilentlyContinue $srvCsr, $extCnf, (Join-Path $OutDir "ca.srl")
Write-Host "Generated TLS certs in $OutDir (ca.crt, server.crt, server.key) with SAN: $san"
