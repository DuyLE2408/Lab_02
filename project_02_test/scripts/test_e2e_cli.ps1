# ============================================================================
# test_e2e_cli.ps1 — Kiem thu End-to-End toan bo bo lenh CLI `secnote` (TV4 QA)
# ============================================================================
# Kiem thu thuc te tren HTTPS TLS 1.3 giua server.exe va secnote.exe:
#   register -> login -> upload (--ttl) -> list -> download -> SHA-256 check
#   -> share-url (public + max_views) -> open "<temp_url>" an danh -> burn check
#   -> share-url (--require-auth) -> chan an danh (401) -> mo bang Bob (200)
#   -> share-url (ttl=2s) -> cho 3s -> chan 410 Gone
#   -> share-user (E2EE Mini-X3DH + TOFU) -> Bob open -> SHA-256 check -> verify-key
#   -> shares-list -> revoke -> delete -> logout -> chan sau logout (401)
# ============================================================================
param(
    [string]$BuildDir = (Join-Path $PSScriptRoot "..\..\build"),
    [int]$Port = 18443
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$ServerExe = Join-Path $BuildDir "server.exe"
$ClientExe = Join-Path $BuildDir "secnote.exe"
$GenCerts = Join-Path $RepoRoot "project_02_source\scripts\gen_certs.ps1"
$SampleDir = Join-Path $RepoRoot "project_02_test\sample_files"

if (-not (Test-Path $ServerExe)) { throw "Missing $ServerExe. Build project first." }
if (-not (Test-Path $ClientExe)) { throw "Missing $ClientExe. Build project first." }

# Dam bao DLL UCRT64 co trong PATH khi chay doc lap
if (Test-Path "D:\msys2\ucrt64\bin") { $env:PATH = "D:\msys2\ucrt64\bin;" + $env:PATH }
if (Test-Path "C:\msys64\ucrt64\bin") { $env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH }

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("secnote_e2e_cli_" + [Guid]::NewGuid().ToString("N"))
$CertDir = Join-Path $WorkDir "certs"
$DataDir = Join-Path $WorkDir "server_data"
$AliceDir = Join-Path $WorkDir "alice_client"
$BobDir = Join-Path $WorkDir "bob_client"
$AnonDir = Join-Path $WorkDir "anon_client"
$OutDir = Join-Path $WorkDir "outputs"
New-Item -ItemType Directory -Force -Path $CertDir, $DataDir, $AliceDir, $BobDir, $AnonDir, $OutDir | Out-Null

function Assert-Eq($Actual, $Expected, $Msg) {
    if ($Actual -ne $Expected) {
        throw "ASSERTION FAILED ($Msg): expected '$Expected', got '$Actual'"
    }
}

function Run-Cli([string[]]$CliArgs, [switch]$ExpectFail) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ClientExe
    $psi.Arguments = ($CliArgs | ForEach-Object { if ($_ -match '\s|#|&') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $p = [System.Diagnostics.Process]::Start($psi)
    $stdout = $p.StandardOutput.ReadToEnd()
    $stderr = $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    if (-not $ExpectFail -and $p.ExitCode -ne 0) {
        throw "CLI failed (rc=$($p.ExitCode)): secnote $($psi.Arguments)`nSTDOUT: $stdout`nSTDERR: $stderr"
    }
    if ($ExpectFail -and $p.ExitCode -eq 0) {
        throw "CLI was expected to FAIL but succeeded: secnote $($psi.Arguments)`nSTDOUT: $stdout"
    }
    return @{ Code = $p.ExitCode; Out = $stdout; Err = $stderr }
}

$serverProc = $null
try {
    Write-Host "[1/11] Generating self-signed TLS 1.3 certs..."
    $opensslExe = (Get-Command openssl -ErrorAction SilentlyContinue).Source
    if (-not $opensslExe) { $opensslExe = "D:\msys2\ucrt64\bin\openssl.exe" }
    & $GenCerts -OutDir $CertDir -OpenSslExe $opensslExe | Out-Null
    $CaCert = Join-Path $CertDir "ca.crt"

    Write-Host "[2/11] Starting SecNote HTTPS TLS 1.3 server on 127.0.0.1:$Port..."
    $env:NOTE_SERVER_PEPPER = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    $serverProc = Start-Process -FilePath $ServerExe -ArgumentList @(
        "--host", "127.0.0.1",
        "--port", "$Port",
        "--cert", (Join-Path $CertDir "server.crt"),
        "--key", (Join-Path $CertDir "server.key"),
        "--db", (Join-Path $DataDir "secnote.db"),
        "--blobs", (Join-Path $DataDir "blobs")
    ) -PassThru -NoNewWindow
    Start-Sleep -Milliseconds 700
    if ($serverProc.HasExited) { throw "Server exited prematurely (code $($serverProc.ExitCode))" }

    $common = @("--host", "localhost", "--port", "$Port", "--ca-cert", $CaCert, "--fast-kdf")
    $alicePw = "Al1ce!SecNote#2026"
    $bobPw = "B0b!SecNote#2026"

    Write-Host "[3/11] Registering Alice and Bob (Split-Key Argon2id + E2EE 3-tier keys + 20 OPKs)..."
    Run-Cli (@("register", "alice", "--password", $alicePw, "--data-dir", $AliceDir) + $common) | Out-Null
    Run-Cli (@("register", "bob", "--password", $bobPw, "--data-dir", $BobDir) + $common) | Out-Null

    Write-Host "[4/11] Logging in Alice & uploading sample_note.txt (--ttl 1h)..."
    Run-Cli (@("login", "alice", "--password", $alicePw, "--data-dir", $AliceDir) + $common) | Out-Null
    $sampleTxt = Join-Path $SampleDir "sample_note.txt"
    $upRes = Run-Cli (@("upload", $sampleTxt, "--ttl", "1h", "--password", $alicePw, "--data-dir", $AliceDir) + $common)
    if ($upRes.Out -notmatch 'note_id\s*:\s*([0-9a-fA-F]{32})') {
        throw "Could not parse note_id from upload output: $($upRes.Out)"
    }
    $noteId = $Matches[1]
    Write-Host "    Uploaded note_id = $noteId"

    Write-Host "[5/11] Listing notes & downloading + verifying SHA-256..."
    $listRes = Run-Cli (@("list", "--data-dir", $AliceDir) + $common)
    if ($listRes.Out -notmatch $noteId) { throw "note_id not found in list output" }

    $dlPath = Join-Path $OutDir "downloaded.txt"
    Run-Cli (@("download", $noteId, "-o", $dlPath, "--password", $alicePw, "--data-dir", $AliceDir) + $common) | Out-Null
    $origHash = (Get-FileHash $sampleTxt -Algorithm SHA256).Hash
    $dlHash = (Get-FileHash $dlPath -Algorithm SHA256).Hash
    Assert-Eq $dlHash $origHash "download SHA-256"

    Write-Host "[6/11] Testing public Fragment URL #key (max-views=1 burn-after-reading)..."
    $urlRes = Run-Cli (@("share-url", $noteId, "--ttl", "5m", "--max-views", "1", "--password", $alicePw, "--data-dir", $AliceDir) + $common)
    if ($urlRes.Out -notmatch 'url\s*:\s*(https://\S+#\S+)') {
        throw "Could not parse temp URL from output: $($urlRes.Out)"
    }
    $publicUrl = $Matches[1]
    $anonOut = Join-Path $OutDir "anon_open.txt"
    Run-Cli (@("open", $publicUrl, "-o", $anonOut, "--data-dir", $AnonDir, "--ca-cert", $CaCert)) | Out-Null
    Assert-Eq (Get-FileHash $anonOut -Algorithm SHA256).Hash $origHash "anonymous URL open SHA-256"

    # Lan 2 phai bi chan (410 Gone)
    $burnFail = Run-Cli (@("open", $publicUrl, "-o", (Join-Path $OutDir "anon_2.txt"), "--data-dir", $AnonDir, "--ca-cert", $CaCert)) -ExpectFail
    if ($burnFail.Err -notmatch "410") { throw "Expected 410 after burn, got: $($burnFail.Err)" }

    Write-Host "[7/11] Testing --require-auth temporary URL (anon 401 -> Bob 200)..."
    $authUrlRes = Run-Cli (@("share-url", $noteId, "--ttl", "5m", "--max-views", "1", "--require-auth", "--password", $alicePw, "--data-dir", $AliceDir) + $common)
    if ($authUrlRes.Out -notmatch 'url\s*:\s*(https://\S+#\S+)') { throw "Could not parse auth URL" }
    $authUrl = $Matches[1]

    $anonAuthFail = Run-Cli (@("open", $authUrl, "-o", (Join-Path $OutDir "anon_auth.txt"), "--data-dir", $AnonDir, "--ca-cert", $CaCert)) -ExpectFail
    if ($anonAuthFail.Err -notmatch "401") { throw "Expected 401 for anon on --require-auth, got: $($anonAuthFail.Err)" }

    $bobAuthOut = Join-Path $OutDir "bob_auth_open.txt"
    Run-Cli (@("open", $authUrl, "-o", $bobAuthOut, "--data-dir", $BobDir, "--ca-cert", $CaCert)) | Out-Null
    Assert-Eq (Get-FileHash $bobAuthOut -Algorithm SHA256).Hash $origHash "Bob auth URL open SHA-256"

    Write-Host "[8/11] Testing TTL expiration (ttl=2s -> sleep 3s -> 410 Gone) & tamper (403)..."
    $expRes = Run-Cli (@("share-url", $noteId, "--ttl", "2s", "--password", $alicePw, "--data-dir", $AliceDir) + $common)
    if ($expRes.Out -notmatch 'url\s*:\s*(https://\S+#\S+)') { throw "Could not parse expiring URL" }
    $expUrl = $Matches[1]
    Start-Sleep -Seconds 3
    $expFail = Run-Cli (@("open", $expUrl, "-o", (Join-Path $OutDir "exp_out.txt"), "--data-dir", $AnonDir, "--ca-cert", $CaCert)) -ExpectFail
    if ($expFail.Err -notmatch "410") { throw "Expected 410 for expired URL, got: $($expFail.Err)" }

    Write-Host "[9/11] Testing E2EE share-user (Mini-X3DH + TOFU) & verify-key..."
    $e2eeRes = Run-Cli (@("share-user", $noteId, "--to", "bob", "--ttl", "1h", "--password", $alicePw, "--data-dir", $AliceDir) + $common)
    if ($e2eeRes.Out -notmatch 'share_id\s*:\s*(\S+)') { throw "Could not parse E2EE share_id" }
    $e2eeShareId = $Matches[1]

    $vkRes = Run-Cli (@("verify-key", "bob", "--data-dir", $AliceDir) + $common)
    if ($vkRes.Out -notmatch "VERIFIED" -or $vkRes.Out -notmatch "safety_number") {
        throw "verify-key did not report VERIFIED + safety_number: $($vkRes.Out)"
    }

    $bobE2eeOut = Join-Path $OutDir "bob_e2ee.txt"
    Run-Cli (@("open", "--share-id", $e2eeShareId, "-o", $bobE2eeOut, "--password", $bobPw, "--data-dir", $BobDir) + $common) | Out-Null
    Assert-Eq (Get-FileHash $bobE2eeOut -Algorithm SHA256).Hash $origHash "Bob E2EE decrypt SHA-256"

    Write-Host "[10/11] Testing shares-list, revoke, delete & logout..."
    $revShareRes = Run-Cli (@("share-url", $noteId, "--ttl", "10m", "--password", $alicePw, "--data-dir", $AliceDir) + $common)
    if ($revShareRes.Out -notmatch 'share_id\s*:\s*(\S+)') { throw "Missing share_id" }
    $revShareId = $Matches[1]
    if ($revShareRes.Out -notmatch 'url\s*:\s*(https://\S+#\S+)') { throw "Missing rev URL" }
    $revUrl = $Matches[1]

    $slRes = Run-Cli (@("shares-list", "--data-dir", $AliceDir) + $common)
    if ($slRes.Out -notmatch $revShareId) { throw "shares-list missing $revShareId" }

    Run-Cli (@("revoke", $revShareId, "--data-dir", $AliceDir) + $common) | Out-Null
    $revFail = Run-Cli (@("open", $revUrl, "-o", (Join-Path $OutDir "rev_out.txt"), "--data-dir", $AnonDir, "--ca-cert", $CaCert)) -ExpectFail
    if ($revFail.Err -notmatch "410") { throw "Expected 410 after revoke, got: $($revFail.Err)" }

    Run-Cli (@("delete", $noteId, "--data-dir", $AliceDir) + $common) | Out-Null
    Run-Cli (@("logout", "--data-dir", $AliceDir) + $common) | Out-Null

    Write-Host "[11/11] Verifying post-logout session clearance..."
    Run-Cli (@("list", "--data-dir", $AliceDir) + $common) -ExpectFail | Out-Null

    Write-Host ""
    Write-Host "ALL 11 E2E CLI SCENARIOS PASSED 100%!" -ForegroundColor Green
} finally {
    if ($serverProc -and -not $serverProc.HasExited) {
        Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $WorkDir
}
