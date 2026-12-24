# SecNote Interactive Launcher (1-click menu for Windows PowerShell 5.1+)
param(
    [ValidateSet("menu", "server", "demo", "test", "bench", "build")]
    [string]$Mode = "menu",
    [int]$Port = 8443
)

$ErrorActionPreference = "Continue"

$RootDir     = $PSScriptRoot
$BuildDir    = Join-Path $RootDir "build"
$CertDir     = Join-Path $RootDir "certs"
$DataDir     = Join-Path $RootDir "data"
$ClientsRoot = Join-Path $DataDir "clients"
$DownloadDir = Join-Path $DataDir "downloads"
$EnvFile     = Join-Path $RootDir ".env"
$ServerExe   = Join-Path $BuildDir "server.exe"
$ClientExe   = Join-Path $BuildDir "secnote.exe"
$CaCert      = Join-Path $CertDir "ca.crt"
$ServerCert  = Join-Path $CertDir "server.crt"
$ServerKey   = Join-Path $CertDir "server.key"

$script:ServerProc   = $null
$script:ActiveUser   = ""
$script:LastTempUrl  = ""

# ---------------------------------------------------------------------------
# Helpers: Moi truong, build, certs, .env (Pepper + JWT seed)
# ---------------------------------------------------------------------------

function Initialize-ToolchainPath {
    $candidates = @(
        "D:\msys2\ucrt64\bin",
        "C:\msys64\ucrt64\bin",
        "D:\msys64\ucrt64\bin",
        "C:\msys2\ucrt64\bin"
    )
    foreach ($dir in $candidates) {
        if ((Test-Path $dir) -and ($env:PATH -notlike "*$dir*")) {
            $env:PATH = "$dir;$env:PATH"
            return $dir
        }
    }
    return $null
}

function New-RandomHex32 {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

function Ensure-EnvSecrets {
    $map = @{}
    if (Test-Path $EnvFile) {
        foreach ($line in (Get-Content -Path $EnvFile -ErrorAction SilentlyContinue)) {
            $t = $line.Trim()
            if ($t -and (-not $t.StartsWith("#")) -and ($t -match '^([A-Za-z0-9_]+)=(.+)$')) {
                $map[$matches[1]] = $matches[2].Trim().Trim('"')
            }
        }
    }
    $dirty = $false
    if (-not ($map.ContainsKey("NOTE_SERVER_PEPPER") -and $map["NOTE_SERVER_PEPPER"] -match '^[0-9a-fA-F]{64}$')) {
        $map["NOTE_SERVER_PEPPER"] = New-RandomHex32
        $dirty = $true
    }
    if (-not ($map.ContainsKey("NOTE_JWT_SEED") -and $map["NOTE_JWT_SEED"] -match '^[0-9a-fA-F]{64}$')) {
        $map["NOTE_JWT_SEED"] = New-RandomHex32
        $dirty = $true
    }
    if ($dirty) {
        $content = @(
            "# SecNote local secrets (tu dong sinh, da duoc .gitignore bo qua)"
            "NOTE_SERVER_PEPPER=$($map['NOTE_SERVER_PEPPER'])"
            "NOTE_JWT_SEED=$($map['NOTE_JWT_SEED'])"
        ) -join "`r`n"
        [System.IO.File]::WriteAllText($EnvFile, $content + "`r`n", [System.Text.UTF8Encoding]::new($false))
    }
    $env:NOTE_SERVER_PEPPER = $map["NOTE_SERVER_PEPPER"]
    $env:NOTE_JWT_SEED      = $map["NOTE_JWT_SEED"]
}

function Ensure-Certs {
    if ((Test-Path $CaCert) -and (Test-Path $ServerCert) -and (Test-Path $ServerKey)) {
        return
    }
    Write-Host "[Setup] Dang sinh chung chi TLS 1.3 noi bo trong certs/..." -ForegroundColor Cyan
    $openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
    if (-not $openssl) { $openssl = "openssl" }
    & (Join-Path $RootDir "project_02_source\scripts\gen_certs.ps1") -OutDir $CertDir -OpenSslExe $openssl
    if ($LASTEXITCODE -ne 0) {
        throw "Khong the sinh chung chi TLS. Kiem tra lai openssl trong PATH."
    }
}

function Ensure-Built([switch]$Force) {
    if ((-not $Force) -and (Test-Path $ServerExe) -and (Test-Path $ClientExe)) {
        return
    }
    Write-Host "[Build] Dang cau hinh va bien dich SecNote (Release)..." -ForegroundColor Cyan
    & cmake -S (Join-Path $RootDir "project_02_source") -B $BuildDir -G Ninja -DCMAKE_BUILD_TYPE=Release
    if ($LASTEXITCODE -ne 0) { throw "CMake cau hinh that bai." }
    & cmake --build $BuildDir -j
    if ($LASTEXITCODE -ne 0) { throw "Bien dich ma nguon that bai." }
    Write-Host "[Build] Bien dich thanh cong!" -ForegroundColor Green
}

function Test-ServerListening {
    $tcp = $null
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect("127.0.0.1", $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(250, $false)
        if ($ok) {
            $tcp.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($tcp) { $tcp.Close() }
    }
}

function Start-SecNoteServerBg {
    if (Test-ServerListening) {
        Write-Host "[Server] Dang chay san tai https://localhost:$Port" -ForegroundColor Green
        return $true
    }
    Ensure-EnvSecrets
    Ensure-Certs
    Ensure-Built
    New-Item -ItemType Directory -Force -Path $DataDir, (Join-Path $DataDir "blobs") | Out-Null

    $logOut    = Join-Path $DataDir "server_stdout.log"
    $logErr    = Join-Path $DataDir "server_stderr.log"
    $dbPath    = Join-Path $DataDir "secnote.db"
    $blobsPath = Join-Path $DataDir "blobs"
    $argString = "--host 127.0.0.1 --port $Port --cert `"$ServerCert`" --key `"$ServerKey`" --db `"$dbPath`" --blobs `"$blobsPath`""
    $script:ServerProc = Start-Process -FilePath $ServerExe -ArgumentList $argString `
        -WorkingDirectory $RootDir -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $logOut -RedirectStandardError $logErr

    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 150
        if ($script:ServerProc.HasExited) {
            Write-Host "[Server] Khoi chay that bai! Log loi:" -ForegroundColor Red
            if (Test-Path $logErr) { Get-Content $logErr | ForEach-Object { Write-Host "  $_" -ForegroundColor Red } }
            $script:ServerProc = $null
            return $false
        }
        if (Test-ServerListening) {
            Write-Host "[Server] Da khoi chay nen tai https://localhost:$Port (PID=$($script:ServerProc.Id))" -ForegroundColor Green
            return $true
        }
    }
    Write-Host "[Server] Het thoi gian cho cong $Port." -ForegroundColor Yellow
    return $false
}

function Stop-SecNoteServerBg {
    if ($script:ServerProc -and (-not $script:ServerProc.HasExited)) {
        try {
            Stop-Process -Id $script:ServerProc.Id -Force -ErrorAction SilentlyContinue
            $script:ServerProc.WaitForExit(3000) | Out-Null
            Write-Host "[Server] Da tat Server (PID=$($script:ServerProc.Id))." -ForegroundColor Yellow
        } catch {}
        $script:ServerProc = $null
    } elseif (Test-ServerListening) {
        $procs = Get-Process -Name "server" -ErrorAction SilentlyContinue
        if ($procs) {
            $ans = Read-Host "Phat hien server.exe dang chay tu ben ngoai (PID=$($procs[0].Id)). Tat luon? (y/N)"
            if ($ans -match '^[yY]') {
                $procs | Stop-Process -Force -ErrorAction SilentlyContinue
                Write-Host "[Server] Da dung server.exe." -ForegroundColor Yellow
            }
        }
    } else {
        Write-Host "[Server] Hien khong chay." -ForegroundColor DarkGray
    }
}

function Get-UserDataDir([string]$User) {
    return (Join-Path $ClientsRoot $User)
}

function Get-KnownUsers {
    if (-not (Test-Path $ClientsRoot)) { return @() }
    return @(Get-ChildItem -Path $ClientsRoot -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
}

function Test-UserHasSession([string]$User) {
    if (-not $User) { return $false }
    return (Test-Path (Join-Path (Get-UserDataDir $User) "session.json"))
}

function Ensure-ReadyForClient([switch]$RequireUser) {
    Ensure-Built
    Ensure-Certs
    if (-not (Test-ServerListening)) {
        Write-Host "[Info] Server chua bat - tu dong khoi chay nen..." -ForegroundColor Cyan
        if (-not (Start-SecNoteServerBg)) { return $false }
    }
    if ($RequireUser -and (-not $script:ActiveUser)) {
        Write-Host "[!] Ban chua chon tai khoan. Hay Dang ky [2] hoac Dang nhap [3] truoc." -ForegroundColor Yellow
        return $false
    }
    return $true
}

function Invoke-SecNote([string[]]$CmdArgs, [switch]$Capture, [switch]$CaptureStdout) {
    $fullArgs = @($CmdArgs) + @("--host", "localhost", "--port", "$Port", "--ca-cert", $CaCert)
    if ($script:ActiveUser -and ($CmdArgs -notcontains "--data-dir")) {
        $fullArgs += @("--data-dir", (Get-UserDataDir $script:ActiveUser))
    }
    if ($Capture) {
        $out = & $ClientExe @fullArgs 2>&1
        return [PSCustomObject]@{
            ExitCode = $LASTEXITCODE
            Lines    = @($out | ForEach-Object { "$_" })
        }
    } elseif ($CaptureStdout) {
        # Giu stderr in truc tiep len man hinh de hien dau nhac nhap mat khau an
        $out = & $ClientExe @fullArgs
        return [PSCustomObject]@{
            ExitCode = $LASTEXITCODE
            Lines    = @($out | ForEach-Object { "$_" })
        }
    } else {
        & $ClientExe @fullArgs
        return [PSCustomObject]@{ ExitCode = $LASTEXITCODE; Lines = @() }
    }
}

function Select-NoteFromServer {
    $res = Invoke-SecNote @("list") -Capture
    if ($res.ExitCode -ne 0) {
        $res.Lines | ForEach-Object { Write-Host $_ -ForegroundColor Red }
        return $null
    }
    $ids = @()
    foreach ($line in $res.Lines) {
        Write-Host $line
        if ($line -match 'note_id=([0-9a-fA-F]{32})') {
            $ids += $matches[1]
        }
    }
    if ($ids.Count -eq 0) { return $null }
    $pick = (Read-Host "Chon so thu tu (1-$($ids.Count)) hoac nhap note_id (Enter de huy)").Trim()
    if (-not $pick) { return $null }
    $num = 0
    if ([int]::TryParse($pick, [ref]$num) -and $num -ge 1 -and $num -le $ids.Count) {
        return $ids[$num - 1]
    }
    return $pick
}

function Select-MyShareFromServer {
    $res = Invoke-SecNote @("shares-list") -Capture
    if ($res.ExitCode -ne 0) {
        $res.Lines | ForEach-Object { Write-Host $_ -ForegroundColor Red }
        return $null
    }
    $ids = @()
    foreach ($line in $res.Lines) {
        Write-Host $line
        if ($line -match 'share_id=([0-9a-zA-Z_-]+)') {
            $ids += $matches[1]
        }
    }
    if ($ids.Count -eq 0) { return $null }
    $pick = (Read-Host "Chon so thu tu can thu hoi (1-$($ids.Count)) hoac Enter de quay lai").Trim()
    if (-not $pick) { return $null }
    $num = 0
    if ([int]::TryParse($pick, [ref]$num) -and $num -ge 1 -and $num -le $ids.Count) {
        return $ids[$num - 1]
    }
    return $pick
}

function Pause-Menu {
    Write-Host ""
    Read-Host "Nhan Enter de quay lai menu..." | Out-Null
}

# ---------------------------------------------------------------------------
# Cac hanh dong tuong tac trong Menu
# ---------------------------------------------------------------------------

function Action-Register {
    if (-not (Ensure-ReadyForClient)) { return }
    $u = (Read-Host "Nhap ten tai khoan moi (vi du: alice, bob)").Trim()
    if (-not $u) { return }
    Write-Host "Luu y mat khau: >= 10 ky tu, gom chu HOA, thuong, so va ky tu dac biet (vi du: Alice@2026!)." -ForegroundColor DarkGray
    $prevUser = $script:ActiveUser
    $script:ActiveUser = $u
    $res = Invoke-SecNote @("register", $u)
    if ($res.ExitCode -eq 0) {
        Write-Host ""
        $autoLogin = (Read-Host "Dang ky thanh cong! Dang nhap ngay voi '$u'? (Y/n)").Trim()
        if ($autoLogin -eq "" -or $autoLogin -match '^[yY]') {
            Invoke-SecNote @("login", $u) | Out-Null
        }
    } else {
        $script:ActiveUser = $prevUser
    }
}

function Action-LoginOrSwitch {
    if (-not (Ensure-ReadyForClient)) { return }
    $users = Get-KnownUsers
    if ($users.Count -gt 0) {
        Write-Host "Cac tai khoan da tao tren may:" -ForegroundColor Cyan
        for ($i = 0; $i -lt $users.Count; $i++) {
            $tag = if (Test-UserHasSession $users[$i]) { "da co session" } else { "chua dang nhap" }
            Write-Host "  [$($i + 1)] $($users[$i]) ($tag)"
        }
    }
    $pick = (Read-Host "Nhap so thu tu hoac ten tai khoan").Trim()
    if (-not $pick) { return }
    $u = $pick
    $num = 0
    if ([int]::TryParse($pick, [ref]$num) -and $num -ge 1 -and $num -le $users.Count) {
        $u = $users[$num - 1]
    }
    $script:ActiveUser = $u
    if (Test-UserHasSession $u) {
        $re = (Read-Host "Tai khoan '$u' da co phien luu san. Dang nhap lai de lam moi JWT? (y/N)").Trim()
        if ($re -notmatch '^[yY]') {
            Write-Host "Da chuyen sang tai khoan '$u'." -ForegroundColor Green
            return
        }
    }
    Invoke-SecNote @("login", $u) | Out-Null
}

function Action-Upload {
    if (-not (Ensure-ReadyForClient -RequireUser)) { return }
    $samples = @(
        (Join-Path $RootDir "project_02_test\sample_files\sample_note.txt"),
        (Join-Path $RootDir "project_02_test\sample_files\sample_doc.pdf"),
        (Join-Path $RootDir "project_02_test\sample_files\sample_doc.docx")
    ) | Where-Object { Test-Path $_ }

    Write-Host "Chon tep de ma hoa va tai len:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $samples.Count; $i++) {
        Write-Host "  [$($i + 1)] $(Split-Path $samples[$i] -Leaf)"
    }
    $pick = (Read-Host "Chon so (1-$($samples.Count)) hoac nhap duong dan tep bat ky").Trim().Trim('"')
    if (-not $pick) { return }
    $file = $pick
    $num = 0
    if ([int]::TryParse($pick, [ref]$num) -and $num -ge 1 -and $num -le $samples.Count) {
        $file = $samples[$num - 1]
    }
    if (-not (Test-Path $file)) {
        Write-Host "Khong tim thay tep: $file" -ForegroundColor Red
        return
    }
    $ttl = (Read-Host "Thoi han tu huy ghi chu --ttl (mac dinh 24h; nhap 0 neu khong het han)").Trim()
    if (-not $ttl) { $ttl = "24h" }
    $args = @("upload", $file)
    if ($ttl -ne "0") { $args += @("--ttl", $ttl) }
    Invoke-SecNote $args | Out-Null
}

function Action-ManageNotes {
    if (-not (Ensure-ReadyForClient -RequireUser)) { return }
    $nid = Select-NoteFromServer
    if (-not $nid) { return }
    Write-Host "  [1] Tai xuong & giai ma"
    Write-Host "  [2] Xoa ghi chu (Crypto-Shredding)"
    Write-Host "  [0] Quay lai"
    $sub = (Read-Host "Chon thao tac").Trim()
    if ($sub -eq "1") {
        New-Item -ItemType Directory -Force -Path $DownloadDir | Out-Null
        $defOut = Join-Path $DownloadDir ("note_" + $nid.Substring(0, 8) + ".bin")
        $outPath = (Read-Host "Luu ra tep (Enter de dung $defOut)").Trim().Trim('"')
        if (-not $outPath) { $outPath = $defOut }
        Invoke-SecNote @("download", $nid, "-o", $outPath) | Out-Null
    } elseif ($sub -eq "2") {
        Invoke-SecNote @("delete", $nid) | Out-Null
    }
}

function Action-ShareUrl {
    if (-not (Ensure-ReadyForClient -RequireUser)) { return }
    $nid = Select-NoteFromServer
    if (-not $nid) { return }
    $ttl = (Read-Host "Thoi han link --ttl (vi du 30s, 10m, 1h; mac dinh 10m)").Trim()
    if (-not $ttl) { $ttl = "10m" }
    $mv = (Read-Host "So luot xem toi da --max-views (1 = Burn-after-reading, 0 = khong gioi han; mac dinh 1)").Trim()
    if (-not $mv) { $mv = "1" }
    $reqAuth = (Read-Host "Yeu cau nguoi mo phai dang nhap (--require-auth)? (y/N)").Trim()

    $args = @("share-url", $nid, "--ttl", $ttl, "--max-views", $mv)
    if ($reqAuth -match '^[yY]') { $args += "--require-auth" }

    Write-Host "Dang tao lien ket tam thoi..." -ForegroundColor Cyan
    $res = Invoke-SecNote $args -CaptureStdout
    foreach ($line in $res.Lines) {
        Write-Host $line
        if ($line -match '(https://[^\s]+#[^\s]+)') {
            $script:LastTempUrl = $matches[1]
            try { Set-Clipboard -Value $script:LastTempUrl } catch {}
        }
    }
    if ($script:LastTempUrl -and $res.ExitCode -eq 0) {
        Write-Host "[OK] Da copy link vao Clipboard & ghi nho cho muc [7] Mo URL!" -ForegroundColor Green
    }
}

function Action-OpenUrl {
    if (-not (Ensure-ReadyForClient)) { return }
    $hint = if ($script:LastTempUrl) { " (Enter de dung link vua tao)" } else { "" }
    $url = (Read-Host "Dan Temporary URL (kem #key)$hint").Trim().Trim('"')
    if (-not $url) { $url = $script:LastTempUrl }
    if (-not $url) { return }

    New-Item -ItemType Directory -Force -Path $DownloadDir | Out-Null
    $defOut = Join-Path $DownloadDir ("url_opened_" + (Get-Date -Format "HHmmss") + ".txt")
    $outPath = (Read-Host "Luu tep giai ma ra (Enter de dung $defOut)").Trim().Trim('"')
    if (-not $outPath) { $outPath = $defOut }

    $useAuth = $false
    if ($script:ActiveUser -and (Test-UserHasSession $script:ActiveUser)) {
        $ans = (Read-Host "Gui kem phien dang nhap cua '$($script:ActiveUser)' (neu link bat --require-auth)? (Y/n)").Trim()
        if ($ans -eq "" -or $ans -match '^[yY]') { $useAuth = $true }
    }

    if ($useAuth) {
        Invoke-SecNote @("open", $url, "-o", $outPath) | Out-Null
    } else {
        $tmpDir = Join-Path $DataDir "guest_tmp"
        New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
        Invoke-SecNote @("open", $url, "-o", $outPath, "--data-dir", $tmpDir) | Out-Null
    }
}

function Action-ManageShares {
    if (-not (Ensure-ReadyForClient -RequireUser)) { return }
    $sid = Select-MyShareFromServer
    if (-not $sid) { return }
    $ok = (Read-Host "Thu hoi ngay ban chia se '$sid'? (y/N)").Trim()
    if ($ok -match '^[yY]') {
        Invoke-SecNote @("revoke", $sid) | Out-Null
    }
}

function Action-ShareE2ee {
    if (-not (Ensure-ReadyForClient -RequireUser)) { return }
    $nid = Select-NoteFromServer
    if (-not $nid) { return }
    $to = (Read-Host "Ten tai khoan nguoi nhan (vi du: bob)").Trim()
    if (-not $to) { return }
    $doVerify = (Read-Host "Xac minh & ghim khoa dinh danh TOFU cho '$to' truoc khi gui? (Y/n)").Trim()
    if ($doVerify -eq "" -or $doVerify -match '^[yY]') {
        Invoke-SecNote @("verify-key", $to, "--pin") | Out-Null
    }
    $ttl = (Read-Host "Thoi han chia se --ttl (mac dinh 1h)").Trim()
    if (-not $ttl) { $ttl = "1h" }
    Invoke-SecNote @("share-user", $nid, "--to", $to, "--ttl", $ttl) | Out-Null
}

function Action-OpenE2ee {
    if (-not (Ensure-ReadyForClient -RequireUser)) { return }
    $res = Invoke-SecNote @("open", "--list") -Capture
    if ($res.ExitCode -ne 0) {
        $res.Lines | ForEach-Object { Write-Host $_ -ForegroundColor Red }
        return
    }
    $sids = @()
    foreach ($line in $res.Lines) {
        Write-Host $line
        if ($line -match 'share_id=([0-9a-zA-Z_-]+)') {
            $sids += $matches[1]
        }
    }
    if ($sids.Count -eq 0) { return }
    $pick = (Read-Host "Chon so thu tu E2EE muon mo giai ma (1-$($sids.Count)) hoac Enter de huy").Trim()
    if (-not $pick) { return }
    $sid = $pick
    $num = 0
    if ([int]::TryParse($pick, [ref]$num) -and $num -ge 1 -and $num -le $sids.Count) {
        $sid = $sids[$num - 1]
    }
    New-Item -ItemType Directory -Force -Path $DownloadDir | Out-Null
    $defOut = Join-Path $DownloadDir ("e2ee_" + $sid + ".txt")
    $outPath = (Read-Host "Luu tep giai ma ra (Enter de dung $defOut)").Trim().Trim('"')
    if (-not $outPath) { $outPath = $defOut }
    Invoke-SecNote @("open", "--share-id", $sid, "-o", $outPath) | Out-Null
}

function Action-Logout {
    if (-not (Ensure-ReadyForClient -RequireUser)) { return }
    Invoke-SecNote @("logout") | Out-Null
}

function Action-RunTests {
    Ensure-Built
    Write-Host "`n=== [1/2] Chay toan bo 114 GoogleTest (CTest) ===" -ForegroundColor Cyan
    & ctest --test-dir $BuildDir --output-on-failure
    Write-Host "`n=== [2/2] Chay kich ban Demo E2E CLI thuc te (11 buoc qua HTTPS TLS 1.3) ===" -ForegroundColor Cyan
    & (Join-Path $RootDir "project_02_test\scripts\test_e2e_cli.ps1")
}

function Action-RunBenchmarks {
    Ensure-Built
    foreach ($b in @("bench_tv1.exe", "bench_tv2.exe", "bench_tv3.exe", "bench_tv4.exe")) {
        $exe = Join-Path $BuildDir $b
        if (Test-Path $exe) {
            Write-Host "`n================ $b ================" -ForegroundColor Cyan
            & $exe
        }
    }
}

# ---------------------------------------------------------------------------
# Entrypoint theo Mode
# ---------------------------------------------------------------------------

Initialize-ToolchainPath | Out-Null

switch ($Mode) {
    "build" {
        Ensure-Built -Force
        exit 0
    }
    "server" {
        Ensure-EnvSecrets
        Ensure-Certs
        Ensure-Built
        New-Item -ItemType Directory -Force -Path $DataDir, (Join-Path $DataDir "blobs") | Out-Null
        & $ServerExe --host 127.0.0.1 --port $Port --cert $ServerCert --key $ServerKey `
            --db (Join-Path $DataDir "secnote.db") --blobs (Join-Path $DataDir "blobs")
        exit $LASTEXITCODE
    }
    "demo" {
        Ensure-Built
        & (Join-Path $RootDir "project_02_test\scripts\test_e2e_cli.ps1")
        exit $LASTEXITCODE
    }
    "test" {
        Ensure-Built
        & ctest --test-dir $BuildDir --output-on-failure
        exit $LASTEXITCODE
    }
    "bench" {
        Action-RunBenchmarks
        exit 0
    }
}

# Interactive Menu Mode
Ensure-EnvSecrets
Ensure-Certs
Ensure-Built

# Tu dong chon user dau tien neu da co session san
$existingUsers = Get-KnownUsers
foreach ($u in $existingUsers) {
    if (Test-UserHasSession $u) { $script:ActiveUser = $u; break }
}

try {
    :MenuLoop while ($true) {
        Clear-Host
        $svRunning = Test-ServerListening
        $svStatus  = if ($svRunning) { "DANG CHAY (https://localhost:$Port)" } else { "DANG TAT" }
        $svColor   = if ($svRunning) { "Green" } else { "Yellow" }

        $usrStatus = if ($script:ActiveUser) {
            if (Test-UserHasSession $script:ActiveUser) { "$($script:ActiveUser) (da dang nhap)" }
            else { "$($script:ActiveUser) (chua dang nhap)" }
        } else { "(chua chon)" }

        Write-Host "============================================================" -ForegroundColor Cyan
        Write-Host "             SECNOTE - TRINH DIEU KHIEN NHANH               " -ForegroundColor White
        Write-Host "============================================================" -ForegroundColor Cyan
        Write-Host -NoNewline "  Server HTTPS TLS 1.3 : "
        Write-Host $svStatus -ForegroundColor $svColor
        Write-Host -NoNewline "  Tai khoan hien tai   : "
        Write-Host $usrStatus -ForegroundColor Cyan
        if ($script:LastTempUrl) {
            $shortUrl = if ($script:LastTempUrl.Length -gt 54) { $script:LastTempUrl.Substring(0, 51) + "..." } else { $script:LastTempUrl }
            Write-Host "  Link URL gan nhat    : $shortUrl" -ForegroundColor DarkGray
        }
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "  [1]  Bat / Tat Server nen (HTTPS TLS 1.3)"
        Write-Host "  [2]  Dang ky tai khoan moi"
        Write-Host "  [3]  Dang nhap / Chuyen tai khoan"
        Write-Host "  [4]  Tai tep ghi chu len (ma hoa AES-256-GCM + Zstd)"
        Write-Host "  [5]  Xem danh sach ghi chu -> Tai xuong / Xoa"
        Write-Host "  [6]  Tao Temporary URL (#url_key, gioi han TTL & luot xem)"
        Write-Host "  [7]  Mo Temporary URL"
        Write-Host "  [8]  Quan ly & Thu hoi chia se (shares-list / revoke)"
        Write-Host "  [9]  Chia se E2EE cho nguoi dung khac (Mini-X3DH + TOFU)"
        Write-Host "  [10] Xem & Mo ghi chu E2EE nhan duoc (Async PFS)"
        Write-Host "  [11] Dang xuat tai khoan hien tai"
        Write-Host "------------------------------------------------------------" -ForegroundColor DarkGray
        Write-Host "  [T]  Chay toan bo Kiem thu (114 CTest + 11 buoc E2E CLI)"
        Write-Host "  [B]  Chay 4 chuong trinh Benchmark A/B"
        Write-Host "  [R]  Bien dich lai ma nguon (CMake + Ninja)"
        Write-Host "  [0]  Thoat"
        Write-Host "============================================================" -ForegroundColor Cyan

        $choice = (Read-Host "Chon chuc nang").Trim().ToUpperInvariant()
        Write-Host ""

        switch ($choice) {
            "1" {
                if (Test-ServerListening) { Stop-SecNoteServerBg } else { Start-SecNoteServerBg | Out-Null }
                Pause-Menu
            }
            "2"  { Action-Register; Pause-Menu }
            "3"  { Action-LoginOrSwitch; Pause-Menu }
            "4"  { Action-Upload; Pause-Menu }
            "5"  { Action-ManageNotes; Pause-Menu }
            "6"  { Action-ShareUrl; Pause-Menu }
            "7"  { Action-OpenUrl; Pause-Menu }
            "8"  { Action-ManageShares; Pause-Menu }
            "9"  { Action-ShareE2ee; Pause-Menu }
            "10" { Action-OpenE2ee; Pause-Menu }
            "11" { Action-Logout; Pause-Menu }
            "T"  { Action-RunTests; Pause-Menu }
            "B"  { Action-RunBenchmarks; Pause-Menu }
            "R"  { Ensure-Built -Force; Pause-Menu }
            "0"  { break MenuLoop }
            default {
                Write-Host "Lua chon khong hop le." -ForegroundColor Yellow
                Start-Sleep -Milliseconds 700
            }
        }
    }
} finally {
    if ($script:ServerProc -and (-not $script:ServerProc.HasExited)) {
        Write-Host "[Cleanup] Dang dung Server nen da khoi chay boi trinh dieu khien..." -ForegroundColor DarkGray
        Stop-SecNoteServerBg
    }
}
