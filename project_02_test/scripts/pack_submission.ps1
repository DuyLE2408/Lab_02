# ============================================================================
# pack_submission.ps1 — Kiem duyet quy cach & dong goi bai nop .zip (TV4 QA)
# ============================================================================
# Theo Muc 2.3 De bai Lab 02 & Checklist Trang 8 Ke hoach:
#   <MSSV1-MSSV2-MSSV3-MSSV4>.zip
#   ├── project_02_source/
#   ├── project_02_report/   (*.pdf — KHONG chua ma nguon)
#   └── project_02_test/
# ============================================================================
param(
    [Parameter(Mandatory = $true)]
    [string]$ArchiveName,
    [switch]$VerifyCleanBuild,
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not $OutDir) {
    $OutDir = (Resolve-Path (Join-Path $RepoRoot "..")).Path
}

if ($ArchiveName -notmatch '^[0-9A-Za-z_-]+(\.zip)?$') {
    throw "Invalid ArchiveName '$ArchiveName'. Expected format: MSSV1-MSSV2-MSSV3-MSSV4"
}
if (-not $ArchiveName.EndsWith(".zip")) { $ArchiveName += ".zip" }

Write-Host "=== QA Pre-Submission Audit ===" -ForegroundColor Cyan

# 1. Kiem tra du 3 thu muc bat buoc
foreach ($dir in @("project_02_source", "project_02_report", "project_02_test")) {
    $full = Join-Path $RepoRoot $dir
    if (-not (Test-Path $full)) { throw "MISSING required directory: $dir" }
    Write-Host "  [OK] Directory exists: $dir"
}

# 2. Kiem tra file PDF trong project_02_report/
$pdfs = Get-ChildItem (Join-Path $RepoRoot "project_02_report") -Filter "*.pdf" -ErrorAction SilentlyContinue
if ($pdfs.Count -eq 0) {
    Write-Warning "No .pdf report found in project_02_report/ yet! Remember to export the final merged report to PDF before final submission."
} else {
    foreach ($p in $pdfs) { Write-Host "  [OK] Report PDF: $($p.Name) ($($p.Length) bytes)" }
}

# 3. Kiem tra khong co secret / key / build artifacts trong staging
$StageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("secnote_pack_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

try {
    foreach ($dir in @("project_02_source", "project_02_report", "project_02_test")) {
        $src = Join-Path $RepoRoot $dir
        $dst = Join-Path $StageDir $dir
        Copy-Item -Recurse -Force $src $dst
    }

    # Loai bo tep tam / binary / key / gitkeep / tep nhap cu neu ton tai
    Get-ChildItem $StageDir -Recurse -Force -Include "*.exe","*.o","*.obj","*.a","*.db","*.db-wal","*.db-shm","*.key","*.pem","*.crt","*.log",".env",".gitkeep","known_hosts.json","session.json","sample_50mb.bin","bench_results_tv1_before_gate_fix.md" | Remove-Item -Force -ErrorAction SilentlyContinue

    # Chi giu file .pdf trong project_02_report/
    Get-ChildItem (Join-Path $StageDir "project_02_report") -File -Force | Where-Object { $_.Extension -ne ".pdf" } | Remove-Item -Force -ErrorAction SilentlyContinue

    $ZipPath = Join-Path $OutDir $ArchiveName
    if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($StageDir, $ZipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    Write-Host "  [OK] Created archive: $ZipPath ($([math]::Round((Get-Item $ZipPath).Length / 1KB, 1)) KB)" -ForegroundColor Green

    # 4. Tuy chon: Giai nen sang thu muc tam & Clean Build + ctest de dam bao 0 loi bien dich
    if ($VerifyCleanBuild) {
        Write-Host "`n=== Clean Build Verification from .zip ===" -ForegroundColor Cyan
        $VerifyDir = Join-Path ([System.IO.Path]::GetTempPath()) ("secnote_verify_" + [Guid]::NewGuid().ToString("N"))
        [System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $VerifyDir)
        try {
            if (Test-Path "D:\msys2\ucrt64\bin") { $env:PATH = "D:\msys2\ucrt64\bin;" + $env:PATH }
            if (Test-Path "C:\msys64\ucrt64\bin") { $env:PATH = "C:\msys64\ucrt64\bin;" + $env:PATH }

            $srcDir = Join-Path $VerifyDir "project_02_source"
            $bldDir = Join-Path $VerifyDir "build"
            & cmake -S $srcDir -B $bldDir -G Ninja -DCMAKE_BUILD_TYPE=Release
            if ($LASTEXITCODE -ne 0) { throw "CMake configure failed from extracted zip!" }
            & cmake --build $bldDir -j
            if ($LASTEXITCODE -ne 0) { throw "CMake build failed from extracted zip!" }
            & ctest --test-dir $bldDir --output-on-failure
            if ($LASTEXITCODE -ne 0) { throw "ctest failed from extracted zip!" }
            Write-Host "  [OK] Clean build & 100% ctest passed from $ArchiveName!" -ForegroundColor Green
        } finally {
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $VerifyDir
        }
    }
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StageDir
}
