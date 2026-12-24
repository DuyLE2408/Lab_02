# Sinh bo tep mau (.pdf, .docx va tuy chon 50MB binary) cho project_02_test/sample_files/
param(
    [string]$OutDir = $PSScriptRoot,
    [switch]$Include50MB
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

# 1. Tao sample_doc.pdf (PDF 1.4 hop le voi bang xref chinh xac theo tung byte)
$pdfPath = Join-Path $OutDir "sample_doc.pdf"
$streamText = "BT /F1 16 Tf 50 740 Td (SecNote Lab 02 - Sample PDF Document for E2E & Encryption QA) Tj ET"
$objs = @(
    "1 0 obj`n<< /Type /Catalog /Pages 2 0 R >>`nendobj`n",
    "2 0 obj`n<< /Type /Pages /Kids [3 0 R] /Count 1 >>`nendobj`n",
    "3 0 obj`n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>`nendobj`n",
    "4 0 obj`n<< /Length $($streamText.Length) >>`nstream`n$streamText`nendstream`nendobj`n",
    "5 0 obj`n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>`nendobj`n"
)
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append("%PDF-1.4`n")
$offsets = @()
foreach ($o in $objs) {
    $offsets += $sb.Length
    [void]$sb.Append($o)
}
$xrefPos = $sb.Length
[void]$sb.Append("xref`n0 $($objs.Count + 1)`n0000000000 65535 f `n")
foreach ($off in $offsets) {
    [void]$sb.Append(("{0:D10} 00000 n `n" -f $off))
}
[void]$sb.Append("trailer`n<< /Size $($objs.Count + 1) /Root 1 0 R >>`nstartxref`n$xrefPos`n%%EOF`n")
[System.IO.File]::WriteAllBytes($pdfPath, [System.Text.Encoding]::ASCII.GetBytes($sb.ToString()))

# 2. Tao sample_doc.docx (OOXML ZIP hop le voi magic PK\x03\x04)
Add-Type -AssemblyName System.IO.Compression.FileSystem
$docxPath = Join-Path $OutDir "sample_doc.docx"
$tmpDocxDir = Join-Path ([System.IO.Path]::GetTempPath()) ("secnote_docx_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path (Join-Path $tmpDocxDir "_rels"), (Join-Path $tmpDocxDir "word") | Out-Null

$contentTypesXml = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>
"@
[System.IO.File]::WriteAllText((Join-Path $tmpDocxDir "[Content_Types].xml"), $contentTypesXml, $utf8NoBom)

$relsXml = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"@
[System.IO.File]::WriteAllText((Join-Path $tmpDocxDir "_rels\.rels"), $relsXml, $utf8NoBom)

$docXml = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>SecNote Lab 02 - Sample DOCX Document (OOXML Archive with PK\x03\x04 Magic Bytes)</w:t></w:r></w:p>
    <w:p><w:r><w:t>Used to verify Round-Trip AES-256-GCM encryption and Adaptive Zstd compression bypass.</w:t></w:r></w:p>
  </w:body>
</w:document>
"@
[System.IO.File]::WriteAllText((Join-Path $tmpDocxDir "word\document.xml"), $docXml, $utf8NoBom)

if (Test-Path $docxPath) { Remove-Item -Force $docxPath }
[System.IO.Compression.ZipFile]::CreateFromDirectory($tmpDocxDir, $docxPath)
Remove-Item -Recurse -Force $tmpDocxDir

Write-Host "Generated sample_doc.pdf ($((Get-Item $pdfPath).Length) B) and sample_doc.docx ($((Get-Item $docxPath).Length) B)."

# 3. Tuy chon tao sample_50mb.bin (du lieu ngau nhien 50 MiB phuc vu test file lon / streaming)
if ($Include50MB) {
    $binPath = Join-Path $OutDir "sample_50mb.bin"
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] (1024 * 1024)
    $fs = [System.IO.File]::Create($binPath)
    try {
        for ($i = 0; $i -lt 50; $i++) {
            $rng.GetBytes($buf)
            $fs.Write($buf, 0, $buf.Length)
        }
    } finally {
        $fs.Dispose()
        $rng.Dispose()
    }
    Write-Host "Generated sample_50mb.bin ($((Get-Item $binPath).Length) B)."
}
