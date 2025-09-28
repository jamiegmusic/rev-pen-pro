<#!
.SYNOPSIS
  AI Blueprint Analyzer: zero-dependency, multi-format blueprint intelligence extractor.

.DESCRIPTION
  Analyzes design/blueprint files and extracts structured metadata suitable for downstream AI processing
  and scaffolding. Supports:

  - Images (PNG/JPG/JPEG/BMP/GIF): dimensions, DPI, pixel format
  - SVG: element counts (path/rect/circle/line/polygon), dimensions/viewBox
  - PDF: heuristic page count, encryption indicator, object size
  - DXF: heuristic entity counts, layers (best-effort)
  - DWG: version detection (header), size
  - Figma JSON (.json or .fig if JSON): components, frames, nodes count (best-effort)

  Notes:
  - No external dependencies. Uses PowerShell + .NET.
  - For very large PDFs/DXFs this uses a size cap for text scanning to avoid high memory usage.

.PARAMETER Path
  Path to a file or directory. If directory, recursively scans supported formats.

.PARAMETER Output
  Output directory for JSON reports. Default: ./reports/blueprint_analysis

.PARAMETER Json
  Emit JSON result to stdout as well as saving to file.

.PARAMETER MaxScanBytes
  Max bytes to read for text scanning (PDF/DXF) to control memory, default 25MB.

.EXAMPLE
  ./scripts/AI-Blueprint-Analyzer.ps1 -Path ./blueprints -Json
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true, Position=0)]
  [ValidateScript({ Test-Path $_ })]
  [string]$Path,

  [Parameter(Position=1)]
  [string]$Output = "./reports/blueprint_analysis",

  [int]$MaxScanBytes = 25MB,
  [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$d) { if (-not (Test-Path -LiteralPath $d)) { [void](New-Item -ItemType Directory -Force -Path $d) } }

function Get-FileHashes([string]$file) {
  [ordered]@{
    MD5    = (Get-FileHash -Algorithm MD5 -LiteralPath $file).Hash
    SHA1   = (Get-FileHash -Algorithm SHA1 -LiteralPath $file).Hash
    SHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash
  }
}

function Read-TextHead([string]$file, [long]$maxBytes) {
  $fs = [System.IO.File]::Open($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
  try {
    $len = [Math]::Min($fs.Length, $maxBytes)
    $buf = New-Object byte[] $len
    $read = $fs.Read($buf, 0, $len)
    return [Text.Encoding]::UTF8.GetString($buf, 0, $read)
  } finally { $fs.Close() }
}

function Analyze-Image([string]$file) {
  try {
    Add-Type -AssemblyName System.Drawing | Out-Null
    $img = [System.Drawing.Image]::FromFile($file)
    try {
      return [ordered]@{
        Type = 'Image'
        Width = $img.Width
        Height = $img.Height
        DpiX = [Math]::Round($img.HorizontalResolution, 2)
        DpiY = [Math]::Round($img.VerticalResolution, 2)
        PixelFormat = $img.PixelFormat.ToString()
      }
    } finally { $img.Dispose() }
  } catch {
    return [ordered]@{ Type='Image'; Note='Metadata extraction failed (format not supported)'; Error=$_.Exception.Message }
  }
}

function Analyze-SVG([string]$file) {
  try {
    [xml]$xml = Get-Content -LiteralPath $file -Raw
    $nsMgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
    $nsMgr.AddNamespace('svg', $xml.DocumentElement.NamespaceURI)

    $count = {
      param($name)
      $xml.SelectNodes("//svg:$name", $nsMgr).Count
    }

    $width  = $xml.DocumentElement.GetAttribute('width')
    $height = $xml.DocumentElement.GetAttribute('height')
    $viewBox = $xml.DocumentElement.GetAttribute('viewBox')

    return [ordered]@{
      Type='SVG'
      Width=$width; Height=$height; ViewBox=$viewBox
      Elements=[ordered]@{
        path=(& $count 'path'); rect=(& $count 'rect'); circle=(& $count 'circle');
        line=(& $count 'line'); polyline=(& $count 'polyline'); polygon=(& $count 'polygon'); g=(& $count 'g')
      }
    }
  } catch {
    return [ordered]@{ Type='SVG'; Note='XML parse error'; Error=$_.Exception.Message }
  }
}

function Analyze-PDF([string]$file, [long]$cap) {
  try {
    $head = Read-TextHead -file $file -maxBytes $cap
    $pageCount = ([regex]::Matches($head, '/Type\s*/Page\b')).Count
    $encrypted = [regex]::IsMatch($head, '/Encrypt\b', 'IgnoreCase')
    $version = $null; $m=[regex]::Match($head, '%PDF-([0-9]\.[0-9])'); if ($m.Success) { $version = $m.Groups[1].Value }
    return [ordered]@{
      Type='PDF'
      Version=$version
      PageCount=$pageCount
      Encrypted=$encrypted
      ScannedBytes=([Text.Encoding]::UTF8.GetByteCount($head))
    }
  } catch {
    return [ordered]@{ Type='PDF'; Note='Heuristic scan failed'; Error=$_.Exception.Message }
  }
}

function Analyze-DXF([string]$file, [long]$cap) {
  try {
    $text = Read-TextHead -file $file -maxBytes $cap
    $entities = @('LINE','CIRCLE','ARC','LWPOLYLINE','POLYLINE','SPLINE','POINT','TEXT','MTEXT','INSERT','HATCH','ELLIPSE')
    $counts = @{}
    foreach ($e in $entities) { $counts[$e] = ([regex]::Matches($text, "(?im)^\s*0\s*\r?\n\s*$e\b").Count) }
    $layerCount = ([regex]::Matches($text, '(?im)^\s*2\s*\r?\n\s*LAYER\b')).Count
    return [ordered]@{ Type='DXF'; Entities=$counts; Layers=$layerCount; ScannedBytes=([Text.Encoding]::UTF8.GetByteCount($text)) }
  } catch {
    return [ordered]@{ Type='DXF'; Note='Heuristic scan failed'; Error=$_.Exception.Message }
  }
}

function Analyze-DWG([string]$file) {
  try {
    $fs = [System.IO.File]::Open($file, 'Open', 'Read', 'ReadWrite')
    try {
      $buf = New-Object byte[] 32
      $read = $fs.Read($buf, 0, $buf.Length)
      $sig = [Text.Encoding]::ASCII.GetString($buf, 0, $read)
      $m = [regex]::Match($sig, 'AC10\d{2}')
      $ver = if ($m.Success) { $m.Value } else { $null }
      return [ordered]@{ Type='DWG'; Version=$ver }
    } finally { $fs.Close() }
  } catch {
    return [ordered]@{ Type='DWG'; Note='Header read failed'; Error=$_.Exception.Message }
  }
}

function Analyze-Figma([string]$file, [long]$cap) {
  # If JSON parseable, attempt to count nodes/components/frames
  try {
    $text = Read-TextHead -file $file -maxBytes $cap
    $obj = $null
    try { $obj = $text | ConvertFrom-Json -ErrorAction Stop } catch {}
    if ($null -ne $obj) {
      $components = 0; if ($obj.components) { $components = ($obj.components.PSObject.Properties | Measure-Object).Count }
      $docNodes = 0
      if ($obj.document) {
        function Count-Nodes($node) {
          $c = 1
          if ($node.children) { foreach ($n in $node.children) { $c += Count-Nodes $n } }
          return $c
        }
        $docNodes = Count-Nodes $obj.document
      }
      $frames = 0
      if ($obj.document) {
        $frames = ([regex]::Matches($text, '"type"\s*:\s*"FRAME"', 'IgnoreCase')).Count
      }
      return [ordered]@{ Type='FIGMA_JSON'; Components=$components; Nodes=$docNodes; Frames=$frames }
    }
  } catch {}
  return [ordered]@{ Type='FIGMA'; Note='Not JSON or unsupported .fig variant' }
}

function Classify-And-Analyze([string]$file, [long]$cap) {
  $ext = ([IO.Path]::GetExtension($file)).ToLowerInvariant()
  switch ($ext) {
    '.png' { return Analyze-Image $file }
    '.jpg' { return Analyze-Image $file }
    '.jpeg'{ return Analyze-Image $file }
    '.bmp' { return Analyze-Image $file }
    '.gif' { return Analyze-Image $file }
    '.svg' { return Analyze-SVG $file }
    '.pdf' { return Analyze-PDF -file $file -cap $cap }
    '.dxf' { return Analyze-DXF -file $file -cap $cap }
    '.dwg' { return Analyze-DWG $file }
    '.fig' { return Analyze-Figma -file $file -cap $cap }
    '.json'{ return Analyze-Figma -file $file -cap $cap }
    default { return [ordered]@{ Type='Unknown' } }
  }
}

# --- Main ---
New-DirSafe $Output

$targets = @()
if (Test-Path -LiteralPath $Path -PathType Leaf) {
  $targets = ,(Get-Item -LiteralPath $Path)
} else {
  $targets = Get-ChildItem -LiteralPath $Path -Recurse -File -Include *.png,*.jpg,*.jpeg,*.bmp,*.gif,*.svg,*.pdf,*.dxf,*.dwg,*.fig,*.json -ErrorAction SilentlyContinue
}

if (-not $targets -or $targets.Count -eq 0) { throw "No supported files found at: $Path" }

$results = @()
foreach ($fi in $targets) {
  $meta = Classify-And-Analyze -file $fi.FullName -cap $MaxScanBytes
  $res = [ordered]@{
    File=[ordered]@{ Path=$fi.FullName; Name=$fi.Name; Size=$fi.Length }
    Hashes=(Get-FileHashes $fi.FullName)
    Meta=$meta
  }
  $results += $res
}

$summary = [ordered]@{
  TargetRoot = (Resolve-Path $Path).Path
  Timestamp = (Get-Date)
  TotalFiles = $results.Count
  Breakdown = (@($results | Group-Object { $_.Meta.Type } | ForEach-Object { [ordered]@{ Type=$_.Name; Count=$_.Count } }))
  Results = $results
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$outFile = Join-Path $Output ("blueprint_analysis_$ts.json")
$summary | ConvertTo-Json -Depth 8 | Out-File -Encoding UTF8 -FilePath $outFile

# Console summary
Write-Host "`n==== AI Blueprint Analyzer ====" -ForegroundColor Cyan
Write-Host ("Target: {0}" -f $summary.TargetRoot)
Write-Host ("Analyzed: {0} files" -f $summary.TotalFiles)
foreach ($b in $summary.Breakdown) { Write-Host ("  - {0}: {1}" -f $b.Type, $b.Count) }
Write-Host ("Report: {0}" -f (Resolve-Path $outFile))

if ($Json) { $summary | ConvertTo-Json -Depth 8 | Write-Output }
