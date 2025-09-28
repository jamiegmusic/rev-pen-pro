<#!
.SYNOPSIS
  Zero-dependency Windows PE (EXE/DLL) analyzer: headers, sections, imports, hashes, signature, and heuristics.

.DESCRIPTION
  Parses a Portable Executable to extract:
  - File metadata (size, timestamps, version info)
  - Authenticode signature summary
  - Hashes (MD5, SHA1, SHA256)
  - PE COFF header and optional header details
  - Section table with sizes and entropy
  - Import table (DLL list)
  - Heuristics: packed/obfuscated indicators

  Outputs a human-readable summary and optional JSON. No external dependencies required.

.PARAMETER Path
  Path to the EXE/DLL to analyze.

.PARAMETER Output
  Directory to write JSON/report (created if missing). Default: ./reports/application_analysis

.PARAMETER Json
  Emit JSON to stdout in addition to console summary.

.EXAMPLE
  ./scripts/Advanced-App-Analyzer.ps1 C:\Windows\System32\notepad.exe -Json

.NOTES
  For authorized analysis only. Use responsibly.
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory=$true, Position=0)]
  [ValidateScript({ Test-Path $_ -PathType Leaf })]
  [string]$Path,

  [Parameter(Position=1)]
  [string]$Output = "./reports/application_analysis",

  [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$dir) {
  if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
}

function Get-FileHashes([string]$file) {
  [ordered]@{
    MD5    = (Get-FileHash -Algorithm MD5 -LiteralPath $file).Hash
    SHA1   = (Get-FileHash -Algorithm SHA1 -LiteralPath $file).Hash
    SHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash
  }
}

function Get-SignatureInfo([string]$file) {
  try {
    $sig = Get-AuthenticodeSignature -LiteralPath $file
    if ($null -eq $sig -or $null -eq $sig.SignerCertificate) {
      return @{ Status = ($sig.Status.ToString()); Signed = $false }
    }
    $cert = $sig.SignerCertificate
    return [ordered]@{
      Signed           = $true
      Status           = $sig.Status.ToString()
      Subject          = $cert.Subject
      Issuer           = $cert.Issuer
      NotBefore        = $cert.NotBefore
      NotAfter         = $cert.NotAfter
      Thumbprint       = $cert.Thumbprint
      SerialNumber     = $cert.SerialNumber
      SignatureAlgorithm = $cert.SignatureAlgorithm.FriendlyName
    }
  }
  catch { return @{ Signed = $false; Status = "Unknown"; Error = $_.Exception.Message } }
}

function Get-Entropy([byte[]]$bytes) {
  if ($bytes.Length -eq 0) { return 0.0 }
  $freq = New-Object 'System.Collections.Generic.Dictionary[int,int]'
  foreach ($b in $bytes) { $key = [int]$b; if ($freq.ContainsKey($key)) { $freq[$key]++ } else { $freq[$key] = 1 } }
  $entropy = 0.0
  foreach ($kv in $freq.GetEnumerator()) {
    $p = $kv.Value / [double]$bytes.Length
    $entropy += (- $p * [Math]::Log($p, 2))
  }
  [Math]::Round($entropy, 4)
}

function Convert-RvaToOffset($rva, $sections) {
  foreach ($s in $sections) {
    $secEnd = $s.VirtualAddress + [Math]::Max($s.VirtualSize, $s.SizeOfRawData)
    if ($rva -ge $s.VirtualAddress -and $rva -lt $secEnd) {
      return ($rva - $s.VirtualAddress + $s.PointerToRawData)
    }
  }
  return $null
}

function Read-AsciiZ([System.IO.BinaryReader]$br) {
  $bytes = New-Object System.Collections.Generic.List[byte]
  while ($true) {
    $b = $br.ReadByte()
    if ($b -eq 0) { break }
    $bytes.Add($b)
  }
  [Text.Encoding]::ASCII.GetString($bytes.ToArray())
}

function Parse-PE([string]$file) {
  $fi = Get-Item -LiteralPath $file
  $fs = [System.IO.File]::Open($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
  $br = [System.IO.BinaryReader]::new($fs)
  try {
    # DOS header
    $fs.Position = 0
    $mz = $br.ReadBytes(2)
    if ($mz[0] -ne 0x4D -or $mz[1] -ne 0x5A) { throw "Not a valid MZ/PE file." }
    $fs.Position = 0x3C
    $e_lfanew = $br.ReadInt32()

    # PE signature
    $fs.Position = $e_lfanew
    $sig = $br.ReadBytes(4)
    if (-not ($sig[0] -eq 0x50 -and $sig[1] -eq 0x45 -and $sig[2] -eq 0x00 -and $sig[3] -eq 0x00)) { throw "Missing PE signature." }

    # COFF header
    $machine             = $br.ReadUInt16()
    $numberOfSections    = $br.ReadUInt16()
    $timeDateStampRaw    = $br.ReadUInt32()
    $ptrToSymbolTable    = $br.ReadUInt32() | Out-Null
    $numberOfSymbols     = $br.ReadUInt32() | Out-Null
    $sizeOfOptionalHeader= $br.ReadUInt16()
    $characteristics     = $br.ReadUInt16()

    $timeDate = [DateTime]::UnixEpoch.AddSeconds([double]$timeDateStampRaw).ToLocalTime()

    # Optional header
    $optStart = $fs.Position
    $optBytes = $br.ReadBytes($sizeOfOptionalHeader)
    $ms = [System.IO.MemoryStream]::new($optBytes)
    $br2 = [System.IO.BinaryReader]::new($ms)
    $magicOpt = $br2.ReadUInt16()
    $isPE32Plus = ($magicOpt -eq 0x20b)

    $numRvaOffset = if ($isPE32Plus) { 108 } else { 92 }
    $dataDirOffset = if ($isPE32Plus) { 112 } else { 96 }
    $ms.Position = $numRvaOffset
    $numDirs = $br2.ReadUInt32()

    $importRVA = 0; $importSize = 0
    if ($numDirs -gt 1 -and $optBytes.Length -ge ($dataDirOffset + 8*2)) {
      $ms.Position = $dataDirOffset + (8 * 1)  # index 1 = Import Table
      $importRVA = $br2.ReadUInt32()
      $importSize = $br2.ReadUInt32()
    }

    # Sections
    $sections = @()
    $sectionsStart = $e_lfanew + 4 + 20 + $sizeOfOptionalHeader
    for ($i = 0; $i -lt $numberOfSections; $i++) {
      $fs.Position = $sectionsStart + ($i * 40)
      $nameBytes = $br.ReadBytes(8)
      $name = ([Text.Encoding]::ASCII.GetString($nameBytes)).Trim([char]0)
      $virtualSize = $br.ReadUInt32()
      $virtualAddress = $br.ReadUInt32()
      $sizeOfRawData = $br.ReadUInt32()
      $pointerToRawData = $br.ReadUInt32()
      $br.ReadUInt32() | Out-Null  # PointerToRelocations
      $br.ReadUInt32() | Out-Null  # PointerToLinenumbers
      $br.ReadUInt16() | Out-Null  # NumberOfRelocations
      $br.ReadUInt16() | Out-Null  # NumberOfLinenumbers
      $br.ReadUInt32() | Out-Null  # Characteristics

      # Entropy (safe bounds)
      $bytesToRead = [Math]::Min([int]$sizeOfRawData, [int]([Math]::Max(0, ($fs.Length - $pointerToRawData))))
      $entropy = $null
      if ($bytesToRead -gt 0 -and $pointerToRawData -lt $fs.Length) {
        $cur = $fs.Position
        $fs.Position = $pointerToRawData
        $secBytes = $br.ReadBytes($bytesToRead)
        $entropy = Get-Entropy $secBytes
        $fs.Position = $cur
      }

      $sections += [ordered]@{
        Name = $name
        VirtualSize = $virtualSize
        VirtualAddress = ('0x{0:X8}' -f $virtualAddress)
        SizeOfRawData = $sizeOfRawData
        PointerToRawData = ('0x{0:X8}' -f $pointerToRawData)
        Entropy = $entropy
      }
    }

    # Imports (DLL names)
    $imports = @()
    if ($importRVA -gt 0) {
      $importOffset = Convert-RvaToOffset $importRVA $sections
      if ($null -ne $importOffset -and $importOffset -lt $fs.Length) {
        $fs.Position = $importOffset
        while ($true) {
          if (($fs.Length - $fs.Position) -lt 20) { break }
          $origFirstThunk = $br.ReadUInt32()
          $timeStamp = $br.ReadUInt32()
          $fwdChain = $br.ReadUInt32()
          $nameRva = $br.ReadUInt32()
          $firstThunk = $br.ReadUInt32()
          if ($origFirstThunk -eq 0 -and $timeStamp -eq 0 -and $fwdChain -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) { break }

          $nameOff = Convert-RvaToOffset $nameRva $sections
          if ($null -ne $nameOff -and $nameOff -lt $fs.Length) {
            $cur = $fs.Position
            $fs.Position = $nameOff
            $dllName = Read-AsciiZ $br
            $fs.Position = $cur
            if ($dllName -and -not ($imports -contains $dllName)) { $imports += $dllName }
          }
        }
      }
    }

    # Version info (best-effort)
    $versionInfo = $null
    try { $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($file); if ($vi) {
      $versionInfo = [ordered]@{
        FileDescription = $vi.FileDescription
        FileVersion     = $vi.FileVersion
        ProductName     = $vi.ProductName
        ProductVersion  = $vi.ProductVersion
        CompanyName     = $vi.CompanyName
        OriginalFilename= $vi.OriginalFilename
      }
    } } catch {}

    # Heuristics
    $highEntropy = @($sections | Where-Object { $_.Entropy -ne $null -and $_.Entropy -ge 7.2 })
    $packedLikely = ($highEntropy.Count -ge [Math]::Max(1, [Math]::Floor($sections.Count * 0.4)))

    return [ordered]@{
      File = [ordered]@{
        Path = $fi.FullName
        Name = $fi.Name
        Size = $fi.Length
        Created = $fi.CreationTime
        Modified= $fi.LastWriteTime
      }
      Hashes = (Get-FileHashes $file)
      Signature = (Get-SignatureInfo $file)
      COFF = [ordered]@{
        Machine = ('0x{0:X4}' -f $machine)
        NumberOfSections = $numberOfSections
        TimeDateStamp = $timeDate
        SizeOfOptionalHeader = $sizeOfOptionalHeader
        Characteristics = ('0x{0:X4}' -f $characteristics)
        PE32Plus = $isPE32Plus
      }
      Sections = $sections
      Imports = $imports
      VersionInfo = $versionInfo
      Heuristics = [ordered]@{
        HighEntropySections = $highEntropy.Count
        PackedLikely = $packedLikely
      }
      AnalysisTime = (Get-Date)
    }
  }
  finally { $br.Close(); $fs.Close() }
}

# --- Main ---
New-DirSafe $Output

$analysis = Parse-PE -file $Path

# Write report file
$base = [IO.Path]::GetFileNameWithoutExtension($Path)
$ts = (Get-Date -Format 'yyyyMMdd_HHmmss')
$outDir = Join-Path -Path $Output -ChildPath $base
New-DirSafe $outDir
$jsonPath = Join-Path $outDir "$base.analysis.$ts.json"
$analysis | ConvertTo-Json -Depth 8 | Out-File -Encoding UTF8 -FilePath $jsonPath

# Console summary
Write-Host "`n==== Advanced App Analyzer ====" -ForegroundColor Cyan
Write-Host ("Target: {0}" -f $analysis.File.Path)
Write-Host ("Signed: {0} ({1})" -f $analysis.Signature.Signed, $analysis.Signature.Status)
Write-Host ("SHA256: {0}" -f $analysis.Hashes.SHA256)
Write-Host ("Sections: {0} | High-Entropy: {1}" -f $analysis.COFF.NumberOfSections, $analysis.Heuristics.HighEntropySections)
if ($analysis.Imports.Count -gt 0) {
  Write-Host ("Imports ({0}): {1}" -f $analysis.Imports.Count, ((($analysis.Imports | Select-Object -First 10) -join ', ') + ($(if ($analysis.Imports.Count -gt 10) { ', ...' } else { '' }))))
} else { Write-Host "Imports: (none found)" }
Write-Host ("Report: {0}" -f (Resolve-Path $jsonPath))

if ($Json) { $analysis | ConvertTo-Json -Depth 8 | Write-Output }
