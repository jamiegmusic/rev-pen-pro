<#!
.SYNOPSIS
  Desktop Application Cloner with dependency mapping (Windows PE).

.DESCRIPTION
  Given a path to a main EXE, clones the application directory to ./clones/<name>_<ts>
  and builds a dependency map by reading the PE import table. Non-system DLLs located in
  the application directory are copied; system DLLs are listed but not copied by default.

.PARAMETER ExePath
  Path to the main executable file.

.PARAMETER OutputRoot
  Root directory for clones. Default: ./clones

.PARAMETER IncludeSystem
  If set, attempts to copy resolved system DLLs as well (not generally recommended).

.PARAMETER Json
  Emit JSON to stdout.

.EXAMPLE
  ./scripts/Desktop-App-Cloner.ps1 -ExePath C:\apps\MyApp\MyApp.exe
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [ValidateScript({ Test-Path $_ -PathType Leaf })]
  [string]$ExePath,
  [string]$OutputRoot = './clones',
  [switch]$IncludeSystem,
  [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$d) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }

function Is-SystemPath([string]$path) {
  $windir = $env:WINDIR
  if (-not $windir) { return $false }
  $p = (Resolve-Path -LiteralPath $path).Path
  return $p.StartsWith($windir, [StringComparison]::OrdinalIgnoreCase)
}

function Parse-Imports([string]$file) {
  # Minimal import table parser (same approach as Advanced-App-Analyzer)
  $fs = [System.IO.File]::Open($file, 'Open', 'Read', 'ReadWrite')
  $br = [System.IO.BinaryReader]::new($fs)
  try {
    $fs.Position = 0; $mz = $br.ReadBytes(2); if ($mz[0] -ne 0x4D -or $mz[1] -ne 0x5A) { return @() }
    $fs.Position = 0x3C; $e_lfanew = $br.ReadInt32()
    $fs.Position = $e_lfanew; $sig = $br.ReadBytes(4)
    if (-not ($sig[0] -eq 0x50 -and $sig[1] -eq 0x45 -and $sig[2] -eq 0x00 -and $sig[3] -eq 0x00)) { return @() }
    $br.ReadUInt16() | Out-Null # machine
    $numberOfSections = $br.ReadUInt16()
    $br.ReadUInt32() | Out-Null # time
    $br.ReadUInt32() | Out-Null # symtab
    $br.ReadUInt32() | Out-Null # syms
    $sizeOpt = $br.ReadUInt16()
    $br.ReadUInt16() | Out-Null # characteristics

    $optStart = $fs.Position
    $optBytes = $br.ReadBytes($sizeOpt)
    $ms = [System.IO.MemoryStream]::new($optBytes)
    $r = [System.IO.BinaryReader]::new($ms)
    $magic = $r.ReadUInt16(); $is64 = ($magic -eq 0x20b)
    $numRvaOffset = if ($is64) { 108 } else { 92 }
    $dataDirOffset = if ($is64) { 112 } else { 96 }
    $ms.Position = $numRvaOffset; $numDirs = $r.ReadUInt32()
    $importRVA = 0; if ($numDirs -gt 1) { $ms.Position = $dataDirOffset + (8*1); $importRVA = $r.ReadUInt32(); $r.ReadUInt32() | Out-Null }

    # sections
    $sections = @()
    $sectionsStart = $e_lfanew + 4 + 20 + $sizeOpt
    for ($i=0; $i -lt $numberOfSections; $i++) {
      $fs.Position = $sectionsStart + ($i*40)
      $nameBytes = $br.ReadBytes(8)
      $name = ([Text.Encoding]::ASCII.GetString($nameBytes)).Trim([char]0)
      $vsize = $br.ReadUInt32(); $vaddr = $br.ReadUInt32(); $rawSize = $br.ReadUInt32(); $rawPtr = $br.ReadUInt32()
      $br.ReadUInt32() | Out-Null; $br.ReadUInt32() | Out-Null; $br.ReadUInt16() | Out-Null; $br.ReadUInt16() | Out-Null; $br.ReadUInt32() | Out-Null
      $sections += @{Name=$name; VA=$vaddr; VS=$vsize; RS=$rawSize; RP=$rawPtr}
    }

    function RvaToOff($rva) {
      foreach ($s in $sections) {
        $end = $s.VA + [Math]::Max($s.VS, $s.RS)
        if ($rva -ge $s.VA -and $rva -lt $end) { return ($rva - $s.VA + $s.RP) }
      }
      $null
    }

    $imports = @()
    if ($importRVA -gt 0) {
      $off = RvaToOff $importRVA
      if ($off -ne $null -and $off -lt $fs.Length) {
        $fs.Position = $off
        while ($true) {
          if (($fs.Length - $fs.Position) -lt 20) { break }
          $o = $br.ReadUInt32(); $t = $br.ReadUInt32(); $fwd = $br.ReadUInt32(); $nameRva = $br.ReadUInt32(); $ft = $br.ReadUInt32()
          if ($o -eq 0 -and $t -eq 0 -and $fwd -eq 0 -and $nameRva -eq 0 -and $ft -eq 0) { break }
          $nameOff = RvaToOff $nameRva
          if ($nameOff -ne $null) {
            $cur = $fs.Position; $fs.Position = $nameOff
            $dll = New-Object System.Collections.Generic.List[byte]
            while ($true) { $b=$br.ReadByte(); if ($b -eq 0) { break }; $dll.Add($b) }
            $dllName = [Text.Encoding]::ASCII.GetString($dll.ToArray())
            $fs.Position = $cur
            if ($dllName -and -not ($imports -contains $dllName)) { $imports += $dllName }
          }
        }
      }
    }
    return $imports
  } finally { $br.Close(); $fs.Close() }
}

$exe = Get-Item -LiteralPath $ExePath
$appDir = $exe.Directory.FullName
$appName = $exe.BaseName
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$cloneRoot = Join-Path $OutputRoot ("{0}_{1}" -f $appName, $ts)
New-DirSafe $OutputRoot
New-DirSafe $cloneRoot

# Clone directory (shallow copy all files)
Write-Host ("Cloning from {0} -> {1}" -f $appDir, $cloneRoot) -ForegroundColor Cyan
Copy-Item -LiteralPath $appDir\* -Destination $cloneRoot -Recurse -Force

# Build dependency map
$imports = Parse-Imports -file $ExePath
$resolved = @()
$searchPaths = @($appDir, "$env:WINDIR\System32", "$env:WINDIR\SysWOW64") + ($env:PATH -split ';' | Where-Object { $_ -and (Test-Path $_) })
foreach ($dll in $imports) {
  $path = $null
  foreach ($p in $searchPaths) {
    $candidate = Join-Path $p $dll
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $path = (Resolve-Path $candidate).Path; break }
  }
  $resolved += [ordered]@{ DLL=$dll; Path=$path; System=($(if ($path) { Is-SystemPath $path } else { $false })) }
}

# Copy local non-system DLLs into clone (preserve relative paths if local)
foreach ($r in $resolved) {
  if ($r.Path -and (-not $r.System -or $IncludeSystem)) {
    try {
      $rel = if ($r.Path.StartsWith($appDir, [StringComparison]::OrdinalIgnoreCase)) { $r.Path.Substring($appDir.Length).TrimStart('\\') } else { [IO.Path]::GetFileName($r.Path) }
      $dest = Join-Path $cloneRoot $rel
      New-DirSafe ([IO.Path]::GetDirectoryName($dest))
      Copy-Item -LiteralPath $r.Path -Destination $dest -Force
    } catch {}
  }
}

$result = [ordered]@{
  Executable = $exe.FullName
  ClonePath = (Resolve-Path $cloneRoot).Path
  Imports = $imports
  Resolved = $resolved
  Timestamp = (Get-Date)
}

$outJson = Join-Path $cloneRoot 'dependency_map.json'
$result | ConvertTo-Json -Depth 6 | Out-File -Encoding UTF8 -FilePath $outJson
Write-Host ("Dependency map: {0}" -f (Resolve-Path $outJson)) -ForegroundColor Green

if ($Json) { $result | ConvertTo-Json -Depth 6 | Write-Output }
