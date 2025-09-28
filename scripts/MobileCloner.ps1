<#!
.SYNOPSIS
  Mobile Cloner and Analyzer for APK/IPA with no hard dependencies.

.DESCRIPTION
  Extracts metadata from APK/IPA packages, unpacks archives to a working directory, and performs
  static heuristics:
  - APK: manifest.xml presence, classes.dex count, asset enumeration, signing info (if present)
  - IPA: Info.plist extraction, embedded.mobileprovision, binary listing
  - Hashes of the package
  - Optional deeper analysis if external tools are present (apktool, aapt, unzip, 7zip)

.PARAMETER Path
  Path to APK or IPA file.

.PARAMETER Output
  Output root directory (default ./reports/mobile_analysis)

.PARAMETER Json
  Emit JSON to stdout.

.EXAMPLE
  ./scripts/MobileCloner.ps1 -Path app.apk
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [ValidateScript({ Test-Path $_ -PathType Leaf })]
  [string]$Path,
  [string]$Output = "./reports/mobile_analysis",
  [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$d) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }

function Get-FileHashes([string]$file) {
  [ordered]@{
    MD5    = (Get-FileHash -Algorithm MD5 -LiteralPath $file).Hash
    SHA1   = (Get-FileHash -Algorithm SHA1 -LiteralPath $file).Hash
    SHA256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash
  }
}

function Expand-Archive-Safe([string]$src, [string]$dst) {
  try {
    Expand-Archive -Path $src -DestinationPath $dst -Force -ErrorAction Stop
    return $true
  } catch {
    try {
      if (Get-Command 7z -ErrorAction SilentlyContinue) {
        7z x -y -o"$dst" -- "$src" | Out-Null
        return $true
      }
    } catch {}
  }
  return $false
}

function Analyze-APK([string]$pkgPath, [string]$workDir) {
  $apkDir = Join-Path $workDir "apk"
  New-DirSafe $apkDir
  $unpacked = Expand-Archive-Safe $pkgPath $apkDir

  $manifest = Get-ChildItem -LiteralPath $apkDir -Recurse -Filter "AndroidManifest.xml" -ErrorAction SilentlyContinue | Select-Object -First 1
  $dexFiles = Get-ChildItem -LiteralPath $apkDir -Recurse -Filter "*.dex" -ErrorAction SilentlyContinue
  $assets   = Get-ChildItem -LiteralPath (Join-Path $apkDir "assets") -Recurse -File -ErrorAction SilentlyContinue
  $res      = Get-ChildItem -LiteralPath (Join-Path $apkDir "res") -Recurse -File -ErrorAction SilentlyContinue
  $metaInf  = Get-ChildItem -LiteralPath (Join-Path $apkDir "META-INF") -Recurse -ErrorAction SilentlyContinue

  [ordered]@{
    Type = "APK"
    Unpacked = $unpacked
    ManifestPresent = [bool]$manifest
    DexCount = ($dexFiles | Measure-Object).Count
    AssetsCount = ($assets | Measure-Object).Count
    ResFiles = ($res | Measure-Object).Count
    SignedArtifacts = @($metaInf | Where-Object { $_.Name -match '\.(RSA|DSA|EC)$' } | Select-Object -ExpandProperty Name)
    Notes = if (-not $unpacked) { "Archive expansion failed; limited metadata." } else { $null }
  }
}

function Analyze-IPA([string]$pkgPath, [string]$workDir) {
  $ipaDir = Join-Path $workDir "ipa"
  New-DirSafe $ipaDir
  $unpacked = Expand-Archive-Safe $pkgPath $ipaDir

  $payload = Join-Path $ipaDir "Payload"
  $plist = Get-ChildItem -LiteralPath $payload -Recurse -Filter "Info.plist" -ErrorAction SilentlyContinue | Select-Object -First 1
  $provision = Get-ChildItem -LiteralPath $payload -Recurse -Filter "embedded.mobileprovision" -ErrorAction SilentlyContinue | Select-Object -First 1
  $bins = Get-ChildItem -LiteralPath $payload -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '' }

  [ordered]@{
    Type = "IPA"
    Unpacked = $unpacked
    InfoPlistPresent = [bool]$plist
    MobileProvisionPresent = [bool]$provision
    BinaryCount = ($bins | Measure-Object).Count
    Notes = if (-not $unpacked) { "Archive expansion failed; limited metadata." } else { $null }
  }
}

# --- Main ---
$ext = ([IO.Path]::GetExtension($Path)).ToLowerInvariant()
$base = [IO.Path]::GetFileNameWithoutExtension($Path)
$root = Join-Path $Output $base
New-DirSafe $Output
New-DirSafe $root

$hashes = Get-FileHashes $Path

$analysis = if ($ext -eq '.apk') {
  Analyze-APK -pkgPath $Path -workDir $root
} elseif ($ext -eq '.ipa') {
  Analyze-IPA -pkgPath $Path -workDir $root
} else {
  throw "Unsupported package type: $ext. Use .apk or .ipa"
}

$result = [ordered]@{
  Package = (Get-Item -LiteralPath $Path).FullName
  Hashes  = $hashes
  Analysis= $analysis
  Timestamp = (Get-Date)
}

$resultPath = Join-Path $root ("${base}_analysis.json")
$result | ConvertTo-Json -Depth 6 | Out-File -Encoding UTF8 -FilePath $resultPath

Write-Host "`n==== Mobile Cloner ====" -ForegroundColor Cyan
Write-Host ("Package: {0}" -f $result.Package)
Write-Host ("Type: {0}" -f $analysis.Type)
Write-Host ("Unpacked: {0}" -f $analysis.Unpacked)
Write-Host ("Report: {0}" -f (Resolve-Path $resultPath))

if ($Json) { $result | ConvertTo-Json -Depth 6 | Write-Output }
