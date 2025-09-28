<#!
.SYNOPSIS
  Game Engine Reverse Toolkit: Unity/Unreal detection and asset inventory.

.DESCRIPTION
  Detects common Unity and Unreal project/game layouts and produces a JSON inventory
  of key asset containers. No specialized extraction tools are required; this is a
  structural enumerator to guide deeper analysis.

.PARAMETER Path
  Root path of the game/application (folder).

.PARAMETER Output
  Output directory (default ./reports/game_reverse)

.PARAMETER Json
  Emit JSON to stdout.

.EXAMPLE
  ./scripts/GameEngine-Reverse-Toolkit.ps1 -Path C:\Games\MyGame
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [ValidateScript({ Test-Path $_ -PathType Container })]
  [string]$Path,
  [string]$Output = './reports/game_reverse',
  [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$d) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }

function Detect-Unity([string]$root) {
  $unityPlayer = Get-ChildItem -LiteralPath $root -Filter 'UnityPlayer.dll' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
  $dataDirs = Get-ChildItem -LiteralPath $root -Directory -Filter '*_Data' -ErrorAction SilentlyContinue
  $assets = @()
  foreach ($d in $dataDirs) {
    $assets += Get-ChildItem -LiteralPath $d.FullName -Recurse -Include *.assets,*.resS,*.unity3d -File -ErrorAction SilentlyContinue | ForEach-Object {
      [ordered]@{ Path=$_.FullName; Size=$_.Length }
    }
  }
  $managed = @()
  foreach ($d in $dataDirs) {
    $managedDir = Join-Path $d.FullName 'Managed'
    if (Test-Path -LiteralPath $managedDir) {
      $managed += Get-ChildItem -LiteralPath $managedDir -Filter *.dll -File -ErrorAction SilentlyContinue | ForEach-Object {
        [ordered]@{ Name=$_.Name; Size=$_.Length }
      }
    }
  }
  if ($unityPlayer -or $assets.Count -gt 0) {
    return [ordered]@{ Engine='Unity'; UnityPlayer=[bool]$unityPlayer; DataDirs=($dataDirs | Select-Object -ExpandProperty FullName); Assets=$assets; ManagedAssemblies=$managed }
  }
  $null
}

function Detect-Unreal([string]$root) {
  $paks = Get-ChildItem -LiteralPath $root -Recurse -Include *.pak -File -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{ Path=$_.FullName; Size=$_.Length }
  }
  $ue4 = Get-ChildItem -LiteralPath $root -Recurse -Filter 'UE4Editor.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($paks.Count -gt 0 -or $ue4) {
    return [ordered]@{ Engine='Unreal'; PakFiles=$paks; UE4EditorPresent=[bool]$ue4 }
  }
  $null
}

New-DirSafe $Output
$unity = Detect-Unity $Path
$unreal = Detect-Unreal $Path

$result = [ordered]@{
  TargetRoot = (Resolve-Path $Path).Path
  Unity = $unity
  Unreal = $unreal
  Timestamp = (Get-Date)
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$out = Join-Path $Output ("game_reverse_$ts.json")
$result | ConvertTo-Json -Depth 6 | Out-File -Encoding UTF8 -FilePath $out

Write-Host "`n==== Game Engine Reverse Toolkit ====" -ForegroundColor Cyan
Write-Host ("Root: {0}" -f $result.TargetRoot)
if ($unity) { Write-Host ("Detected: Unity | DataDirs: {0} | Assets: {1}" -f ($unity.DataDirs.Count), ($unity.Assets.Count)) }
if ($unreal) { Write-Host ("Detected: Unreal | Pak files: {0}" -f ($unreal.PakFiles.Count)) }
if (-not $unity -and -not $unreal) { Write-Host "No Unity/Unreal signatures found." }
Write-Host ("Report: {0}" -f (Resolve-Path $out))

if ($Json) { $result | ConvertTo-Json -Depth 6 | Write-Output }
