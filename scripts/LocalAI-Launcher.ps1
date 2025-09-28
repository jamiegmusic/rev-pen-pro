<#!
.SYNOPSIS
  LocalAI Launcher: checks environment and runs LocalAI with recommended flags.

.DESCRIPTION
  Verifies presence of LocalAI binary and model directory, inspects GPU vendor, and
  starts LocalAI on a given host/port. Prints example curl tests and client config hints.

.PARAMETER BinaryPath
  Path to LocalAI executable (localai.exe or localai).

.PARAMETER ModelDir
  Path to model directory containing GGUF or compatible models.

.PARAMETER Host
  Bind host (default 127.0.0.1)

.PARAMETER Port
  Bind port (default 8080)

.PARAMETER ExtraArgs
  Additional arguments passed to LocalAI.

.EXAMPLE
  ./scripts/LocalAI-Launcher.ps1 -BinaryPath C:\tools\localai.exe -ModelDir C:\models
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [ValidateScript({ Test-Path $_ -PathType Leaf })]
  [string]$BinaryPath,

  [Parameter(Mandatory=$true)]
  [ValidateScript({ Test-Path $_ -PathType Container })]
  [string]$ModelDir,

  [string]$Host = '127.0.0.1',
  [int]$Port = 8080,
  [string]$ExtraArgs = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Detect-GPUVendor() {
  try {
    $gpus = Get-CimInstance Win32_VideoController | Select-Object -ExpandProperty Name
    if (-not $gpus) { return 'CPU' }
    $name = ($gpus -join ' | ')
    if ($name -match 'NVIDIA') { return 'NVIDIA' }
    if ($name -match 'AMD|Radeon') { return 'AMD' }
    if ($name -match 'Intel') { return 'Intel' }
    return 'Unknown'
  } catch { return 'Unknown' }
}

$gpu = Detect-GPUVendor
Write-Host ("GPU vendor: {0}" -f $gpu) -ForegroundColor Cyan
Write-Host ("Binary: {0}" -f (Resolve-Path $BinaryPath))
Write-Host ("Models: {0}" -f (Resolve-Path $ModelDir))

# Suggest flags (informational)
$gpuHint = switch ($gpu) {
  'NVIDIA' { 'Consider CUDA builds or set CUDA_VISIBLE_DEVICES as needed.' }
  'AMD'    { 'Consider ROCm builds; set HSA_OVERRIDE_GFX_VERSION / HIP_VISIBLE_DEVICES if applicable.' }
  'Intel'  { 'Consider oneAPI / OpenVINO builds.' }
  default  { 'CPU-only execution likely.' }
}
Write-Host ("Hint: {0}" -f $gpuHint) -ForegroundColor Yellow

# Launch
$cmd = '"{0}" -host {1} -port {2} -models-path "{3}" {4}' -f $BinaryPath, $Host, $Port, $ModelDir, $ExtraArgs
Write-Host ("Starting LocalAI: {0}" -f $cmd) -ForegroundColor Green

try {
  Start-Process -FilePath $BinaryPath -ArgumentList @('-host', $Host, '-port', $Port.ToString(), '-models-path', $ModelDir) -WindowStyle Normal
  Write-Host "LocalAI started (check process list)." -ForegroundColor Green
  Write-Host "Test endpoints:" -ForegroundColor Cyan
  Write-Host ("  curl http://{0}:{1}/v1/models" -f $Host, $Port)
} catch {
  Write-Warning "Failed to start LocalAI automatically. You can run the printed command manually."
  Write-Host $cmd
}
