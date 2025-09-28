<#!
.SYNOPSIS
  Security Analyzer Suite: zero-dependency HTTP probe for SQLi, XSS, credential exposure, and common misconfig checks.

.DESCRIPTION
  Given a base URL, performs lightweight, non-destructive checks:
  - Endpoint discovery (robots.txt, sitemap.xml, /.git/, /.env)
  - Credential exposure patterns in responses
  - Basic reflective XSS probes
  - Basic SQLi error-based detection
  - Common security headers audit
  - Login form detection (heuristic)

  Uses built-in PowerShell cmdlets (Invoke-WebRequest/Invoke-RestMethod). Produces console output and JSON.

.PARAMETER Url
  Base URL to analyze (e.g., https://example.com)

.PARAMETER Output
  Directory to write JSON/report (created if missing). Default: ./reports/security_analysis

.PARAMETER TimeoutSec
  Request timeout in seconds (default 10)

.PARAMETER Json
  Emit JSON to stdout.

.EXAMPLE
  ./scripts/Invoke-SecurityAnalyzer.ps1 -Url https://example.com -Json
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [string]$Url,
  [string]$Output = "./reports/security_analysis",
  [int]$TimeoutSec = 10,
  [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$dir) { if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null } }

function Safe-Request([string]$u) {
  try {
    return Invoke-WebRequest -UseBasicParsing -Uri $u -TimeoutSec $TimeoutSec -Method GET -MaximumRedirection 5 -Headers @{ 'User-Agent' = 'ProPentestKit/1.0' }
  } catch { return $null }
}

function Check-Headers($resp) {
  $required = @('Content-Security-Policy','X-Content-Type-Options','X-Frame-Options','Referrer-Policy','Strict-Transport-Security')
  $present = @{}
  foreach ($h in $required) { $present[$h] = [bool]$resp.Headers[$h] }
  return $present
}

function Find-Creds([string]$text) {
  $patterns = @(
    '(?i)api[_-]?key\s*[:=]\s*[A-Za-z0-9_\-]{16,}',
    '(?i)secret\s*[:=]\s*[A-Za-z0-9/+]{16,}',
    '(?i)password\s*[:=]\s*[^\s"\'']{6,}',
    '(?i)authorization:\s*Bearer\s+[A-Za-z0-9\-_.]+',
    '(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*[A-Z0-9]{16,20}'
  )
  $hits = @()
  foreach ($p in $patterns) { $m = [regex]::Matches($text, $p); if ($m.Count -gt 0) { $hits += ($m.Value | Select-Object -Unique) } }
  ($hits | Select-Object -Unique)
}

function Test-XSS([string]$base) {
  $payload = '<svg/onload=alert(1)>'
  $u = if ($base.Contains('?')) { "$base&xss=$([uri]::EscapeDataString($payload))" } else { "$base?xss=$([uri]::EscapeDataString($payload))" }
  $r = Safe-Request $u
  if ($null -eq $r) { return @{ Tested=$true; Reflected=$false; Url=$u } }
  $reflected = $r.Content -like "*$( [regex]::Escape($payload) )*"
  return @{ Tested=$true; Reflected=$reflected; Url=$u }
}

function Test-SQLi([string]$base) {
  $tests = @("'","' OR '1'='1","\" OR \"1\"=\"1")
  $results = @()
  foreach ($t in $tests) {
    $u = if ($base.Contains('?')) { "$base&sqli=$([uri]::EscapeDataString($t))" } else { "$base?sqli=$([uri]::EscapeDataString($t))" }
    $r = Safe-Request $u
    if ($r -ne $null) {
      $indic = (
        $r.Content -match '(?i)SQL syntax' -or
        $r.Content -match '(?i)ODBC' -or
        $r.Content -match '(?i)MySQL' -or
        $r.Content -match '(?i)PostgreSQL' -or
        $r.Content -match '(?i)SQLite' -or
        $r.Content -match '(?i)ORA-\d+'
      )
      $results += [ordered]@{ Payload=$t; ErrorIndicator=$indic; Url=$u }
    }
  }
  $results
}

function Discover-Endpoints([string]$root) {
  $paths = @('robots.txt','sitemap.xml','.env','.git/','/.well-known/security.txt')
  $hits = @()
  foreach ($p in $paths) {
    $u = [uri]::new([uri]$root, $p).AbsoluteUri
    $r = Safe-Request $u
    $hits += [ordered]@{ Path=$p; Url=$u; Status=($(if ($r -ne $null) { $r.StatusCode } else { $null })); Size=($(if ($r -ne $null) { $r.RawContentLength } else { $null })) }
  }
  $hits
}

function Detect-LoginForms($content) {
  $hasForm = $content -match '<form' -and ($content -match '(?i)password' -or $content -match 'type="password"')
  return @{ LoginFormDetected = [bool]$hasForm }
}

# --- Main ---
New-DirSafe $Output

$root = $Url.TrimEnd('/') + '/'
$home = Safe-Request $root
if ($null -eq $home) { throw "Failed to fetch $root" }

$headers = Check-Headers $home
$creds   = Find-Creds $home.Content
$disc    = Discover-Endpoints $root
$xss     = Test-XSS $root
$sqli    = Test-SQLi $root
$login   = Detect-LoginForms $home.Content

$result = [ordered]@{
  Target = $root
  Timestamp = (Get-Date)
  StatusCode = $home.StatusCode
  HeadersPresent = $headers
  CredentialIndicators = $creds
  EndpointDiscovery = $disc
  XSS = $xss
  SQLi = $sqli
  Login = $login
}

$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$fname = "security_analysis_$ts.json"
$path = Join-Path $Output $fname
$result | ConvertTo-Json -Depth 6 | Out-File -Encoding UTF8 -FilePath $path

Write-Host "`n==== Security Analyzer Suite ====" -ForegroundColor Cyan
Write-Host "Target: $root"
Write-Host ("Status: {0}" -f $result.StatusCode)
Write-Host ("Security headers present: {0}" -f (($headers.GetEnumerator() | Where-Object { $_.Value } | ForEach-Object { $_.Key }) -join ', '))
if ($creds.Count -gt 0) { Write-Host ("Credential indicators: {0}" -f ($creds -join '; ')) -ForegroundColor Yellow } else { Write-Host "Credential indicators: none" }
Write-Host ("XSS reflected: {0}" -f $xss.Reflected)
$errHits = @($sqli | Where-Object { $_.ErrorIndicator }).Count
Write-Host ("SQLi error indicators: {0}/{1}" -f $errHits, ($sqli.Count))
Write-Host ("Endpoints touched: {0}" -f ($disc | Where-Object { $_.Status -ne $null }).Count)
Write-Host ("Report: {0}" -f (Resolve-Path $path))

if ($Json) { $result | ConvertTo-Json -Depth 6 | Write-Output }
