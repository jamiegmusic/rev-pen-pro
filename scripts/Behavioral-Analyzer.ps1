<#!
.SYNOPSIS
  Behavioral Analysis: heuristic sentiment, emotion, PII indicators, and social engineering risk.

.DESCRIPTION
  Zero-dependency analysis of text input using lightweight dictionaries and regex patterns.
  Intended for ethical, authorized assessments and content reviews.

.PARAMETER InputFile
  Path to a text file to analyze.

.PARAMETER InputText
  Raw text string to analyze.

.PARAMETER Output
  Output directory (default ./reports/behavioral)

.PARAMETER Json
  Emit JSON to stdout as well as file.

.EXAMPLE
  ./scripts/Behavioral-Analyzer.ps1 -InputFile notes.txt -Json
#>
[CmdletBinding(DefaultParameterSetName='File')]
param(
  [Parameter(ParameterSetName='File', Mandatory=$true)]
  [ValidateScript({ Test-Path $_ -PathType Leaf })]
  [string]$InputFile,

  [Parameter(ParameterSetName='Text', Mandatory=$true)]
  [string]$InputText,

  [string]$Output = './reports/behavioral',
  [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$d) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }

# Dictionaries (compact)
$positive = @('good','great','excellent','positive','success','win','happy','confident','secure','safe')
$negative = @('bad','poor','terrible','negative','fail','loss','angry','afraid','fear','risk')
$emotions = @{
  joy=@('joy','delight','pleased','glad','happy');
  anger=@('anger','angry','mad','furious');
  fear=@('fear','afraid','scared','terrified');
  sadness=@('sad','unhappy','sorrow','depressed');
  trust=@('trust','reliable','faith','confidence');
  disgust=@('disgust','gross','nasty');
  surprise=@('surprise','astonished','amazed');
  anticipation=@('anticipate','expect','await')
}
$se_tactics = @{
  urgency=@('urgent','immediately','now','asap','deadline');
  authority=@('CEO','manager','CFO','admin','security team','IT');
  scarcity=@('limited','only','last chance','expire','short supply');
  reciprocity=@('favor','owe','gift','free');
  social_proof=@('everyone','team','all','colleagues','peers')
}

$pii_patterns = @(
  '(?i)\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b',
  '(?i)\b\+?\d[\d\s\-()]{7,}\b'
)

function Score-Words([string]$text, [string[]]$words) {
  $count = 0
  foreach ($w in $words) { $count += ([regex]::Matches($text, "(?i)\b$([regex]::Escape($w))\b").Count) }
  $count
}

function Analyze-Text([string]$text) {
  $len = $text.Length
  $pos = Score-Words $text $positive
  $neg = Score-Words $text $negative
  $sent = if ($pos + $neg -gt 0) { [math]::Round(($pos - $neg) / [double]($pos + $neg), 3) } else { 0 }

  $emo = @{}
  foreach ($k in $emotions.Keys) { $emo[$k] = Score-Words $text $emotions[$k] }

  $tactics = @{}
  foreach ($k in $se_tactics.Keys) { $tactics[$k] = Score-Words $text $se_tactics[$k] }

  $pii = @()
  foreach ($p in $pii_patterns) { $m = [regex]::Matches($text, $p); if ($m.Count -gt 0) { $pii += ($m.Value | Select-Object -Unique) } }

  # simple risk score (bounded 0..100)
  $risk = [math]::Min(100, ($tactics.urgency + $tactics.authority + $tactics.scarcity) * 10 + ($pii.Count * 10) + ([math]::Max(0, -$sent) * 20))

  return [ordered]@{
    Length=$len; PositiveHits=$pos; NegativeHits=$neg; Sentiment=$sent; Emotions=$emo; Tactics=$tactics; PII=$pii; RiskScore=$risk
  }
}

$text = if ($PSCmdlet.ParameterSetName -eq 'Text') { $InputText } else { Get-Content -LiteralPath $InputFile -Raw }

$result = [ordered]@{
  Timestamp = (Get-Date)
  Source = if ($PSCmdlet.ParameterSetName -eq 'Text') { 'Inline' } else { (Resolve-Path $InputFile).Path }
  Analysis = Analyze-Text $text
}

New-DirSafe $Output
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$out = Join-Path $Output ("behavioral_$ts.json")
$result | ConvertTo-Json -Depth 8 | Out-File -Encoding UTF8 -FilePath $out

Write-Host "`n==== Behavioral Analyzer ====" -ForegroundColor Cyan
Write-Host ("Risk Score: {0}/100" -f $result.Analysis.RiskScore)
Write-Host ("PII Matches: {0}" -f ($result.Analysis.PII.Count))
Write-Host ("Report: {0}" -f (Resolve-Path $out))

if ($Json) { $result | ConvertTo-Json -Depth 8 | Write-Output }
