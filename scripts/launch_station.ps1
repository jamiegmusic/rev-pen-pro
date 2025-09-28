# Pentest Station Launcher
# Runs the FastAPI station for interactive agent engagement and results browsing

param(
  [Parameter(Mandatory=$false)]
  [int]$Port = 8008
)

try {
  [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
  $OutputEncoding = [Console]::OutputEncoding
} catch {}
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
$AppModule = Join-Path $ProjectRoot "station\app.py"

if (-not (Test-Path $AppModule)) {
  Write-Host "❌ Station app not found at $AppModule" -ForegroundColor Red
  exit 1
}

Write-Host "🚀 Launching Pentest Station on http://127.0.0.1:$Port" -ForegroundColor Cyan
Write-Host "📂 Root: $ProjectRoot" -ForegroundColor Gray

# Prefer uvicorn if available
try {
  $null = python -c "import uvicorn" 2>$null
  if ($LASTEXITCODE -eq 0) {
    python -m uvicorn station.app:app --host 127.0.0.1 --port $Port
  } else {
    # Fallback to uvicorn script if globally available
    uvicorn station.app:app --host 127.0.0.1 --port $Port
  }
} catch {
  Write-Host "❌ Could not start uvicorn: $($_.Exception.Message)" -ForegroundColor Red
  Write-Host "💡 Install dependencies: pip install fastapi uvicorn jinja2" -ForegroundColor Yellow
  exit 1
}
