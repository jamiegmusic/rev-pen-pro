<#!
.SYNOPSIS
  Dynamic Runtime Analyzer with optional Frida integration for real-time API hooking.

.DESCRIPTION
  Attaches to a running process (by PID or name) or spawns a target and injects a Frida script
  to monitor suspicious behaviors:
  - File System: CreateFileW
  - Registry: RegSetValueExW
  - HTTP/WinINet: InternetConnectW, HttpOpenRequestW, HttpSendRequestW
  - Sockets: connect, send, recv (ws2_32)

  If Frida is not installed, the script prints guidance.

.PARAMETER PID
  Attach to an existing process ID.

.PARAMETER ProcessName
  Attach to the first matching process by name (e.g., notepad, chrome).

.PARAMETER Spawn
  Path to an executable to spawn under instrumentation.

.PARAMETER Output
  Output directory for logs (default ./reports/runtime_analysis)

.PARAMETER PrintHook
  Also print the generated hook script path for manual use.

.EXAMPLE
  ./scripts/Dynamic-Runtime-Analyzer.ps1 -ProcessName notepad

.EXAMPLE
  ./scripts/Dynamic-Runtime-Analyzer.ps1 -Spawn C:\Path\app.exe
#>
[CmdletBinding(DefaultParameterSetName='ByName')]
param(
  [Parameter(ParameterSetName='ByPid')]
  [int]$PID,

  [Parameter(ParameterSetName='ByName')]
  [string]$ProcessName,

  [Parameter(ParameterSetName='Spawn')]
  [string]$Spawn,

  [string]$Output = './reports/runtime_analysis',
  [switch]$PrintHook
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function New-DirSafe([string]$d) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Force -Path $d | Out-Null } }

function Require-Frida() {
  $frida = Get-Command frida -ErrorAction SilentlyContinue
  if (-not $frida) {
    Write-Warning 'Frida CLI not found. Install: pip install frida-tools (or use prebuilt frida.exe)'
    Write-Host 'Usage after install:'
    Write-Host '  frida -p <pid> -l hook.js --no-pause' -ForegroundColor Yellow
    return $false
  }
  return $true
}

New-DirSafe $Output
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'
$hookPath = Join-Path $Output "frida_hooks_$ts.js"

$hook = @'
// Frida hook script: filesystem, registry, HTTP, sockets
(function() {
  function safeReadUtf16(p) { try { return p ? Memory.readUtf16String(p) : ''; } catch(e) { return '' } }
  function log(msg, obj) {
    try { console.log('[RUNTIME] ' + msg + (obj ? (' ' + JSON.stringify(obj)) : '')); } catch(e) { console.log('[RUNTIME] ' + msg); }
  }

  function hook(module, name, onEnterCb) {
    try {
      var ptr = Module.findExportByName(module, name);
      if (!ptr) return;
      Interceptor.attach(ptr, { onEnter: onEnterCb });
      log('Hooked ' + module + '!' + name);
    } catch(e) { log('Hook failed ' + module + '!' + name + ': ' + e); }
  }

  // File system
  hook('kernel32.dll', 'CreateFileW', function(args) {
    var path = safeReadUtf16(args[0]);
    log('CreateFileW', { path: path });
  });

  // Registry
  hook('advapi32.dll', 'RegSetValueExW', function(args) {
    var name = safeReadUtf16(args[1]);
    var cbData = args[5].toInt32();
    log('RegSetValueExW', { valueName: name, size: cbData });
  });

  // WinINet
  hook('wininet.dll', 'InternetConnectW', function(args) {
    var server = safeReadUtf16(args[1]);
    var port = args[2].toInt32();
    log('InternetConnectW', { server: server, port: port });
  });
  hook('wininet.dll', 'HttpOpenRequestW', function(args) {
    var verb = safeReadUtf16(args[1]);
    var object = safeReadUtf16(args[2]);
    log('HttpOpenRequestW', { verb: verb, object: object });
  });
  hook('wininet.dll', 'HttpSendRequestW', function(args) {
    log('HttpSendRequestW', {});
  });

  // Sockets
  hook('ws2_32.dll', 'connect', function(args) {
    log('connect', {});
  });
  hook('ws2_32.dll', 'send', function(args) {
    var len = args[2].toInt32();
    log('send', { length: len });
  });
  hook('ws2_32.dll', 'recv', function(args) {
    var len = args[2].toInt32();
    log('recv', { length: len });
  });
})();
'@

$hook | Out-File -Encoding UTF8 -FilePath $hookPath

if ($PrintHook) {
  Write-Host ("Hook script: {0}" -f (Resolve-Path $hookPath))
}

$fridaPresent = Require-Frida
if (-not $fridaPresent) {
  Write-Host "Generated hook script at: $(Resolve-Path $hookPath)" -ForegroundColor Cyan
  return
}

# Build command
if ($PSCmdlet.ParameterSetName -eq 'ByPid') {
  if (-not $PID) { throw 'Provide -PID' }
  $cmd = "frida -p $PID -l `"$hookPath`" --no-pause"
} elseif ($PSCmdlet.ParameterSetName -eq 'Spawn') {
  if (-not $Spawn) { throw 'Provide -Spawn <exe>' }
  $cmd = "frida -f `"$Spawn`" -l `"$hookPath`" --resume"
} else {
  if (-not $ProcessName) { throw 'Provide -ProcessName' }
  $p = Get-Process -Name $ProcessName -ErrorAction Stop | Select-Object -First 1
  $cmd = "frida -p $($p.Id) -l `"$hookPath`" --no-pause"
}

Write-Host "Launching Frida: $cmd" -ForegroundColor Cyan
Write-Host "(You can copy/paste this command if auto-launch is blocked.)"
try {
  & cmd.exe /c $cmd
} catch {
  Write-Warning "Failed to launch frida automatically. Use the printed command manually."
  Write-Host ("Hook script: {0}" -f (Resolve-Path $hookPath))
}
