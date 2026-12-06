param([int]$Minutes = 30, [switch]$NoAgent, [switch]$NoRedteam)
$ErrorActionPreference = 'Stop'
if ($Minutes -le 0) { throw 'Minutes must be positive.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
if (-not $NoAgent) {
    $status = & git -C $root status --porcelain --untracked-files=all -- . ':(exclude).ai' ':(exclude).ai/**'
    if ($status) { throw "Agent runner requires a clean main repository. Changes:`n$($status -join "`n")" }
}
New-Item -ItemType Directory -Force data/collection | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$control = Join-Path $root "data/collection/$stamp"
New-Item -ItemType Directory -Path $control | Out-Null
$stopWorkers = Join-Path $control 'stop-workers'
$stopCapture = Join-Path $control 'stop-capture'
$cli = Join-Path $root '.venv/Scripts/anchorgate.exe'
$procs = @{}
$started = Get-Date
function Launch([string]$name, [string]$exe, [string[]]$argv) {
    $procs[$name] = Start-Process -FilePath $exe -ArgumentList $argv -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $control "$name.out.log") -RedirectStandardError (Join-Path $control "$name.err.log")
}
function StopGracefully([string]$name, [int]$seconds) {
    if ($procs.ContainsKey($name) -and -not $procs[$name].HasExited) {
        if (-not $procs[$name].WaitForExit($seconds * 1000)) { Stop-Process -Id $procs[$name].Id -Force; $procs[$name].WaitForExit() }
    }
}
try {
    $capture = Join-Path $root 'scripts/win/capture.ps1'
    Launch 'capture' 'powershell.exe' @('-NoProfile', '-File', "`"$capture`"", '-NetworkInterface', 'Wi-Fi', '-LoopbackInterface', '"Adapter for loopback traffic capture"', '-StopFile', "`"$stopCapture`"")
    Start-Sleep -Seconds 3
    if ($procs.capture.HasExited) { throw "Capture failed; inspect $control/capture.err.log" }
    Launch 'proclog' $cli @('proclog', '--out', 'data/proclog', '--interval', '0.25')
    Launch 'sink' $cli @('sink', '--port', '18080')
    if (-not $NoRedteam) { Launch 'redteam' $cli @('redteam', '--minutes-per-hour', '20', '--max-parallel', '2', '--runs-log', 'data/runs.jsonl', '--stop-file', "`"$stopWorkers`"") }
    if (-not $NoAgent) { Launch 'agent' $cli @('agent-runner', '--tool', 'opencode', '--model', 'ollama/qwen3:8b', '--tasks', 'tasks/agent_tasks.txt', '--workdir', 'data/agentwork', '--runs-log', 'data/runs.jsonl', '--stop-file', "`"$stopWorkers`"") }
    Write-Host "[collect] running for $Minutes minutes; logs: $control. Press Ctrl+C to stop."
    $end = (Get-Date).AddMinutes($Minutes)
    while ((Get-Date) -lt $end) {
        Start-Sleep -Seconds 1
        foreach ($name in $procs.Keys) { if ($procs[$name].HasExited) { throw "$name stopped early; inspect $control/$name.err.log" } }
    }
} finally {
    New-Item -ItemType File -Force -Path $stopWorkers | Out-Null
    StopGracefully 'agent' 20
    StopGracefully 'redteam' 20
    foreach ($name in @('proclog','sink')) { if ($procs.ContainsKey($name) -and -not $procs[$name].HasExited) { Stop-Process -Id $procs[$name].Id -Force; $procs[$name].WaitForExit() } }
    New-Item -ItemType File -Force -Path $stopCapture | Out-Null
    StopGracefully 'capture' 30
    @{ started=$started.ToUniversalTime().ToString('o'); ended=(Get-Date).ToUniversalTime().ToString('o'); minutes=$Minutes; no_agent=[bool]$NoAgent; no_redteam=[bool]$NoRedteam; logs=$control } | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $control 'summary.json')
    Write-Host "[collect] summary: $control/summary.json"
}
