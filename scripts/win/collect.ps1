param([int]$Minutes = 30, [switch]$NoAgent, [switch]$NoRedteam, [switch]$Overnight, [string]$RoleWeights, [Nullable[int]]$RedteamMinutesPerHour)
$ErrorActionPreference = 'Stop'
if ($Minutes -le 0) { throw 'Minutes must be positive.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
. (Join-Path $PSScriptRoot 'supervision.ps1')
$redteamSettings = Resolve-CollectionRedteam ([bool]$Overnight) $RedteamMinutesPerHour $RoleWeights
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
$started = Get-Date
$components = [ordered]@{}
$eventLog = Join-Path $control 'supervisor.jsonl'
$redteamBudget = [string]$redteamSettings.minutes
$capture = Join-Path $root 'scripts/win/capture.ps1'
Add-Component 'capture' 'powershell.exe' @('-NoProfile', '-File', "`"$capture`"", '-NetworkInterface', 'Wi-Fi', '-LoopbackInterface', '"Adapter for loopback traffic capture"', '-StopFile', "`"$stopCapture`"")
Add-Component 'proclog' $cli @('proclog', '--out', 'data/proclog', '--interval', '0.25')
Add-Component 'sink' $cli @('sink', '--port', '18080')
if (-not $NoRedteam) {
    $redteamArgs = @('redteam', '--minutes-per-hour', $redteamBudget, '--max-parallel', '2', '--runs-log', 'data/runs.jsonl', '--stop-file', "`"$stopWorkers`"")
    if ($redteamSettings.weights) { $redteamArgs += @('--role-weights', $redteamSettings.weights) }
    Add-Component 'redteam' $cli $redteamArgs
}
if (-not $NoAgent) { Add-Component 'agent' $cli @('agent-runner', '--tool', 'opencode', '--model', 'ollama/qwen3:8b', '--tasks', 'tasks/agent_tasks.txt', '--workdir', 'data/agentwork', '--runs-log', 'data/runs.jsonl', '--stop-file', "`"$stopWorkers`"") }
try {
    Start-Component 'capture' $false
    Start-Sleep -Seconds 3
    Record-Exit 'capture' $false
    if ($null -eq $components.capture.process) { throw "Capture stopped early; inspect $($components.capture.stderr)" }
    foreach ($name in $components.Keys) { if ($name -ne 'capture') { Start-Component $name $false } }
    Write-Host "[collect] running for $Minutes minutes; logs: $control. Press Ctrl+C to stop."
    $end = (Get-Date).AddMinutes($Minutes)
    while ((Get-Date) -lt $end) {
        Start-Sleep -Seconds 1
        foreach ($name in $components.Keys) {
            $state = $components[$name]
            Record-Exit $name $false
            if ($name -eq 'capture' -and $null -eq $state.process) { throw "Capture stopped early; inspect $($state.stderr)" }
            if ($name -eq 'capture' -or $null -ne $state.process -or -not $state.pending_reason -or (Get-Date) -lt $state.next_restart) { continue }
            if (Test-ComponentRestartAllowed $name $state.restarts) { Start-Component $name $true }
            elseif (-not $state.exhausted) {
                $state.exhausted = $true
                Write-SupervisorEvent $name 'restart-limit' $state.pending_reason $state.restarts
            }
        }
    }
} finally {
    New-Item -ItemType File -Force -Path $stopWorkers | Out-Null
    Stop-Component 'agent' 20
    Stop-Component 'redteam' 20
    foreach ($name in @('proclog', 'sink')) {
        if ($components.Contains($name) -and $null -ne $components[$name].process -and -not $components[$name].process.HasExited) { Stop-Process -Id $components[$name].process.Id -Force; $components[$name].process.WaitForExit() }
        Stop-Component $name 0
    }
    New-Item -ItemType File -Force -Path $stopCapture | Out-Null
    Stop-Component 'capture' 30
    $componentSummary = [ordered]@{}
    foreach ($name in $components.Keys) {
        $state = $components[$name]
        $componentSummary[$name] = @{ launches=$state.launches; restarts=$state.restarts; exit_codes=@($state.exit_codes); restart_events=@($state.restart_events); launch_errors=@($state.launch_errors); exhausted=$state.exhausted }
    }
    @{started=$started.ToUniversalTime().ToString('o'); ended=(Get-Date).ToUniversalTime().ToString('o'); minutes=$Minutes; no_agent=[bool]$NoAgent; no_redteam=[bool]$NoRedteam; overnight=[bool]$Overnight; redteam_minutes_per_hour=[int]$redteamBudget; redteam_role_weights=$(if ($redteamSettings.weights) { $redteamSettings.weights } else { 'shuffled-round-robin' }); components=$componentSummary; logs=$control} | ConvertTo-Json -Depth 8 | Set-Content -Encoding utf8 (Join-Path $control 'summary.json')
    Write-Host "[collect] summary: $control/summary.json"
}
