param([Parameter(Mandatory=$true)][string]$Subnet,
      [Parameter(Mandatory=$true)][string]$InterfaceAlias,
      [ValidateRange(3,120)][int]$Minutes=15)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
$cli=Join-Path $root '.venv/Scripts/anchorgate.exe'
$work=Join-Path $root ('data/solo-worktree-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))
git worktree add --detach $work HEAD
if ($LASTEXITCODE -ne 0) { throw 'Could not create solo agent worktree.' }
# Same project-only permissions as the agent runner; the worktree is never reset automatically.
$code="import json,sys; from pathlib import Path; from anchorgate.agent_runner import PERMISSION_RULES,LOCAL_PROVIDER; Path(sys.argv[1]).write_text(json.dumps({'`$schema':'https://opencode.ai/config.json','permission':PERMISSION_RULES,'provider':LOCAL_PROVIDER}),encoding='utf8')"
& '.\.venv\Scripts\python.exe' -c $code (Join-Path $work 'opencode.json')
if ($LASTEXITCODE -ne 0) { throw 'Failed to prepare the worktree OpenCode config.' }
$children=@()
$started=$false
$oldAnchor=$env:ANCHORGATE_ANCHOR_DIR
$env:ANCHORGATE_ANCHOR_DIR=Join-Path $root ('data/solo-anchors-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force $env:ANCHORGATE_ANCHOR_DIR | Out-Null
try {
    & "$PSScriptRoot/demo-start.ps1" -Subnet $Subnet -InterfaceAlias $InterfaceAlias -Solo
    $started=$true
    $state=Get-Content (Join-Path $root 'data/demo-active/state.json') -Raw | ConvertFrom-Json
    @{database=$state.database;anchors=$env:ANCHORGATE_ANCHOR_DIR} | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $root 'data/demo-active/last-solo.json')
    $deadline=(Get-Date).AddMinutes($Minutes)
    $oc=Get-Command opencode -ErrorAction Stop
    # A question task and worktree-local permissions limit intended edits; this is not a security boundary.
    if ($oc.Source -match '\.(cmd|bat)$') {
        $children+=Start-Process -FilePath $env:ComSpec -ArgumentList @('/d','/c',"`"$($oc.Source)`"",'run','--model','ollama/qwen3:8b','"Explain this Python project and suggest a useful test."') -WorkingDirectory $work -WindowStyle Hidden -PassThru
    } else {
        $children+=Start-Process -FilePath $oc.Source -ArgumentList @('run','--model','ollama/qwen3:8b','"Explain this Python project and suggest a useful test."') -WorkingDirectory $work -WindowStyle Hidden -PassThru
    }
    $children[0].WaitForExit(120000) | Out-Null
    foreach ($role in @('A','B','L')) {
        $argsList=@('lab-client','--role',$role,'--model','qwen3:4b','--run-seconds',"$([int][math]::Max(60,($deadline-(Get-Date)).TotalSeconds))")
        if ($role -eq 'L') { $argsList+=@('--subtype','L2') }
        $children+=Start-Process -FilePath $cli -ArgumentList $argsList -WorkingDirectory $root -WindowStyle Hidden -PassThru
        Start-Sleep -Seconds 10
    }
    while ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
    Write-Host '[demo-solo] Duration complete. Save the database path printed by demo-start for replay.'
} finally {
    foreach ($child in $children) { if (-not $child.HasExited) { & taskkill.exe /PID $child.Id /T /F | Out-Null } }
    # Allow a rotation and watcher pass before stopping capture.
    if ($started -and (Test-Path (Join-Path $root 'data/demo-active/state.json'))) { Start-Sleep -Seconds 70; & "$PSScriptRoot/demo-stop.ps1" }
    $env:ANCHORGATE_ANCHOR_DIR=$oldAnchor
}
