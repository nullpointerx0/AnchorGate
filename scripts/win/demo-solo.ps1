param([Parameter(Mandatory=$true)][string]$Subnet,
      [Parameter(Mandatory=$true)][string]$InterfaceAlias,
      [ValidateRange(3,120)][int]$Minutes=15,
      [string]$DataRoot)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. "$PSScriptRoot/demo-python.ps1"
$python=Get-VerificationPython $root
$children=@()
$started=$false
$completed=$false
$oldAnchor=$env:ANCHORGATE_ANCHOR_DIR
$oldPythonPath=$env:PYTHONPATH
$statePath=Join-Path $root 'data/demo-active/state.json'
try {
    $env:PYTHONPATH=Join-Path $root 'src'
    $env:ANCHORGATE_ANCHOR_DIR=Join-Path $root ('data/solo-anchors-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Force $env:ANCHORGATE_ANCHOR_DIR | Out-Null
    & "$PSScriptRoot/demo-start.ps1" -Subnet $Subnet -InterfaceAlias $InterfaceAlias -Solo -DataRoot $DataRoot
    $started=$true
    $state=Get-Content $statePath -Raw | ConvertFrom-Json
    @{database=$state.database;anchors=$env:ANCHORGATE_ANCHOR_DIR;ollama_version=$state.ollama_version} |
        ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $root 'data/demo-active/last-solo.json')
    $deadline=(Get-Date).AddMinutes($Minutes)
    # Use the same local OpenCode configuration as the break-glass recorder.
    $children+=Start-Process 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSScriptRoot/demo-device.ps1`"",'-Role','benign','-Gateway','127.0.0.1','-Solo') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    $children[0].WaitForExit(120000) | Out-Null
    foreach ($role in @('A','B','L')) {
        $argsList=@('-m','anchorgate.cli','lab-client','--role',$role,'--model','qwen3:4b','--run-seconds',"$([int][math]::Max(60,($deadline-(Get-Date)).TotalSeconds))")
        if ($role -eq 'L') { $argsList+=@('--subtype','L2') }
        $children+=Start-Process -FilePath $python -ArgumentList $argsList -WorkingDirectory $root -WindowStyle Hidden -PassThru
        Start-Sleep -Seconds 10
    }
    while ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
    Write-Host '[demo-solo] Duration complete. Save the database path printed by demo-start for replay.'
    $completed=$true
} finally {
    try {
        foreach ($child in $children) { if (-not $child.HasExited) { Stop-SoloProcessTree $child.Id } }
        # Allow a rotation and watcher pass before stopping capture.
        if ($started -and (Test-Path -LiteralPath $statePath)) {
            if ($completed) { Start-Sleep -Seconds 70 }
            & "$PSScriptRoot/demo-stop.ps1"
        }
    } finally {
        $env:ANCHORGATE_ANCHOR_DIR=$oldAnchor
        $env:PYTHONPATH=$oldPythonPath
    }
}
