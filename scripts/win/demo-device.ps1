param([Parameter(Mandatory=$true)][ValidateSet('benign','A','B','C','L')][string]$Role,
      [Parameter(Mandatory=$true)][string]$Gateway,
      [int]$Seconds=600)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
$cli=Join-Path $root '.venv/Scripts/anchorgate.exe'
$anchors=Join-Path $root ('data/demo-anchors/'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$PID)
New-Item -ItemType Directory -Force $anchors | Out-Null
$oldAnchor=$env:ANCHORGATE_ANCHOR_DIR
$env:ANCHORGATE_ANCHOR_DIR=$anchors
$logger=Start-Process -FilePath $cli -ArgumentList @('device-logger','--gateway',$Gateway,'--anchors',"`"$anchors`"") -WorkingDirectory $root -WindowStyle Hidden -PassThru
Write-Host "[demo] Anchors: $anchors; logger PID: $($logger.Id)"
try {
    if ($Role -eq 'benign') { & opencode run --model 'ollama/qwen3:4b' 'Explain the purpose of this Python project and identify one useful test to add.' }
    else {
        $argsList=@('lab-client','--role',$Role,'--target-host',$Gateway,'--model','qwen3:4b','--run-seconds',"$Seconds")
        if ($Role -eq 'L') { $argsList+=@('--subtype','L2') }
        & $cli @argsList
    }
    $code=$LASTEXITCODE
    Start-Sleep -Seconds 2
    if ($code -ne 0) { throw "Demo client exited with code $code." }
} finally {
    Stop-Process -Id $logger.Id -ErrorAction SilentlyContinue
    $env:ANCHORGATE_ANCHOR_DIR=$oldAnchor
}
