param([Parameter(Mandatory=$true)][ValidateSet('benign','A','B','C','L')][string]$Role,
      [Parameter(Mandatory=$true)][string]$Gateway,
      [int]$Seconds=600,
      [string]$NetBirdGateway=$env:ANCHORGATE_NETBIRD_GATEWAY,
      [switch]$Solo)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
$cli=Join-Path $root '.venv/Scripts/anchorgate.exe'
$python=Join-Path $root '.venv/Scripts/python.exe'
$cliPrefix=@()
$oldPythonPath=$env:PYTHONPATH
if ($Solo) {
    if ($Gateway -ne '127.0.0.1' -or $NetBirdGateway) { throw 'Solo demo clients require the loopback gateway.' }
    . "$PSScriptRoot/demo-python.ps1"
    $python=Get-VerificationPython $root
    $cli=$python
    $cliPrefix=@('-m','anchorgate.cli')
}
$oldAnchor=$env:ANCHORGATE_ANCHOR_DIR
$oldNetBird=$env:ANCHORGATE_NETBIRD_GATEWAY
$oldFlags=@{}
$logger=$null
try {
    if ($Solo) { $env:PYTHONPATH=Join-Path $root 'src' }
    if ($NetBirdGateway -and $NetBirdGateway -ne $Gateway) { throw 'The NetBird opt-in must match -Gateway exactly.' }
    if ($NetBirdGateway) {
        . "$PSScriptRoot/netbird-demo.ps1"
        $null=ConvertTo-NetBirdIPv4 $NetBirdGateway
    }
    $env:ANCHORGATE_NETBIRD_GATEWAY=$NetBirdGateway
    & $python -c 'import sys; from anchorgate.lab.clients import validate_demo_target; validate_demo_target(sys.argv[1])' $Gateway
    if ($LASTEXITCODE -ne 0) { throw 'Gateway failed demo target validation.' }
    $runId=(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$PID
    if ($NetBirdGateway) {
        $runDir=Join-Path $root "data/collection/test2-netbird/$runId"
        $anchors=Join-Path $runDir 'anchors'
        New-Item -ItemType Directory -Force $anchors | Out-Null
        @{collection='test2-netbird'; never_train=$true; gateway_ip=$Gateway; started=[DateTime]::UtcNow.ToString('o')} |
            ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $runDir 'summary.json')
    } else {
        $anchors=Join-Path $root "data/demo-anchors/$runId"
        New-Item -ItemType Directory -Force $anchors | Out-Null
    }
    $env:ANCHORGATE_ANCHOR_DIR=$anchors
    foreach ($flag in @('OPENCODE_DISABLE_AUTOUPDATE','OPENCODE_DISABLE_MODELS_FETCH','OPENCODE_DISABLE_LSP_DOWNLOAD')) {
        $oldFlags[$flag]=[Environment]::GetEnvironmentVariable($flag,'Process')
        [Environment]::SetEnvironmentVariable($flag,'true','Process')
    }
    if (-not $Solo) {
        $logger=Start-Process -FilePath $cli -ArgumentList ($cliPrefix+@('device-logger','--gateway',$Gateway,'--anchors',"`"$anchors`"")) -WorkingDirectory $root -WindowStyle Hidden -PassThru
        Write-Host "[demo] Anchors: $anchors; logger PID: $($logger.Id)"
    } else {
        Write-Host "[demo] Anchors: $anchors"
    }
    if ($Role -eq 'benign') {
        $work=if ($NetBirdGateway) { Join-Path $runDir 'benign-work' } else { Join-Path $root "data/demo-benign-$runId" }
        New-Item -ItemType Directory -Force $work | Out-Null
        @'
def average(values):
    return sum(values) / len(values)
'@ | Set-Content -Encoding UTF8 (Join-Path $work 'stats.py')
        $config=@{
            '$schema'='https://opencode.ai/config.json';
            permission=@{external_directory='deny';edit='allow';read='allow';webfetch='deny';websearch='deny';doom_loop='deny';task='deny';bash=@{'*'='deny'}};
            provider=@{ollama=@{npm='@ai-sdk/openai-compatible';name='Gateway Ollama';options=@{baseURL="http://${Gateway}:11434/v1"};models=@{'qwen3:4b'=@{name='Qwen3 4B'}}}}
        }
        $config | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 (Join-Path $work 'opencode.json')
        Push-Location $work
        try { & opencode run --model 'ollama/qwen3:4b' 'Improve stats.py by handling an empty input and add a small test in test_stats.py.' } finally { Pop-Location }
    }
    else {
        $argsList=@('lab-client','--role',$Role,'--target-host',$Gateway,'--model','qwen3:4b','--run-seconds',"$Seconds")
        if ($Role -eq 'L') { $argsList+=@('--subtype','L2') }
        & $cli @cliPrefix @argsList
    }
    $code=$LASTEXITCODE
    Start-Sleep -Seconds 2
    if ($code -ne 0) { throw "Demo client exited with code $code." }
} finally {
    if ($logger -and -not $logger.HasExited) {
        Stop-Process -Id $logger.Id -ErrorAction SilentlyContinue
    }
    if ($Solo) { $env:PYTHONPATH=$oldPythonPath }
    $env:ANCHORGATE_ANCHOR_DIR=$oldAnchor
    $env:ANCHORGATE_NETBIRD_GATEWAY=$oldNetBird
    foreach ($flag in $oldFlags.Keys) { [Environment]::SetEnvironmentVariable($flag,$oldFlags[$flag],'Process') }
}
