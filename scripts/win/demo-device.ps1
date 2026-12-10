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
$python=Join-Path $root '.venv/Scripts/python.exe'
& $python -c 'import sys; from anchorgate.lab.clients import validate_demo_target; validate_demo_target(sys.argv[1])' $Gateway
if ($LASTEXITCODE -ne 0) { throw 'Gateway must be a private directly connected IPv4 address.' }
$oldFlags=@{}; foreach ($flag in @('OPENCODE_DISABLE_AUTOUPDATE','OPENCODE_DISABLE_MODELS_FETCH','OPENCODE_DISABLE_LSP_DOWNLOAD')) { $oldFlags[$flag]=[Environment]::GetEnvironmentVariable($flag,'Process'); [Environment]::SetEnvironmentVariable($flag,'true','Process') }
$logger=Start-Process -FilePath $cli -ArgumentList @('device-logger','--gateway',$Gateway,'--anchors',"`"$anchors`"") -WorkingDirectory $root -WindowStyle Hidden -PassThru
Write-Host "[demo] Anchors: $anchors; logger PID: $($logger.Id)"
try {
    if ($Role -eq 'benign') {
        $work=Join-Path $root ('data/demo-benign-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+$PID)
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
        & $cli @argsList
    }
    $code=$LASTEXITCODE
    Start-Sleep -Seconds 2
    if ($code -ne 0) { throw "Demo client exited with code $code." }
} finally {
    Stop-Process -Id $logger.Id -ErrorAction SilentlyContinue
    $env:ANCHORGATE_ANCHOR_DIR=$oldAnchor
    foreach ($flag in $oldFlags.Keys) { [Environment]::SetEnvironmentVariable($flag,$oldFlags[$flag],'Process') }
}
