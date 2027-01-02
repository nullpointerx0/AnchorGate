[CmdletBinding(DefaultParameterSetName='Subnet')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='Subnet')][string]$Subnet,
    [Parameter(Mandatory=$true,ParameterSetName='NetBird')][string]$PeerIP,
    [Parameter(Mandatory=$true,ParameterSetName='Subnet')]
    [Parameter(ParameterSetName='NetBird')][string]$InterfaceAlias,
    [Parameter(ParameterSetName='Subnet')][string]$UplinkInterface,
    [Parameter(ParameterSetName='Subnet')][switch]$Solo,
    [Parameter(ParameterSetName='Subnet')][string]$DataRoot,
    [Parameter(ParameterSetName='NetBird')][ValidatePattern('^[0-9]{8}-[0-9]{6}-[a-f0-9]{8}$')][string]$Test2RunId,
    [switch]$NoBrowser,
    [string]$Python=(Join-Path $PSScriptRoot '../../.venv/Scripts/python.exe')
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. "$PSScriptRoot/ollama-demo.ps1"
if ($DataRoot -and -not $Solo) { throw '-DataRoot requires -Solo.' }
if ($DataRoot) { $DataRoot=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DataRoot) }
Set-Location $root
$cli=Join-Path $root '.venv/Scripts/anchorgate.exe'
$cliPrefix=@()
$defaultSoloModelFileName='stage-i-hosted-candidate.joblib'
if ($Solo) {
    . "$PSScriptRoot/demo-python.ps1"
    if (-not $DataRoot) { $DataRoot=Join-Path $root 'data' }
    $soloModel=if ($env:ANCHORGATE_DEMO_MODEL) {
        $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($env:ANCHORGATE_DEMO_MODEL)
    } else { Join-Path $DataRoot "models/$defaultSoloModelFileName" }
    if (-not (Test-Path -LiteralPath $soloModel -PathType Leaf)) {
        throw "Model bundle not found at $soloModel. Check ANCHORGATE_DEMO_MODEL or -DataRoot."
    }
    $cli=Get-VerificationPython $root
    $cliPrefix=@('-m','anchorgate.cli')
    Write-Host "[demo] Model file: $soloModel"
}
$netbirdMode=$PSCmdlet.ParameterSetName -eq 'NetBird'
if ($netbirdMode) {
    . "$PSScriptRoot/netbird-demo.ps1"
    . "$PSScriptRoot/netbird-firewall.ps1"
    $netbird=Find-NetBirdDemoAdapter $PeerIP $InterfaceAlias
    Assert-NetBirdFirewall $netbird
    $ip=$netbird.Address
    $InterfaceAlias=$netbird.Name
    $cli=(Resolve-Path -LiteralPath $Python).Path
} else {
    $adapter=Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
    if ($adapter.Status -ne 'Up') { throw "Interface $InterfaceAlias is not connected." }
    $ip=Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $ip) { throw 'The chosen interface has no IPv4 address.' }
    if (-not $Solo) {
        Write-Host "[demo] Admin firewall command (run separately in elevated PowerShell):"
        Write-Host ".\scripts\win\demo-firewall-on.ps1 -Subnet `"$Subnet`" -InterfaceAlias `"$InterfaceAlias`""
    }
}
$ollamaAddress=if ($netbirdMode -or $Solo) { '127.0.0.1' } else { $ip }
try { $null=Invoke-RestMethod -Uri "http://${ollamaAddress}:11434/api/tags" -TimeoutSec 5 -Proxy $null } catch {
    if (-not $Solo -and (Test-OllamaLoopbackOnly @(Get-OllamaListenAddresses))) {
        throw 'FAIL: Ollama listens only on loopback. Use .\scripts\win\ollama-hold.ps1 on -Lan for network clients.'
    }
    throw "FAIL: Ollama is not reachable at http://${ollamaAddress}:11434. $($_.Exception.Message)"
}
if ($netbirdMode -and (Test-OllamaLoopbackOnly @(Get-OllamaListenAddresses))) {
    Write-Warning '[demo] Ollama listens only on loopback. Use .\scripts\win\ollama-hold.ps1 on -Lan for network clients.'
}
$ollamaVersion=Get-OllamaServerVersion "http://${ollamaAddress}:11434"
Write-OllamaDemoWarnings $ollamaVersion
$stateDir=Join-Path $root 'data/demo-active'
if (Test-Path (Join-Path $stateDir 'state.json')) { throw 'A demo state file already exists. Run demo-stop.ps1 before starting another demo.' }
if ($Solo -and (Get-NetTCPConnection -State Listen -LocalPort 8080,18080 -ErrorAction SilentlyContinue)) {
    throw 'Port 8080 or 18080 is already in use. Stop its listener before starting solo.'
}
try {
    Write-Host '[demo] Warming up qwen3:4b before starting capture...'
    $body=@{model='qwen3:4b';stream=$false;keep_alive='30m'} | ConvertTo-Json
    $reply=Invoke-RestMethod -Uri "http://${ollamaAddress}:11434/api/generate" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 180 -Proxy $null
    if (-not $reply.done) { throw 'Ollama did not complete the load request.' }
    $loaded=Invoke-RestMethod -Uri "http://${ollamaAddress}:11434/api/ps" -TimeoutSec 5 -Proxy $null
    if (@($loaded.models.name) -notcontains 'qwen3:4b') { throw 'Ollama does not list the model as loaded.' }
    Write-Host '[demo] qwen3:4b loaded (keep_alive 30m).'
} catch { throw "FAIL: qwen3:4b warm-up failed before startup. Check the installed model and Ollama memory. $($_.Exception.Message)" }
New-Item -ItemType Directory -Force $stateDir | Out-Null
$activeState=Join-Path $stateDir 'state.json'
$runDir=$stateDir
$pcapDir='data/pcap'
$proclogDir='data/proclog'
if ($netbirdMode) {
    $runId=if ($Test2RunId) { $Test2RunId } else { (Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8) }
    $runDir=Join-Path $root "data/collection/test2-netbird/$runId"
    if ($Test2RunId -and (Test-Path -LiteralPath $runDir)) { throw "Test 2 run directory already exists: $runDir" }
    $pcapDir=Join-Path $runDir 'pcap'
    $proclogDir=Join-Path $runDir 'proclog'
    $cliPrefix=@('-m','anchorgate.cli')
    New-Item -ItemType Directory -Force $pcapDir,$proclogDir | Out-Null
    @{
        collection='test2-netbird'; never_train=$true; run_id=$runId; peer_ip=$PeerIP
        gateway_ip=$ip; interface=$InterfaceAlias; started=[DateTime]::UtcNow.ToString('o'); ended=$null
        ollama_version=$ollamaVersion
    } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $runDir 'summary.json')
}
$stopFile=Join-Path $runDir 'capture.stop'
if (Test-Path $stopFile) { Remove-Item -LiteralPath $stopFile }
$jobs=@()
$soloProcesses=@()
function Save-Test2State {
    $state=@{ jobs=$jobs; stop_file=$stopFile; database=$db; gateway_ip=$ip; uplink=$UplinkInterface
              run_dir=$runDir; peer_ip=$PeerIP; interface=$InterfaceAlias }
    $journal=Join-Path $runDir 'startup-state.json'
    $tmp=$journal+'.tmp'
    # The run-local journal also preserves process identities if startup is interrupted.
    $state | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $tmp -Encoding UTF8
    if (Test-Path -LiteralPath $journal) { [IO.File]::Replace($tmp,$journal,[NullString]::Value) }
    else { [IO.File]::Move($tmp,$journal) }
}
function Start-DemoJob($name,$exe,$argList) {
    $job=Start-Process -FilePath $exe -ArgumentList $argList -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $runDir "$name.out.log") -RedirectStandardError (Join-Path $runDir "$name.err.log")
    if ($Solo) { $script:soloProcesses+=$job }
    # exe and args let the Test 2 supervisor relaunch exactly this component after a fault.
    $script:jobs+=@{name=$name;pid=$job.Id;start=$job.StartTime.ToUniversalTime().ToString('o');exe=$exe;args=($argList -join ' ')}
    if ($Test2RunId) { Save-Test2State }
}
$oldPythonPath=$env:PYTHONPATH
$oldEndpoints=$env:ANCHORGATE_AI_ENDPOINTS
try {
    if ($netbirdMode -or $Solo) {
        $env:PYTHONPATH=Join-Path $root 'src'
    }
    if ($netbirdMode) {
        $env:ANCHORGATE_AI_ENDPOINTS="${ip}:11434"
    }
    $db=Join-Path $runDir ('demo-'+(Get-Date -Format 'yyyyMMdd-HHmmss')+'.sqlite')
    @{ollama_version=$ollamaVersion} | ConvertTo-Json | Set-Content -LiteralPath "$db.ollama.json" -Encoding UTF8
    if ($Test2RunId) { Save-Test2State }
    # The Test 2 supervisor sets its recording flags in one place (scripts/test2_common.py).
    $proclogExtra=@()
    $serveExtra=@()
    if ($Test2RunId) {
        $proclogExtra=@("$env:ANCHORGATE_TEST2_PROCLOG_ARGS".Split(' ',[StringSplitOptions]::RemoveEmptyEntries))
        $serveExtra=@("$env:ANCHORGATE_TEST2_SERVE_ARGS".Split(' ',[StringSplitOptions]::RemoveEmptyEntries))
    }
    Start-DemoJob 'proclog' $cli ($cliPrefix+@('proclog','--out',"`"$proclogDir`"")+$proclogExtra)
    Start-DemoJob 'sink' $cli ($cliPrefix+@('sink','--demo'))
    $serveArgs=$cliPrefix+@('serve','--db',"`"$db`"",'--pcap-dir',"`"$pcapDir`"",'--proclog',"`"$proclogDir`"",'--demo','--only-new')
    if (-not $Solo) { $serveArgs+=@('--gateway-ip',$ip) }
    if ($Solo) { $serveArgs+=@('--model',"`"$soloModel`"") }
    if ($netbirdMode) { $serveArgs+=@('--runs-log',"`"$(Join-Path $runDir 'runs.jsonl')`"") }
    # An unattended Test 2 run only collects. Sessions are built once, after capture stops.
    if ($Test2RunId) { $serveArgs+=@('--no-watch')+$serveExtra }
    Start-DemoJob 'serve' $cli $serveArgs
    $ready=$false
    for ($i=0; $i -lt 30; $i++) { try { $null=Invoke-WebRequest 'http://127.0.0.1:8080/' -UseBasicParsing -TimeoutSec 2 -Proxy $null; $ready=$true; break } catch { Start-Sleep -Seconds 1 } }
    if (-not $ready) { throw "Dashboard did not start; inspect $runDir/serve.err.log." }
    $status=Invoke-RestMethod 'http://127.0.0.1:8080/api/v1/status' -TimeoutSec 5 -Proxy $null
    if (-not $status.model_loaded) { throw "Dashboard has no model loaded; inspect $runDir/serve.err.log." }
    if ($Solo) { Write-Host "[demo] model_version: $($status.model_version)" }
    $capture=Join-Path $PSScriptRoot 'capture.ps1'
    $captureArgs=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',"`"$capture`"",'-NetworkInterface',"`"$InterfaceAlias`"",'-Demo','-StopFile',"`"$stopFile`"")
    if ($netbirdMode) {
        $captureArgs+=@('-PeerIP',$PeerIP,'-RunDirectory',"`"$runDir`"")
    } else {
        $captureArgs+=@('-LoopbackInterface','"Adapter for loopback traffic capture"')
    }
    if ($UplinkInterface) { $captureArgs+=@('-UplinkInterface',"`"$UplinkInterface`"") }
    if ($Solo) { $captureArgs+='-Solo' }
    Start-DemoJob 'capture' 'powershell.exe' $captureArgs
    Start-Sleep -Seconds 3
    foreach ($job in $jobs) { if (-not (Get-Process -Id $job.pid -ErrorAction SilentlyContinue)) { throw "$($job.name) stopped during startup; inspect its log." } }
    $state=@{ jobs=$jobs; stop_file=$stopFile; database=$db; gateway_ip=$ip; uplink=$UplinkInterface
              run_dir=$runDir; peer_ip=$PeerIP; interface=$InterfaceAlias; ollama_version=$ollamaVersion }
    if ($Solo) { $state.solo=$true }
    $state | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $activeState
    Write-Host "[demo] Gateway: $ip; database: $db; logs: $runDir"
    if (-not $NoBrowser) { Start-Process 'http://127.0.0.1:8080/' }
} catch {
    if ($Solo) {
        try {
            New-Item -ItemType File -Force $stopFile | Out-Null
            foreach ($job in ($jobs | Where-Object name -eq 'capture')) {
                Wait-Process -Id $job.pid -Timeout 30 -ErrorAction SilentlyContinue
            }
        } finally {
            foreach ($process in $soloProcesses) { if (-not $process.HasExited) { Stop-SoloProcessTree $process.Id } }
        }
        if (Test-Path -LiteralPath $activeState) { Remove-Item -LiteralPath $activeState }
    } else {
        New-Item -ItemType File -Force $stopFile | Out-Null
        foreach ($job in ($jobs | Where-Object name -eq 'capture')) { Wait-Process -Id $job.pid -Timeout 30 -ErrorAction SilentlyContinue }
        foreach ($job in ($jobs | Where-Object name -ne 'capture')) { Stop-Process -Id $job.pid -ErrorAction SilentlyContinue }
    }
    throw
} finally {
    if ($netbirdMode -or $Solo) {
        $env:PYTHONPATH=$oldPythonPath
    }
    if ($netbirdMode) {
        $env:ANCHORGATE_AI_ENDPOINTS=$oldEndpoints
    }
}
