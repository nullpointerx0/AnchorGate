param(
    [Parameter(Mandatory=$true)][ValidateSet('build','start','status','stop')][string]$Action,
    [ValidateSet('legacy','both','lifetime')][string]$Attribution='legacy',
    [string]$DataRoot,
    [switch]$Recording,
    [switch]$ClaudeCode
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
. "$PSScriptRoot/ollama-demo.ps1"
. "$PSScriptRoot/demo-python.ps1"
$defaultModelFileName='stage-i-hosted-candidate.joblib'
if (-not $DataRoot) { $DataRoot=Join-Path $root 'data' }
$DataRoot=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DataRoot)
$clients=@('opencode','ollama-chat','emulator-a','emulator-b','emulator-c','lookalike-l2')
$ips=@('172.30.0.11','172.30.0.12','172.30.0.13','172.30.0.14','172.30.0.15','172.30.0.16')
$recordingClients=@('lookalike-l1','lookalike-l3')
$profile=@()
if ($Recording) {
    $profile=@('--profile','recording')
    $clients+=$recordingClients
    $ips+=@('172.30.0.18','172.30.0.19')
}
$composeFiles=@('-f','docker-compose.demo.yml')
# The login volume is external to Compose, so "down --volumes" keeps it. Never remove it here.
$claudeVolume='anchorgate-demo-claude-login'
if ($ClaudeCode) {
    $composeFiles+=@('-f','docker-compose.claude.yml')
    $clients+='claude-code'
    $ips+='172.30.0.17'
}
$dashboard='http://127.0.0.1:8080'
$ollama='http://127.0.0.1:11434'
$model='qwen3:4b'

function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed (exit $LASTEXITCODE)." }
}

function Invoke-Compose {
    Invoke-Docker compose @composeFiles -p anchorgate-demo @profile @args
}

function Test-DashboardPort {
    $socket=New-Object Net.Sockets.TcpClient
    try {
        $socket.Connect('127.0.0.1',8080)
        return $true
    } catch {
        $cause=$_.Exception.GetBaseException()
        if ($cause -isnot [Net.Sockets.SocketException] -or
            $cause.SocketErrorCode -ne [Net.Sockets.SocketError]::ConnectionRefused) { throw }
        return $false
    } finally {
        $socket.Dispose()
    }
}

function Wait-Gateway {
    $id=Invoke-Compose ps -q gateway
    if (-not $id) { throw 'Compose did not return a running gateway container.' }
    $deadline=[DateTime]::UtcNow.AddSeconds(90)
    do {
        $health=Invoke-Docker inspect --format '{{.State.Health.Status}}' $id
        if ($health -eq 'healthy') { return }
        if ($health -eq 'unhealthy') { throw 'Gateway is unhealthy. Check its compose logs.' }
        Start-Sleep -Seconds 2
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'Gateway did not become healthy within 90 seconds. Check its compose logs.'
}

function Assert-ClientsRunning {
    Start-Sleep -Seconds 3
    $running=@(Invoke-Compose ps --services --status running)
    $dead=@($clients | Where-Object { $_ -notin $running })
    if ($dead) { throw "Clients not running: $($dead -join ', '). Check their compose logs." }
}

$oldModel=$env:ANCHORGATE_DEMO_MODEL_FILE
$oldAttribution=$env:ANCHORGATE_ATTRIBUTION
$oldPythonPath=$env:PYTHONPATH
Push-Location $root
try {
    $env:ANCHORGATE_DEMO_MODEL_FILE=Join-Path $DataRoot "models/$defaultModelFileName"
    if ($Action -eq 'start' -and $env:ANCHORGATE_DEMO_MODEL) {
        $env:ANCHORGATE_DEMO_MODEL_FILE=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($env:ANCHORGATE_DEMO_MODEL)
    }
    $env:ANCHORGATE_ATTRIBUTION=$Attribution
    Invoke-Docker info --format '{{.ServerVersion}}' | Out-Null
    switch ($Action) {
        'build' {
            Invoke-Compose build
        }
        'start' {
            foreach ($dataPath in @((Join-Path $root 'data'), $DataRoot)) {
                if (Test-Path -LiteralPath (Join-Path $dataPath 'demo-active/state.json')) {
                    throw 'An existing solo or LAN demo has a state file. Stop it before starting Docker.'
                }
            }
            if (Test-DashboardPort) { throw '127.0.0.1:8080 is already in use. Stop its listener first.' }
            if (-not (Test-Path -LiteralPath $env:ANCHORGATE_DEMO_MODEL_FILE -PathType Leaf)) {
                throw "Model bundle not found at $env:ANCHORGATE_DEMO_MODEL_FILE. Check ANCHORGATE_DEMO_MODEL or -DataRoot."
            }
            Write-Host "[demo] Model file: $env:ANCHORGATE_DEMO_MODEL_FILE"
            Write-OllamaDemoWarnings (Get-OllamaServerVersion $ollama)
            $tags=Invoke-RestMethod "$ollama/api/tags" -TimeoutSec 5
            if ($model -notin @($tags.models.name)) { throw "Ollama does not have $model." }
            $body=@{model=$model;stream=$false;keep_alive='30m'} | ConvertTo-Json
            $warm=Invoke-RestMethod "$ollama/api/generate" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 120
            if (-not $warm.done) { throw "Ollama did not finish loading $model." }
            $loaded=Invoke-RestMethod "$ollama/api/ps" -TimeoutSec 5
            if ($model -notin @($loaded.models.name)) { throw "Ollama did not list $model as loaded." }
            if ($ClaudeCode) { Invoke-Docker volume create $claudeVolume | Out-Null }
            Invoke-Compose up -d
            Wait-Gateway
            $status=Invoke-RestMethod "$dashboard/api/v1/status" -TimeoutSec 5
            Write-Host "[demo] model_version: $($status.model_version)"
            Assert-ClientsRunning
            Write-Host "[demo] Dashboard $dashboard"
            foreach ($service in ($clients | Where-Object { $_ -like 'emulator-*' -or $_ -like 'lookalike-*' })) {
                Write-Host "docker exec -it $service demo-run 600"
            }
            Write-Host 'docker exec -it ollama-chat ollama run qwen3:4b'
            Write-Host 'docker exec -it opencode opencode'
            if ($ClaudeCode) { Write-Host 'docker exec -it claude-code claude' }
        }
        'status' {
            Invoke-Compose ps -a
            try {
                $health=Invoke-RestMethod "$dashboard/api/v1/health" -TimeoutSec 5
                $health | ConvertTo-Json -Compress
                $status=Invoke-RestMethod "$dashboard/api/v1/status" -TimeoutSec 5
                Write-Host "[demo] model_version: $($status.model_version)"
                $sessions=Invoke-RestMethod "$dashboard/api/v1/sessions?limit=2147483647" -TimeoutSec 10
                for ($i=0; $i -lt $clients.Count; $i++) {
                    [pscustomobject]@{Device=$clients[$i]; Sessions=@($sessions | Where-Object client_ip -eq $ips[$i]).Count}
                }
            } catch {
                Write-Warning "Gateway API unavailable or incomplete. $($_.Exception.Message)"
            }
            try {
                $loaded=Invoke-RestMethod "$ollama/api/ps" -TimeoutSec 5
                Write-Host "[demo] $model loaded in Ollama = $($model -in @($loaded.models.name))"
            } catch {
                Write-Warning "Ollama unavailable. $($_.Exception.Message)"
            }
        }
        'stop' {
            if (-not $Recording -and (Invoke-Docker compose -f docker-compose.demo.yml -p anchorgate-demo --profile recording ps -a -q @recordingClients)) {
                throw 'Recording clients exist. Run docker-demo.ps1 stop -Recording to include them in the archive.'
            }
            if (-not $ClaudeCode -and (Invoke-Docker ps -a -q --filter 'label=com.docker.compose.project=anchorgate-demo' --filter 'label=com.docker.compose.service=claude-code')) {
                throw 'A claude-code container exists. Run docker-demo.ps1 stop -ClaudeCode to include it in the archive.'
            }
            $archive=$null
            try {
                $python=Get-VerificationPython $root
                $env:PYTHONPATH=Join-Path $root 'src'
                $gatewayId=Invoke-Compose ps -a -q gateway
                if (-not $gatewayId) { throw 'No gateway container to archive.' }
                Invoke-Compose stop @clients
                Write-Host '[demo] Waiting 75 seconds for the final capture and scoring.'
                Start-Sleep -Seconds 75
                Invoke-Compose stop gateway
                $archiveRoot=Join-Path $DataRoot 'docker-demo'
                New-Item -ItemType Directory -Force -Path $archiveRoot | Out-Null
                do {
                    $archive=Join-Path $archiveRoot (Get-Date -Format 'yyyyMMdd-HHmmss')
                    if (-not (Test-Path -LiteralPath $archive)) { break }
                    Start-Sleep -Seconds 1
                } while ($true)
                New-Item -ItemType Directory -Path $archive | Out-Null
                Invoke-Docker cp "${gatewayId}:/data/." $archive
                foreach ($service in $clients) {
                    $id=Invoke-Compose ps -a -q $service
                    if (-not $id) { throw "Missing container for $service." }
                    $folder=Join-Path $archive $service
                    New-Item -ItemType Directory -Path $folder | Out-Null
                    foreach ($name in @('anchors','device-log')) {
                        Invoke-Docker cp "${id}:/home/agent/$name" (Join-Path $folder $name)
                    }
                }
                & $python -m anchorgate.cli verify-no-payload --pcap-dir (Join-Path $archive 'pcap')
                if ($LASTEXITCODE -ne 0) { throw 'Header-only pcap verification failed.' }
                $databases=@(Get-ChildItem -LiteralPath $archive -Filter 'demo-*.sqlite' -File)
                if ($databases.Count -ne 1) { throw 'Expected exactly one copied demo database.' }
                $check=@'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

uri = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
with closing(sqlite3.connect(uri, uri=True)) as db:
    count = db.execute("SELECT count(*) FROM sessions").fetchone()[0]
    if not count:
        raise SystemExit("The copied database contains no sessions.")
    print(f"PASS read-only database: {count} sessions")
'@
                $check | & $python - $databases[0].FullName
                if ($LASTEXITCODE -ne 0) { throw 'Read-only database verification failed.' }
            } catch {
                Write-Warning "Containers and volumes have been retained. Inspect the error and any partial archive at '$archive', then rerun stop to copy and verify again."
                throw
            }
            Invoke-Compose down --volumes
            Write-Host "[demo] Verified recording saved at $archive"
        }
    }
} finally {
    Pop-Location
    $env:ANCHORGATE_DEMO_MODEL_FILE=$oldModel
    $env:ANCHORGATE_ATTRIBUTION=$oldAttribution
    $env:PYTHONPATH=$oldPythonPath
}
