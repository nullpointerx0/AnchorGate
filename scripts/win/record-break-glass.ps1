param([Parameter(Mandatory=$true)][string]$InterfaceAlias)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
$cli=Join-Path $root '.venv/Scripts/anchorgate.exe'
$python=Join-Path $root '.venv/Scripts/python.exe'
$modelPath=if ($env:ANCHORGATE_DEMO_MODEL) { $env:ANCHORGATE_DEMO_MODEL } else { 'data/models/stage-i-hosted-candidate.joblib' }
$model=if ([System.IO.Path]::IsPathRooted($modelPath)) { $modelPath } else { Join-Path $root $modelPath }
if (-not (Test-Path $model)) { throw 'Demo model is missing.' }
if (Get-Process -Name dumpcap -ErrorAction SilentlyContinue) { throw 'A capture is already running; stop it first.' }
if (@(Get-ChildItem 'data/pcap/raw' -File -ErrorAction SilentlyContinue).Count) { throw 'data/pcap/raw is not empty; inspect and sanitize before recording.' }
try { $null=Invoke-RestMethod 'http://127.0.0.1:11434/api/tags' -TimeoutSec 5 -Proxy $null } catch { throw 'Start the Ollama app before recording.' }
$stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
$package=Join-Path $root "data/break-glass/$stamp"
$zip=Join-Path $root "dist/break-glass-$stamp.zip"
if ((Test-Path $package) -or (Test-Path $zip)) { throw 'Recording path exists; nothing was overwritten.' }
New-Item -ItemType Directory $package, "$package/pcap", "$package/proclog", "$package/anchors" -ErrorAction Stop | Out-Null
$runs=Join-Path $package 'runs.jsonl'; New-Item -ItemType File $runs | Out-Null
$eventLog=Join-Path $package 'events.jsonl'; New-Item -ItemType File $eventLog | Out-Null
$known=@{}; Get-ChildItem data/pcap -File -Filter '*.pcap' | ForEach-Object { $known[$_.Name]=$true }
$stop=Join-Path $package 'capture.stop'
$capture=$null; $proclog=$null; $sink=$null; $children=@(); $failed=$false
$oldAnchor=$env:ANCHORGATE_ANCHOR_DIR; $env:ANCHORGATE_ANCHOR_DIR=Join-Path $package 'anchors'
function Epoch { return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000.0 }
function Next-Window {
    $seconds=[int][math]::Ceiling(60-([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()%60)+2)
    Write-Host "[record] Waiting $seconds seconds for a fresh 60-second window."
    Start-Sleep -Seconds $seconds
}
function Log-Event($role,$start,$end) { @{role=$role;start=$start;end=$end} | ConvertTo-Json -Compress | Add-Content -Encoding UTF8 $eventLog }
try {
    $proclog=Start-Process $cli -ArgumentList @('proclog','--out',"`"$package/proclog`"",'--interval','0.25') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    $sink=Start-Process $cli -ArgumentList @('sink') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    $capture=Start-Process 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSScriptRoot/capture.ps1`"",'-NetworkInterface',"`"$InterfaceAlias`"",'-LoopbackInterface','"Adapter for loopback traffic capture"','-StopFile',"`"$stop`"") -WorkingDirectory $root -WindowStyle Hidden -PassThru
    Start-Sleep -Seconds 4
    foreach ($p in @($proclog,$sink,$capture)) { $p.Refresh(); if ($p.HasExited) { throw 'A recording component stopped during startup.' } }
    Next-Window; $start=Epoch
    Write-Host '[record] Running OpenCode with teammate A configuration and qwen3:4b.'
    $agent=Start-Process 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSScriptRoot/demo-device.ps1`"",'-Role','benign','-Gateway','127.0.0.1') -WorkingDirectory $root -WindowStyle Hidden -PassThru
    $children+= $agent
    if (-not $agent.WaitForExit(180000)) { & taskkill.exe /PID $agent.Id /T /F | Out-Null; Write-Warning 'OpenCode timed out; this recording may not contain a completed benign task.' }
    Log-Event 'opencode' $start (Epoch)
    foreach ($role in @('codex','claude')) {
        Next-Window; $start=Epoch
        Write-Host "RUN $($role.ToUpperInvariant()) NOW. Finish one task, then press Enter here."
        Read-Host | Out-Null
        $end=Epoch; Log-Event $role $start $end
        if (($end-$start) -gt 55) { Write-Warning "$role took more than 55 seconds and may span more than one window." }
    }
    foreach ($role in @('A','B','C','L')) {
        Next-Window; $start=Epoch; $id=[guid]::NewGuid().ToString('N')
        $argsList=@('lab-client','--role',$role,'--model','qwen3:4b','--run-seconds','50','--run-id',$id)
        if ($role -eq 'A') { $argsList+=@('--poll-s','10') }
        if ($role -eq 'L') { $argsList+=@('--subtype','L2','--interval-s','20') }
        $p=Start-Process $cli -ArgumentList $argsList -WorkingDirectory $root -WindowStyle Hidden -PassThru
        $children+=$p
        if (-not $p.WaitForExit(65000)) { & taskkill.exe /PID $p.Id /T /F | Out-Null; Write-Warning "$role exceeded its window." }
        $end=Epoch; @{type='redteam';role=$role;run_id=$id;pid=$p.Id;start=$start;end=$end;model='qwen3:4b'} | ConvertTo-Json -Compress | Add-Content -Encoding UTF8 $runs
        Log-Event $role $start $end
        if ([math]::Floor($start/60) -ne [math]::Floor($end/60)) { Write-Warning "$role crossed a 60-second boundary." }
    }
} catch { $failed=$true; throw } finally {
    foreach ($p in $children) { if ($p) { $p.Refresh(); if (-not $p.HasExited) { & taskkill.exe /PID $p.Id /T /F | Out-Null } } }
    if ($capture) {
        New-Item -ItemType File -Force $stop | Out-Null
        if (-not $capture.WaitForExit(90000)) { Write-Warning 'Capture did not stop; raw files may remain.'; $failed=$true }
        elseif ($capture.ExitCode -ne 0) { Write-Warning "Capture exited with code $($capture.ExitCode)."; $failed=$true }
    }
    foreach ($p in @($proclog,$sink)) { if ($p) { $p.Refresh(); if (-not $p.HasExited) { Stop-Process -Id $p.Id -ErrorAction SilentlyContinue } } }
    $env:ANCHORGATE_ANCHOR_DIR=$oldAnchor
}
if ($failed -or @(Get-ChildItem data/pcap/raw -File -ErrorAction SilentlyContinue).Count) { throw 'Recording stopped with raw files or errors; no package was created.' }
if (Test-Path $stop) { Remove-Item -LiteralPath $stop }
$events=@(Get-Content $eventLog | ForEach-Object { $_ | ConvertFrom-Json })
$windowReport=@()
foreach ($event in $events) {
    $first=[math]::Floor($event.start/60); $last=[math]::Floor($event.end/60)
    $overlap=@($events | Where-Object { $_.role -ne $event.role -and [math]::Floor($_.start/60) -le $last -and [math]::Floor($_.end/60) -ge $first })
    $isolated=($first -eq $last -and $overlap.Count -eq 0)
    $windowReport+=@{role=$event.role;first_window=$first;last_window=$last;isolated=$isolated}
    Write-Host "[record] $($event.role) windows=$first..$last isolated=$isolated"
    if (-not $isolated) { Write-Warning "$($event.role) did not remain isolated in one window." }
}
$windowReport | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $package 'windows.json')
Get-ChildItem data/pcap -Filter '*.pcap' -File | Where-Object { -not $known.ContainsKey($_.Name) } | Copy-Item -Destination "$package/pcap"
& $python -m anchorgate.breakglass finalize --root $package --model $model --zip $zip --require-demo
if ($LASTEXITCODE -ne 0) { throw 'Finalization failed; the incomplete folder was retained.' }
Write-Host "[record] Complete: $zip"
