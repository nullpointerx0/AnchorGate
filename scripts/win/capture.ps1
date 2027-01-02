param(
    [string]$NetworkInterface = 'auto',
    [string]$LoopbackInterface,
    [string]$Dumpcap = 'C:\Program Files\Wireshark\dumpcap.exe',
    [string]$StopFile,
    [string]$UplinkInterface,
    [switch]$Demo,
    [switch]$Solo,
    [string]$PeerIP,
    [string]$RunDirectory,
    [ValidatePattern('^r[0-9]{2}$')][string]$Segment
)
$ErrorActionPreference = 'Stop'
if ($PSBoundParameters.ContainsKey('PeerIP')) {
    if (-not $Demo -or $UplinkInterface -or $LoopbackInterface -or -not $StopFile -or -not $RunDirectory) {
        throw 'Peer capture requires -Demo, -RunDirectory and -StopFile, without loopback or uplink capture.'
    }
    . "$PSScriptRoot/netbird-demo.ps1"
    $netbird=Find-NetBirdDemoAdapter $PeerIP $(if ($NetworkInterface -ne 'auto') { $NetworkInterface })
    $summary=Get-Content -LiteralPath (Join-Path $RunDirectory 'summary.json') -Raw | ConvertFrom-Json
    if ($summary.collection -ne 'test2-netbird' -or $summary.never_train -ne $true -or $summary.peer_ip -ne $netbird.Peer) {
        throw 'NetBird capture requires the matching test2-netbird collection summary.'
    }
    $links=& $Dumpcap -i $netbird.Name -L 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $links -notmatch '(?im)^\s*RAW\s') {
        throw "NetBird demo capture requires RAW (Raw IP); no capture started. Inspect dumpcap -L output:`n$links"
    }
    $pcapDir=Join-Path $RunDirectory 'pcap'
    New-Item -ItemType Directory -Force $pcapDir | Out-Null
    # A restarted capture gets its own file names; earlier rotations are never overwritten.
    $name=if ($Segment) { "demo-netbird-ipv4_$Segment.pcap" } else { 'demo-netbird-ipv4.pcap' }
    $output=Join-Path $pcapDir $name
    # The only permitted peer is IPv4. The IPv4/TCP minimum headers total 40 bytes.
    $filter="ip and host $($netbird.Peer) and host $($netbird.Address) and (tcp port 11434 or tcp port 18080) and (ip[0] & 15 >= 5) and (tcp[12] & 240 >= 80) and (ip[2:2] = 0 or ip[2:2] >= ((ip[0] & 15) * 4 + 20))"
    Write-Host "[capture] NetBird $($netbird.Name); RAW IPv4 headers for peer $($netbird.Peer) on TCP 11434 and 18080."
    $job=Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @(
        '-i', "`"$($netbird.Name)`"", '-y', 'RAW', '-f', "`"$filter`"", '-s', '40',
        '-F', 'pcap', '-b', 'duration:60', '-w', "`"$output`"")
    try {
        while (-not (Test-Path -LiteralPath $StopFile)) {
            if ($job.HasExited) { throw "NetBird capture exited with code $($job.ExitCode)." }
            Start-Sleep -Seconds 1
        }
    } finally {
        if (-not $job.HasExited) { Stop-Process -Id $job.Id; $job.WaitForExit() }
    }
    return
}
if ($RunDirectory -or $Segment) { throw '-RunDirectory and -Segment require an explicit NetBird -PeerIP.' }
if (-not $LoopbackInterface) {
    & $Dumpcap -D
    Write-Host 'Supply -LoopbackInterface by name.'
    exit 1
}
# Windows selects routes using route metric plus interface metric.
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
$candidates = @(
    foreach ($route in $routes) {
        $adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction SilentlyContinue
        $ipInterface = Get-NetIPInterface -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $ip = Get-NetIPAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
        if (-not $adapter -or $adapter.Status -ne 'Up' -or -not $ipInterface -or -not $ip) { continue }
        if ($NetworkInterface -eq 'auto') {
            if ($adapter.Name -match '^(wt0|Tailscale|Twingate|vEthernet.*|Bluetooth.*)$' -or
                $adapter.InterfaceDescription -match 'Virtual|Tunnel|WireGuard|Tailscale|Twingate') { continue }
        } elseif ($adapter.Name -ne $NetworkInterface) { continue }
        [pscustomobject]@{ Name = $adapter.Name; Address = $ip.IPAddress; Metric = ([int]$route.RouteMetric + [int]$ipInterface.InterfaceMetric) }
    }
)
$selected = $candidates | Sort-Object Metric, Name | Select-Object -First 1
if (-not $selected -and $Demo) {
    $eligible = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and
        ($NetworkInterface -eq 'auto' -or $_.Name -eq $NetworkInterface) -and
        $_.Name -notmatch '^(wt0|Tailscale|Twingate|Bluetooth.*)$' -and
        $_.InterfaceDescription -notmatch 'Tunnel|WireGuard|Tailscale|Twingate' -and
        ($NetworkInterface -ne 'auto' -or ($_.Name -notmatch '^vEthernet' -and $_.InterfaceDescription -notmatch 'Virtual')) })
    foreach ($adapter in $eligible) {
        $ip = Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
        if ($ip) { $selected = [pscustomobject]@{ Name=$adapter.Name; Address=$ip.IPAddress; Metric='no default route' }; break }
    }
}
if (-not $selected) {
    throw "No connected eligible adapter with an IPv4 default route found for '$NetworkInterface'; no capture started."
}
$NetworkInterface = $selected.Name
$hostedInterface = if ($UplinkInterface) { $UplinkInterface } else { $NetworkInterface }
if ($UplinkInterface) {
    $uplink = @(Get-NetAdapter | Where-Object { $_.Name -eq $UplinkInterface -and $_.Status -eq 'Up' })
    if ($uplink.Count -ne 1 -or $uplink[0].Name -match '^(wt0|Tailscale|Twingate)' -or $uplink[0].InterfaceDescription -match 'Tunnel|WireGuard|Tailscale|Twingate') { throw 'Uplink interface must identify one connected non-VPN adapter.' }
}
Write-Host "[capture] Hosted TCP 443 adapter: $hostedInterface."
Write-Host "[capture] Network adapter: $($selected.Name); IPv4: $($selected.Address); route metric: $($selected.Metric)."
if ($Demo) {
    $networkLinks = & $Dumpcap -i $NetworkInterface -L 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $networkLinks -notmatch '(?im)^\s*EN10MB\s') {
        throw "Demo capture requires Ethernet EN10MB; no capture started. Inspect dumpcap -L output:`n$networkLinks"
    }
    $linkHeaderLength = 14
    $demoAdapter = Get-NetAdapter -Name $NetworkInterface -ErrorAction Stop
    $demoMac = [string]$demoAdapter.MacAddress -replace '-', ':'
    if ($demoMac -notmatch '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$') {
        throw 'Cannot determine Ethernet MAC address; no demo capture started.'
    }
    $ipv6Hosts = @(Get-NetIPAddress -InterfaceIndex $demoAdapter.InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        ForEach-Object { ([string]$_.IPAddress).Split('%')[0] } | Where-Object { $_ -and $_ -ne '::' } | Select-Object -Unique)
    $ipv6Clause = if ($ipv6Hosts.Count) { ($ipv6Hosts | ForEach-Object { "ip6 host $_" }) -join ' or ' } else { 'ip6 host ::' }
    $demoIPv4Snap = $linkHeaderLength + 20 + 20
    $demoIPv6Snap = $linkHeaderLength + 40 + 20
    Write-Host "[capture] Demo link type EN10MB; IPv4 snaplen $demoIPv4Snap, IPv6 snaplen $demoIPv6Snap."
}
# Never capture unless the adapter advertises the required four-byte NULL link header.
$links = & $Dumpcap -i $LoopbackInterface -L 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or $links -notmatch '(?im)^\s*NULL\s') {
    throw "Loopback DLT_NULL unavailable; no capture started. Inspect dumpcap -L output:`n$links"
}
Write-Host '[capture] Loopback link type: DLT_NULL (4 bytes); IPv4 snaplen 38, IPv6 snaplen 58.'
New-Item -ItemType Directory -Force data/pcap/raw | Out-Null
$cli = Join-Path (Get-Location) '.venv\Scripts\anchorgate.exe'
$python=Join-Path (Get-Location) '.venv/Scripts/python.exe'
$cliPrefix=@()
if ($Solo) {
    . "$PSScriptRoot/demo-python.ps1"
    $python=Get-VerificationPython (Get-Location).Path
    $cli=$python
    $cliPrefix=@('-m','anchorgate.cli')
    # Solo capture runs in its own PowerShell process.
    $env:PYTHONPATH=Join-Path (Get-Location) 'src'
}
# Recover closed raw rotations left by an interrupted earlier capture, but never touch
# a file while another dumpcap may still be writing it.
if (@(Get-ChildItem -LiteralPath 'data/pcap/raw' -Filter '*.pcap' -File).Count) {
    if (Get-Process -Name dumpcap -ErrorAction SilentlyContinue) { throw 'Raw capture files and a running dumpcap were found; stop the earlier capture before recovery.' }
    & $cli @cliPrefix sanitize --in data/pcap/raw --out data/pcap --closed
    if ($LASTEXITCODE -ne 0) { throw 'Recovery sanitization failed; original raw files remain for inspection.' }
}
$jobs = @()
$demoJobs = @()
$recoveryDone = Join-Path (Get-Location) ('data/pcap/recovery-'+[guid]::NewGuid().ToString('N')+'.done')
try {
    $jobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$hostedInterface`"", '-f', '"tcp port 443"', '-s', '2048', '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/raw/net.pcap')
    $jobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$LoopbackInterface`"", '-y', 'NULL', '-f', '"ip and (tcp port 11434 or tcp port 18080)"', '-s', '38', '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/loopback-ipv4.pcap')
    $jobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$LoopbackInterface`"", '-y', 'NULL', '-f', '"ip6 and (tcp port 11434 or tcp port 18080)"', '-s', '58', '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/loopback-ipv6.pcap')
    $jobs += Start-Process $cli -WindowStyle Hidden -PassThru -ArgumentList ($cliPrefix+@('sanitize', '--in', 'data/pcap/raw', '--out', 'data/pcap', '--watch'))
    if ($Demo) {
        # Reject malformed TCP headers and non-first fragments before capture. The fixed snap lengths
        # end no later than the minimum TCP header; payload is never written to these files.
        $filter4 = "ether host $demoMac and host $($selected.Address) and ip and tcp and (tcp port 11434 or tcp port 18080) and (ip[0] & 15 >= 5) and (tcp[12] & 240 >= 80) and (ip[2:2] = 0 or ip[2:2] >= ((ip[0] & 15) * 4 + 20))"
        $filter6 = "ether host $demoMac and ($ipv6Clause) and ip6 and ip6[6] = 6 and ip6[4:2] >= 20 and (ip6[52] & 240 >= 80) and (ip6[40:2] = 11434 or ip6[42:2] = 11434 or ip6[40:2] = 18080 or ip6[42:2] = 18080)"
        $demoJobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$NetworkInterface`"", '-y', 'EN10MB', '-f', "`"$filter4`"", '-s', "$demoIPv4Snap", '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/demo-ipv4.pcap')
        $demoJobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$NetworkInterface`"", '-y', 'EN10MB', '-f', "`"$filter6`"", '-s', "$demoIPv6Snap", '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/demo-ipv6.pcap')
    }
    function RecoveryIdentity($p) { @{pid=$p.Id;started=([DateTimeOffset]$p.StartTime.ToUniversalTime()).ToUnixTimeMilliseconds()/1000.0} }
    $recoveryState=$recoveryDone+'.json'
    @{ parent=(RecoveryIdentity (Get-Process -Id $PID)); children=@(@($jobs+$demoJobs) | ForEach-Object { RecoveryIdentity $_ }); raw=(Join-Path (Get-Location) 'data/pcap/raw'); out=(Join-Path (Get-Location) 'data/pcap'); done=$recoveryDone } | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $recoveryState
    $recovery=Start-Process $python -ArgumentList @('-m','anchorgate.raw_recovery','--state',"`"$recoveryState`"") -WorkingDirectory (Get-Location).Path -WindowStyle Hidden -PassThru -RedirectStandardOutput ($recoveryDone+'.log') -RedirectStandardError ($recoveryDone+'.err.log')
    Start-Sleep -Seconds 1
    $recovery.Refresh()
    if ($recovery.HasExited) { throw "Raw recovery watcher failed to start; inspect $recoveryDone.err.log." }
    Write-Host 'Capture running. Press Ctrl+C to stop.'
    while ($true) {
        if ($StopFile -and (Test-Path -LiteralPath $StopFile)) { break }
        Start-Sleep -Seconds 1
        $recovery.Refresh(); if ($recovery.HasExited) { throw 'Raw recovery watcher stopped early; capture is stopping.' }
        foreach ($job in @($jobs + $demoJobs)) { if ($job.HasExited) { throw "Capture process exited: $($job.Id)" } }
    }
} finally {
    # Stop the watcher first so it cannot race the final sanitization.
    if ($jobs.Count -ge 4) {
        $watcher = $jobs[3]
        if (-not $watcher.HasExited) {
            if ($Solo) { Stop-SoloProcessTree $watcher.Id }
            else { Stop-Process -Id $watcher.Id; $watcher.WaitForExit() }
        }
    }
    foreach ($job in @($jobs | Select-Object -First 3)) {
        if (-not $job.HasExited) { Stop-Process -Id $job.Id; $job.WaitForExit() }
    }
    foreach ($job in $demoJobs) { if (-not $job.HasExited) { Stop-Process -Id $job.Id; $job.WaitForExit() } }
    try {
        & $cli @cliPrefix sanitize --in data/pcap/raw --out data/pcap --closed
        if ($LASTEXITCODE -ne 0) { Write-Error 'Final sanitization failed; inspect data/pcap/raw.' }
    } finally {
        if ($Solo -or $LASTEXITCODE -eq 0) { New-Item -ItemType File -Force $recoveryDone | Out-Null }
        if ($Solo -and $recovery -and -not $recovery.WaitForExit(5000)) { Stop-SoloProcessTree $recovery.Id }
    }
}
