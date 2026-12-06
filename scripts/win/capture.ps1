param(
    [string]$NetworkInterface = 'auto',
    [string]$LoopbackInterface,
    [string]$Dumpcap = 'C:\Program Files\Wireshark\dumpcap.exe',
    [string]$StopFile
)
$ErrorActionPreference = 'Stop'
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
if (-not $selected) {
    throw "No connected eligible adapter with an IPv4 default route found for '$NetworkInterface'; no capture started."
}
$NetworkInterface = $selected.Name
Write-Host "[capture] Network adapter: $($selected.Name); IPv4: $($selected.Address); route metric: $($selected.Metric)."
# Never capture unless the adapter advertises the required four-byte NULL link header.
$links = & $Dumpcap -i $LoopbackInterface -L 2>&1 | Out-String
if ($LASTEXITCODE -ne 0 -or $links -notmatch '(?im)^\s*NULL\s') {
    throw "Loopback DLT_NULL unavailable; no capture started. Inspect dumpcap -L output:`n$links"
}
Write-Host '[capture] Loopback link type: DLT_NULL (4 bytes); IPv4 snaplen 38, IPv6 snaplen 58.'
New-Item -ItemType Directory -Force data/pcap/raw | Out-Null
$cli = Join-Path (Get-Location) '.venv\Scripts\anchorgate.exe'
$jobs = @()
try {
    $jobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$NetworkInterface`"", '-f', '"tcp port 443"', '-s', '2048', '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/raw/net.pcap')
    $jobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$LoopbackInterface`"", '-y', 'NULL', '-f', '"ip and (tcp port 11434 or tcp port 18080)"', '-s', '38', '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/loopback-ipv4.pcap')
    $jobs += Start-Process $Dumpcap -WindowStyle Hidden -PassThru -ArgumentList @('-i', "`"$LoopbackInterface`"", '-y', 'NULL', '-f', '"ip6 and (tcp port 11434 or tcp port 18080)"', '-s', '58', '-F', 'pcap', '-b', 'duration:60', '-w', 'data/pcap/loopback-ipv6.pcap')
    $jobs += Start-Process $cli -WindowStyle Hidden -PassThru -ArgumentList @('sanitize', '--in', 'data/pcap/raw', '--out', 'data/pcap', '--watch')
    Write-Host 'Capture running. Press Ctrl+C to stop.'
    while ($true) {
        if ($StopFile -and (Test-Path -LiteralPath $StopFile)) { break }
        Start-Sleep -Seconds 1
        foreach ($job in $jobs) { if ($job.HasExited) { throw "Capture process exited: $($job.Id)" } }
    }
} finally {
    # Stop the watcher first so it cannot race the final sanitization.
    if ($jobs.Count -ge 4) {
        $watcher = $jobs[3]
        if (-not $watcher.HasExited) { Stop-Process -Id $watcher.Id; $watcher.WaitForExit() }
    }
    foreach ($job in @($jobs | Select-Object -First 3)) {
        if (-not $job.HasExited) { Stop-Process -Id $job.Id; $job.WaitForExit() }
    }
    & $cli sanitize --in data/pcap/raw --out data/pcap --closed
    if ($LASTEXITCODE -ne 0) { Write-Error 'Final sanitization failed; inspect data/pcap/raw.' }
}
