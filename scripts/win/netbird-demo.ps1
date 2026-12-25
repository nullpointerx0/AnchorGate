function ConvertTo-NetBirdIPv4([string]$Value) {
    $address=$null
    if ($Value -notmatch '^[0-9]+(\.[0-9]+){3}$' -or
        -not [System.Net.IPAddress]::TryParse($Value,[ref]$address) -or
        $address.ToString() -cne $Value) {
        throw 'NetBird peer must be one literal IPv4 address.'
    }
    $bytes=$address.GetAddressBytes()
    if ($bytes[0] -ne 100 -or $bytes[1] -lt 64 -or $bytes[1] -gt 127) {
        throw 'NetBird peer must be in 100.64.0.0/10.'
    }
    return $Value
}

function Find-NetBirdDemoAdapter([string]$PeerIP,[string]$InterfaceAlias) {
    $peer=ConvertTo-NetBirdIPv4 $PeerIP
    if (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -eq $peer) {
        throw 'The NetBird peer is an address of this Windows gateway.'
    }
    $route=@(Find-NetRoute -RemoteIPAddress $peer | Where-Object IPAddress)
    if ($route.Count -ne 1) { throw "No unique IPv4 route to NetBird peer $peer." }
    $adapter=Get-NetAdapter -InterfaceIndex $route[0].InterfaceIndex -ErrorAction Stop
    if ($adapter.Status -ne 'Up' -or $adapter.Name -notmatch '^(wt0|netbird[0-9]*)$' -or
        $adapter.InterfaceDescription -notmatch 'NetBird|WireGuard' -or
        $adapter.InterfaceDescription -match 'Tailscale|Twingate' -or
        ($InterfaceAlias -and $InterfaceAlias -ne $adapter.Name)) {
        throw "Route to $peer does not use the selected, connected NetBird adapter."
    }
    $address=ConvertTo-NetBirdIPv4 $route[0].IPAddress
    $status=& netbird status --json
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read the local NetBird peer list.' }
    $status=$status | Out-String | ConvertFrom-Json
    if (($status.netbirdIp -split '/')[0] -ne $address -or
        -not @($status.peers.details | Where-Object { ($_.netbirdIp -split '/')[0] -eq $peer }).Count) {
        throw "The local NetBird service does not recognize adapter address $address and peer $peer."
    }
    return [pscustomobject]@{ Name=$adapter.Name; Address=$address; Index=$adapter.InterfaceIndex; Peer=$peer }
}
