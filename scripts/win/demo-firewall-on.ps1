[CmdletBinding(DefaultParameterSetName='Subnet')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='Subnet')][string]$Subnet,
    [Parameter(Mandatory=$true,ParameterSetName='NetBird')][string]$PeerIP,
    [Parameter(Mandatory=$true,ParameterSetName='Subnet')]
    [Parameter(ParameterSetName='NetBird')][string]$InterfaceAlias,
    [Parameter(ParameterSetName='Subnet')][string[]]$BlockedInterfaceAlias = @('Ethernet','Ethernet 2')
)
$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -eq 'NetBird') {
    . "$PSScriptRoot/netbird-demo.ps1"
    . "$PSScriptRoot/netbird-firewall.ps1"
    $peer=$PeerIP -replace '/32$',''
    $netbird=Find-NetBirdDemoAdapter $peer $InterfaceAlias
    Enable-NetBirdFirewall $netbird
    Write-Host "PASS NetBird firewall enabled for $peer/32 on $($netbird.Name); TCP 11434,18080,8080."
    return
}
if (Test-Path -LiteralPath (Join-Path $PSScriptRoot '../../data/demo-active/netbird-firewall.json')) {
    throw 'Restore the NetBird firewall with demo-firewall-off.ps1 -NetBird before enabling subnet mode.'
}
$parts = $Subnet.Split('/')
if ($parts.Count -ne 2) { throw 'Subnet must be an IPv4 CIDR, e.g. 192.168.1.0/24.' }
$address = [System.Net.IPAddress]::Parse($parts[0]); $prefix = 0
if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
    -not [int]::TryParse($parts[1],[ref]$prefix) -or $prefix -lt 1 -or $prefix -gt 30) { throw 'Invalid IPv4 subnet prefix.' }
$bytes=$address.GetAddressBytes(); [Array]::Reverse($bytes); $value=[uint64][BitConverter]::ToUInt32($bytes,0)
$mask=([uint64]4294967295 -shl (32-$prefix)) -band [uint64]4294967295
$first=$value -band $mask; $last=$first + ([uint64]4294967295 -bxor $mask)
$ranges=@(@([uint64]167772160,[uint64]184549375),@([uint64]2886729728,[uint64]2887778303),@([uint64]3232235520,[uint64]3232301055))
if (-not @($ranges | Where-Object { $first -ge $_[0] -and $last -le $_[1] }).Count) { throw 'Demo subnet must be entirely RFC1918 private IPv4.' }
$adapter=Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
$matches=@(Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
    $b=([System.Net.IPAddress]::Parse($_.IPAddress)).GetAddressBytes(); [Array]::Reverse($b)
    $n=[uint64][BitConverter]::ToUInt32($b,0); $n -ge $first -and $n -le $last
})
if (-not $matches.Count) { throw 'Selected interface has no IPv4 address in the requested subnet.' }
$block=@(Get-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -ErrorAction Stop)
if ($block.Count -ne 1) { throw 'Expected exactly one Block-Ollama-LAN rule; no changes made.' }
$others=@($BlockedInterfaceAlias | Where-Object { $_ -ne $InterfaceAlias } | Select-Object -Unique)
if (-not $others.Count) { throw 'Specify at least one non-demo blocked interface.' }
foreach ($name in $others) { [void](Get-NetAdapter -Name $name -ErrorAction Stop) }
$allow='AnchorGate Demo Allow'
if (Get-NetFirewallRule -DisplayName $allow -ErrorAction SilentlyContinue) { throw 'Demo allow rule already exists; run demo-firewall-off.ps1 first.' }
$created=$false
try {
    New-NetFirewallRule -DisplayName $allow -Direction Inbound -Action Allow -Protocol TCP -LocalPort 11434,18080,8080 -RemoteAddress $Subnet -Profile Any -ErrorAction Stop | Out-Null
    $created=$true
    Set-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -InterfaceAlias $others -ErrorAction Stop
} catch {
    $failure=$_
    if ($created) { Get-NetFirewallRule -DisplayName $allow -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop }
    Set-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -InterfaceAlias Any -ErrorAction Stop
    throw $failure
}
Write-Host "Demo firewall enabled for $Subnet on $InterfaceAlias. Block-Ollama-LAN is limited to $($others -join ', ')."
