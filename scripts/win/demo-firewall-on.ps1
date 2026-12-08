param(
    [Parameter(Mandatory=$true)][string]$Subnet,
    [Parameter(Mandatory=$true)][string]$InterfaceAlias
)
$ErrorActionPreference = 'Stop'
# Run only in an elevated shell. Explicit blocks take precedence over broad existing allow rules.
$parts=$Subnet.Split('/')
if ($parts.Count -ne 2) { throw 'Subnet must be an IPv4 CIDR, e.g. 192.168.43.0/24.' }
$address=[System.Net.IPAddress]::Parse($parts[0]); $prefix=0
if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
    -not [int]::TryParse($parts[1],[ref]$prefix) -or $prefix -lt 1 -or $prefix -gt 30) { throw 'Invalid IPv4 subnet prefix.' }
$bytes=$address.GetAddressBytes(); [Array]::Reverse($bytes); $value=[uint64][BitConverter]::ToUInt32($bytes,0)
$mask=([uint64]4294967295 -shl (32-$prefix)) -band [uint64]4294967295
$first=$value -band $mask; $last=$first + ([uint64]4294967295 -bxor $mask)
$ranges=@(@([uint64]167772160,[uint64]184549375),@([uint64]2886729728,[uint64]2887778303),@([uint64]3232235520,[uint64]3232301055))
if (-not @($ranges | Where-Object { $first -ge $_[0] -and $last -le $_[1] }).Count) { throw 'Demo subnet must be entirely RFC1918 private IPv4.' }
function Format-IPv4([uint64]$n) { return "$(($n -shr 24) -band 255).$(($n -shr 16) -band 255).$(($n -shr 8) -band 255).$($n -band 255)" }
$adapter=Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
$matches=@(Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 | Where-Object {
    $b=([System.Net.IPAddress]::Parse($_.IPAddress)).GetAddressBytes(); [Array]::Reverse($b)
    $n=[uint64][BitConverter]::ToUInt32($b,0); $n -ge $first -and $n -le $last
})
if (-not $matches.Count) { throw 'Selected interface has no IPv4 address in the requested subnet.' }
$block=@(Get-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -ErrorAction SilentlyContinue)
if ($block.Count -ne 1) { throw 'Expected exactly one Block-Ollama-LAN rule; no changes made.' }
$other=@(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -ne $InterfaceAlias } | Select-Object -ExpandProperty Name)
if (-not $other.Count) { throw 'No other interface aliases found; cannot narrow existing block safely.' }
$names=@('AnchorGate Demo Allow','AnchorGate Demo Block Outside','AnchorGate Demo Block Other Interfaces')
foreach ($name in $names) { if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) { throw "Rule $name already exists; run demo-firewall-off.ps1 first." } }
$outside=@()
if ($first -gt 0) { $outside += "0.0.0.0-$(Format-IPv4 ($first-1))" }
if ($last -lt [uint64]4294967295) { $outside += "$(Format-IPv4 ($last+1))-255.255.255.255" }
$outside += '::/0'
try {
    New-NetFirewallRule -DisplayName $names[0] -Direction Inbound -Action Allow -Protocol TCP -LocalPort 11434,18080,8080 -RemoteAddress $Subnet -InterfaceAlias $InterfaceAlias | Out-Null
    New-NetFirewallRule -DisplayName $names[1] -Direction Inbound -Action Block -Protocol TCP -LocalPort 11434,18080,8080 -RemoteAddress $outside | Out-Null
    New-NetFirewallRule -DisplayName $names[2] -Direction Inbound -Action Block -Protocol TCP -LocalPort 11434,18080,8080 -RemoteAddress $Subnet -InterfaceAlias $other | Out-Null
    Set-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -InterfaceAlias $other
} catch {
    foreach ($name in $names) { Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
    Set-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -InterfaceAlias Any
    throw
}
Write-Host "Demo firewall enabled for $Subnet on $InterfaceAlias. API port 8080 is included for the device logger."
