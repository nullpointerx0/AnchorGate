param([Parameter(Mandatory=$true)][string]$PeerIP,[switch]$Quick)
$ErrorActionPreference='Stop'
. "$PSScriptRoot/netbird-demo.ps1"
. "$PSScriptRoot/netbird-firewall.ps1"
$adapter=Find-NetBirdDemoAdapter $PeerIP
Assert-NetBirdFirewall $adapter
$dumpcap='C:\Program Files\Wireshark\dumpcap.exe'
if (-not (Test-Path -LiteralPath $dumpcap -PathType Leaf)) { throw "Missing dumpcap: $dumpcap" }
if (-not $Quick) {
    $links=& $dumpcap -i $adapter.Name -L 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or $links -notmatch '(?im)^\s*RAW\s') {
        throw "dumpcap cannot read RAW link types on $($adapter.Name) from this account. $links"
    }
}
$listeners=[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
$occupied=@($listeners | Where-Object Port -in @(8080,18080))
if ($occupied.Count) { throw "TCP 8080 and 18080 must be free. In use: $($occupied -join ', ')" }
if (-not @($listeners | Where-Object { $_.Port -eq 11434 -and $_.Address.ToString() -in @('::','0.0.0.0',$adapter.Address) }).Count) {
    throw 'Ollama is not listening on the gateway interface. Enable Expose to network in the Ollama app.'
}
$adapter | ConvertTo-Json -Compress
