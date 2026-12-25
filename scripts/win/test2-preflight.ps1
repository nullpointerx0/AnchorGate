# Read-only gateway checks for run-test2.ps1. No admin needed.
# Exit 0: JSON adapter. Exit 1: may recover by itself, retry. Exit 3: needs a person.
param([Parameter(Mandatory=$true)][string]$PeerIP,[switch]$Quick)
$ErrorActionPreference='Stop'
function Stop-Check([int]$Code,[string]$Message) { Write-Host $Message; exit $Code }
try {
    . "$PSScriptRoot/netbird-demo.ps1"
    . "$PSScriptRoot/netbird-firewall.ps1"
    $adapter=Find-NetBirdDemoAdapter $PeerIP
} catch { Stop-Check 1 "NetBird: $($_.Exception.Message)" }
try { Assert-NetBirdFirewall $adapter } catch { Stop-Check 3 "Firewall: $($_.Exception.Message)" }
$dumpcap='C:\Program Files\Wireshark\dumpcap.exe'
if (-not (Test-Path -LiteralPath $dumpcap -PathType Leaf)) { Stop-Check 3 "Missing dumpcap: $dumpcap" }
try {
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
} catch { Stop-Check 1 $_.Exception.Message }
$adapter | ConvertTo-Json -Compress
