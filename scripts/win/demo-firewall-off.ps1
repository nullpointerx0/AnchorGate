$ErrorActionPreference = 'Stop'
$block=@(Get-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -ErrorAction Stop)
if ($block.Count -ne 1) { throw 'Expected exactly one Block-Ollama-LAN rule; no changes made.' }
Set-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -InterfaceAlias Any -ErrorAction Stop
foreach ($name in @('AnchorGate Demo Allow','AnchorGate Demo Block Outside','AnchorGate Demo Block Other Interfaces')) {
    Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
}
Write-Host 'Demo firewall rules removed; Block-Ollama-LAN restored to InterfaceAlias Any.'
