param([Parameter(Mandatory=$true)][string]$Subnet,
      [Parameter(Mandatory=$true)][string]$InterfaceAlias,
      [double]$MinFreeGB=20)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
$failed=$false
function Check($name,[scriptblock]$action) {
    try { $detail=& $action; Write-Host "OK   $name : $detail" }
    catch { $script:failed=$true; Write-Host "FAIL $name : $($_.Exception.Message)" }
}
Check 'firewall' {
    $rule=Get-NetFirewallRule -DisplayName 'AnchorGate Demo Allow' -ErrorAction Stop
    if (@($rule).Count -ne 1 -or $rule.Enabled -ne 'True' -or $rule.Action -ne 'Allow' -or $rule.Direction -ne 'Inbound' -or $rule.Profile -ne 'Any') { throw 'Demo allow rule is missing, disabled or has incorrect policy.' }
    $addr=$rule | Get-NetFirewallAddressFilter; $ports=$rule | Get-NetFirewallPortFilter
    if (@($addr.RemoteAddress) -notcontains $Subnet -or @($ports.LocalPort) -notcontains '11434' -or @($ports.LocalPort) -notcontains '18080' -or @($ports.LocalPort) -notcontains '8080' -or $ports.Protocol -notin @('TCP','6')) { throw 'Demo allow address or TCP ports do not match.' }
    $block=Get-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -ErrorAction Stop
    $aliases=@(($block | Get-NetFirewallInterfaceFilter).InterfaceAlias)
    if ($block.Enabled -ne 'True' -or $aliases -contains 'Any' -or $aliases -contains $InterfaceAlias -or $aliases.Count -eq 0) { throw 'Block-Ollama-LAN is disabled or still covers the demo interface.' }
    "$Subnet; TCP 11434,18080,8080; block on $($aliases -join ', ')"
}
Check 'Ollama and models' {
    $ip=Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 | Where-Object IPAddress -notlike '169.254.*' | Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $ip) { throw 'No IPv4 address on selected interface.' }
    try { $tags=Invoke-RestMethod -Uri "http://${ip}:11434/api/tags" -TimeoutSec 5 -Proxy $null } catch { throw "Ollama app is not reachable on $ip. Enable Settings > Expose to network in the app, keep context at 16384, and retry." }
    foreach ($model in @('qwen3:4b','qwen3:8b')) {
        if (@($tags.models.name) -notcontains $model) { throw "$model not installed." }
        $body=@{model=$model;prompt='Reply OK.';stream=$false;think=$false;options=@{num_predict=16}} | ConvertTo-Json
        $reply=Invoke-RestMethod -Uri "http://${ip}:11434/api/generate" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 180 -Proxy $null
        if (-not $reply.done -or -not $reply.response) { throw "$model did not return a completed answer." }
    }
    "$ip answers with qwen3:4b and qwen3:8b"
}
Check 'demo model' {
    & '.\.venv\Scripts\python.exe' -c "import joblib; b=joblib.load('data/models/p5-demo-lightgbm.joblib'); assert all(k in b for k in ('clf','iforest','qhat','features')); print(b.get('version','unknown'))"
    if ($LASTEXITCODE -ne 0) { throw 'Demo model failed to load.' }
}
Check 'dashboard' { $r=Invoke-WebRequest 'http://127.0.0.1:8080/' -UseBasicParsing -TimeoutSec 5 -Proxy $null; if ($r.StatusCode -ne 200 -or $r.Content -notmatch 'AnchorGate') { throw 'Dashboard did not respond as expected.' }; $status=Invoke-RestMethod 'http://127.0.0.1:8080/api/v1/status' -TimeoutSec 5 -Proxy $null; if (-not $status.model_loaded) { throw 'Dashboard server has no model loaded.' }; "HTTP 200; model $($status.model_version)" }
Check 'free disk' { $drive=Get-PSDrive -Name ([System.IO.Path]::GetPathRoot($root).TrimEnd(':','\')); $gb=[math]::Round($drive.Free/1GB,1); if ($gb -lt $MinFreeGB) { throw "$gb GB free; need $MinFreeGB GB." }; "$gb GB free" }
if ($failed) { exit 1 }
