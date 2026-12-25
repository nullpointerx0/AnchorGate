[CmdletBinding(DefaultParameterSetName='Subnet')]
param([Parameter(Mandatory=$true,ParameterSetName='Subnet')][string]$Subnet,
      [Parameter(Mandatory=$true,ParameterSetName='NetBird')][string]$PeerIP,
      [Parameter(Mandatory=$true,ParameterSetName='Subnet')]
      [Parameter(ParameterSetName='NetBird')][string]$InterfaceAlias,
      [Parameter(ParameterSetName='Subnet')][string]$UplinkInterface,
      [double]$MinFreeGB=20,
      [string]$Python=(Join-Path $PSScriptRoot '../../.venv/Scripts/python.exe'))
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $root
. "$PSScriptRoot/subnet.ps1"
$netbirdMode=$PSCmdlet.ParameterSetName -eq 'NetBird'
if ($netbirdMode) {
    . "$PSScriptRoot/netbird-demo.ps1"
    . "$PSScriptRoot/netbird-firewall.ps1"
    $netbird=Find-NetBirdDemoAdapter $PeerIP $InterfaceAlias
    $InterfaceAlias=$netbird.Name
}
$failed=$false
function Check($name,[scriptblock]$action) {
    try { $detail=& $action; Write-Host "OK   $name : $detail" }
    catch { $script:failed=$true; Write-Host "FAIL $name : $($_.Exception.Message)" }
}
Check 'firewall' {
    if ($netbirdMode) {
        Assert-NetBirdFirewall $netbird
        return "$PeerIP/32 via $InterfaceAlias; TCP 11434,18080,8080"
    }
    $rule=Get-NetFirewallRule -DisplayName 'AnchorGate Demo Allow' -ErrorAction Stop
    if (@($rule).Count -ne 1 -or $rule.Enabled -ne 'True' -or $rule.Action -ne 'Allow' -or $rule.Direction -ne 'Inbound' -or $rule.Profile -ne 'Any') { throw 'Demo allow rule is missing, disabled or has incorrect policy.' }
    $addr=$rule | Get-NetFirewallAddressFilter; $ports=$rule | Get-NetFirewallPortFilter
    $expected=ConvertTo-NetworkPrefix $Subnet
    $addresses=@($addr.RemoteAddress | ForEach-Object { try { ConvertTo-NetworkPrefix ([string]$_) } catch { [string]$_ } })
    if ($addresses -notcontains $expected -or @($ports.LocalPort) -notcontains '11434' -or @($ports.LocalPort) -notcontains '18080' -or @($ports.LocalPort) -notcontains '8080' -or $ports.Protocol -notin @('TCP','6')) { throw 'Demo allow address or TCP ports do not match.' }
    $block=Get-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -ErrorAction Stop
    $aliases=@(($block | Get-NetFirewallInterfaceFilter).InterfaceAlias)
    if ($block.Enabled -ne 'True' -or $aliases -contains 'Any' -or $aliases -contains $InterfaceAlias -or $aliases.Count -eq 0) { throw 'Block-Ollama-LAN is disabled or still covers the demo interface.' }
    "$Subnet; TCP 11434,18080,8080; block on $($aliases -join ', ')"
}
Check 'Ollama and models' {
    $ip=if ($netbirdMode) { '127.0.0.1' } else {
        Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 | Where-Object IPAddress -notlike '169.254.*' | Select-Object -First 1 -ExpandProperty IPAddress
    }
    if (-not $ip) { throw 'No IPv4 address on selected interface.' }
    try { $tags=Invoke-RestMethod -Uri "http://${ip}:11434/api/tags" -TimeoutSec 5 -Proxy $null } catch { throw "Ollama app is not reachable on $ip. Enable Settings > Expose to network in the app, keep context at 16384, and retry." }
    function Show-LoadedState($stage) {
        $loaded=Invoke-RestMethod -Uri "http://${ip}:11434/api/ps" -TimeoutSec 5 -Proxy $null
        $present=@($loaded.models.name) -contains 'qwen3:4b'
        Write-Host "[demo] qwen3:4b loaded $stage checks = $present"
        return $present
    }
    $null=Show-LoadedState 'before'
    $modelErrors=@()
    foreach ($model in @('qwen3:8b','qwen3:4b')) {
        try {
            if (@($tags.models.name) -notcontains $model) { throw 'Model not installed.' }
            $request=@{model=$model;prompt='Reply OK.';stream=$false;think=$false;options=@{num_predict=16}}
            if ($model -eq 'qwen3:4b') { $request.keep_alive='30m' }
            $body=$request | ConvertTo-Json
            $reply=Invoke-RestMethod -Uri "http://${ip}:11434/api/generate" -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 180 -Proxy $null
            if (-not $reply.done -or -not $reply.response) { throw 'No completed answer.' }
        } catch { $modelErrors+="$model failed. $($_.Exception.Message)" }
    }
    if (-not (Show-LoadedState 'after')) { $modelErrors+='qwen3:4b warm-up failed. Check Ollama memory before the demo.' }
    if ($modelErrors.Count) { throw ($modelErrors -join ' ') }
    "$ip answers with qwen3:4b and qwen3:8b"
}
Check 'demo model' {
    $modelPath=if ($env:ANCHORGATE_DEMO_MODEL) { $env:ANCHORGATE_DEMO_MODEL } else { 'data/models/stage-i-hosted-candidate.joblib' }
    & $Python -c "import joblib,sys; b=joblib.load(sys.argv[1]); assert all(k in b for k in ('clf','iforest','qhat','features')); print(b.get('version','unknown'))" $modelPath
    if ($LASTEXITCODE -ne 0) { throw 'Demo model failed to load.' }
}
Check 'dashboard' { $r=Invoke-WebRequest 'http://127.0.0.1:8080/' -UseBasicParsing -TimeoutSec 5 -Proxy $null; if ($r.StatusCode -ne 200 -or $r.Content -notmatch 'AnchorGate') { throw 'Dashboard did not respond as expected.' }; $status=Invoke-RestMethod 'http://127.0.0.1:8080/api/v1/status' -TimeoutSec 5 -Proxy $null; if (-not $status.model_loaded) { throw 'Dashboard server has no model loaded.' }; "HTTP 200; model $($status.model_version)" }
Check 'free disk' { $drive=Get-PSDrive -Name ([System.IO.Path]::GetPathRoot($root).TrimEnd(':','\')); $gb=[math]::Round($drive.Free/1GB,1); if ($gb -lt $MinFreeGB) { throw "$gb GB free; need $MinFreeGB GB." }; "$gb GB free" }
if ($netbirdMode) {
    Check 'NetBird capture' {
        $state=Get-Content -LiteralPath 'data/demo-active/state.json' -Raw | ConvertFrom-Json
        if ($state.peer_ip -ne $PeerIP -or $state.interface -ne $InterfaceAlias -or $state.gateway_ip -ne $netbird.Address) {
            throw 'Start the demo in NetBird mode for this peer first.'
        }
        $summary=Get-Content -LiteralPath (Join-Path $state.run_dir 'summary.json') -Raw | ConvertFrom-Json
        if ($summary.collection -ne 'test2-netbird' -or $summary.never_train -ne $true) { throw 'Test 2 collection marker is missing.' }
        $cap=@(Get-CimInstance Win32_Process -Filter "Name = 'dumpcap.exe'" | Where-Object {
            $_.CommandLine -and $_.CommandLine.Contains($state.run_dir) -and
            $_.CommandLine.Contains("host $PeerIP ") -and $_.CommandLine.Contains('-y RAW')
        })
        if ($cap.Count -ne 1) { throw 'Expected one peer-filtered RAW capture for this run.' }
        "$InterfaceAlias RAW IPv4; PID $($cap[0].ProcessId); $($state.run_dir)"
    }
} elseif (@(Get-ChildItem -LiteralPath 'data/pcap/raw' -File -ErrorAction SilentlyContinue).Count) {
    Write-Warning 'data/pcap/raw is not empty. Do not package or delete those files; stop capture and run the sanitizer.'
}
Check 'offline dashboard assets' {
    $html=Get-Content 'src/anchorgate/static/dashboard.html' -Raw -Encoding UTF8
    if ($html -match '(?i)(https?:)?//(fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.)') { throw 'Dashboard refers to a remote font or CDN.' }
    foreach ($name in @('Geist.ttf','GeistMono.ttf')) { if (-not (Test-Path "src/anchorgate/static/fonts/$name")) { throw "Missing local font $name." } }
    'Local fonts and dashboard assets present; no CDN references'
}
if ($UplinkInterface) {
    Check 'uplink TCP and capture' {
        $adapter=@(Get-NetAdapter | Where-Object { $_.Name -eq $UplinkInterface -and $_.Status -eq 'Up' })
        if ($adapter.Count -ne 1) { throw 'Uplink is not connected.' }
        $ip=Get-NetIPAddress -InterfaceIndex $adapter[0].InterfaceIndex -AddressFamily IPv4 | Where-Object IPAddress -notlike '169.254.*' | Select-Object -First 1 -ExpandProperty IPAddress
        if (-not $ip) { throw 'Uplink has no IPv4 address.' }
        $socket=[System.Net.Sockets.TcpClient]::new()
        try {
            $socket.Client.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($ip),0))
            $attempt=$socket.ConnectAsync('1.1.1.1',443)
            if (-not $attempt.Wait(5000) -or -not $socket.Connected) { throw 'Uplink cannot reach 1.1.1.1:443; complete the captive portal sign-in.' }
        } finally { $socket.Dispose() }
        $cap=@(Get-CimInstance Win32_Process -Filter "Name = 'dumpcap.exe'" | Where-Object { $_.CommandLine -like "*$UplinkInterface*" -and $_.CommandLine -like '*tcp port 443*' })
        if (-not $cap.Count) { throw 'No running TCP 443 capture found for the uplink.' }
        "$UplinkInterface TCP 443 reachable and dumpcap PID $($cap[0].ProcessId); confirm captive portal and hosted AI separately"
    }
}
if ($failed) { exit 1 }
