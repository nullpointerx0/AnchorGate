# Shared by the elevated on/off scripts and the read-only demo checks.
$netbirdFirewallState=Join-Path $PSScriptRoot '../../data/demo-active/netbird-firewall.json'
$netbirdPorts=@('11434','18080','8080')
$netbirdRuleNames=@('AnchorGate-NetBird-Outside','AnchorGate-NetBird-WrongDestination',
                    'AnchorGate-NetBird-Allow')

function Get-AddressComplement([string]$Address) {
    $bytes=([System.Net.IPAddress]::Parse($Address)).GetAddressBytes()
    [array]::Reverse($bytes)
    $number=[uint64][BitConverter]::ToUInt32($bytes,0)
    $ranges=foreach ($bound in @(($number-1),($number+1))) {
        $edge=[BitConverter]::GetBytes([uint32]$bound)
        [array]::Reverse($edge)
        $edge -join '.'
    }
    # NetSecurity accepts the full IPv6 range alongside the IPv4 ranges.
    @("0.0.0.0-$($ranges[0])","$($ranges[1])-255.255.255.255",'::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
}

function Get-NetBirdFirewallPlan($Adapter) {
    $remote=Get-AddressComplement $Adapter.Peer
    $local=Get-AddressComplement $Adapter.Address
    $peer="$($Adapter.Peer)/32"
    $here="$($Adapter.Address)/32"
    # Blocking every other local address also covers the other adapters. Listing adapters
    # by alias is unsafe: Windows names such as 'Local Area Connection* 10' parse as wildcards.
    $rules=@(
        @{Name=$netbirdRuleNames[0]; DisplayName='AnchorGate NetBird Block Outside'; Action='Block'; RemoteAddress=$remote},
        @{Name=$netbirdRuleNames[1]; DisplayName='AnchorGate NetBird Block Wrong Destination'; Action='Block'; LocalAddress=$local; RemoteAddress=$peer}
    )
    $rules+=@{Name=$netbirdRuleNames[2]; DisplayName='AnchorGate Demo Allow'; Action='Allow'; InterfaceAlias=$Adapter.Name; LocalAddress=$here; RemoteAddress=$peer}
    return $rules
}

function Get-NetBirdFirewallState {
    if (-not (Test-Path -LiteralPath $netbirdFirewallState -PathType Leaf)) {
        throw 'NetBird firewall backup is missing. Use the same checkout that enabled the rules.'
    }
    $state=Get-Content -LiteralPath $netbirdFirewallState -Raw | ConvertFrom-Json
    if (-not $state.block_name -or [System.Management.Automation.WildcardPattern]::ContainsWildcardCharacters($state.block_name)) {
        throw 'Invalid block rule name in NetBird firewall backup.'
    }
    if (@($state.remote).Count -ne 1 -or $state.remote[0] -ne 'Any') { throw 'Invalid NetBird firewall backup scope.' }
    return $state
}

function Restore-NetBirdFirewall {
    $state=Get-NetBirdFirewallState
    $block=Get-NetFirewallRule -Name $state.block_name -PolicyStore PersistentStore -ErrorAction Stop
    if ($block.DisplayName -ne 'Block-Ollama-LAN') { throw 'Original Ollama block rule no longer matches the backup.' }
    # Restore the broad block before removing any demo rules.
    Set-NetFirewallRule -Name $block.Name -PolicyStore PersistentStore -RemoteAddress $state.remote -ErrorAction Stop
    foreach ($name in $netbirdRuleNames) {
        $rule=Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue
        if ($rule) { $rule | Remove-NetFirewallRule -ErrorAction Stop }
    }
    Remove-Item -LiteralPath $netbirdFirewallState -ErrorAction Stop
}

function Test-FirewallScope([string[]]$Actual,[string[]]$Expected) {
    return $Actual.Count -gt 0 -and $Expected.Count -gt 0 -and -not (Compare-Object $Actual $Expected)
}

function ConvertTo-FirewallIPAddress([string]$Value) {
    # Require literal addresses before TryParse, which also accepts abbreviated IPv4 numbers.
    if ($Value.Contains(':')) {
        if ($Value -notmatch '\A[0-9a-f:.]+\z') { return }
    } elseif ($Value -notmatch '\A(?:(?:0|[1-9][0-9]{0,2})\.){3}(?:0|[1-9][0-9]{0,2})\z') { return }
    $address=$null
    if ([System.Net.IPAddress]::TryParse($Value,[ref]$address)) { $address }
}

function ConvertTo-FirewallAddressNumber([System.Net.IPAddress]$Address) {
    $bytes=$Address.GetAddressBytes()
    [array]::Reverse($bytes)
    # The BigInteger byte constructor takes a little-endian signed value.
    [bigint]::new([byte[]]($bytes + 0))
}

function Get-FirewallAddressIntervals($Values) {
    # Emit intervals only after validating every address in the scope.
    $intervals=[System.Collections.Generic.List[object]]::new()
    foreach ($value in @($Values)) {
        if ($value -eq 'Any') {
            $intervals.Add([pscustomobject]@{Bits=32; Start=[bigint]0; End=[bigint]::Pow(2,32)-1})
            $intervals.Add([pscustomobject]@{Bits=128; Start=[bigint]0; End=[bigint]::Pow(2,128)-1})
            continue
        }
        $parts=([string]$value) -split '([/-])'
        if ($parts.Count -notin @(1,3)) { return }
        $addressText,$operator,$suffix=$parts
        $address=ConvertTo-FirewallIPAddress $addressText
        if ($null -eq $address) { return }
        $bits=$address.GetAddressBytes().Length * 8
        $start=ConvertTo-FirewallAddressNumber $address
        $end=$start
        if ($operator -eq '-') {
            $last=ConvertTo-FirewallIPAddress $suffix
            if ($null -eq $last -or $last.AddressFamily -ne $address.AddressFamily) { return }
            $end=ConvertTo-FirewallAddressNumber $last
            if ($end -lt $start) { return }
        } elseif ($operator -eq '/') {
            $prefix=0
            $max=[bigint]::Pow(2,$bits)-1
            if ($suffix -match '\A[0-9]+\z' -and [int]::TryParse($suffix,[ref]$prefix) -and $prefix -le $bits) {
                $hostMask=[bigint]::Pow(2,($bits-$prefix))-1
            } else {
                $mask=ConvertTo-FirewallIPAddress $suffix
                if ($bits -ne 32 -or $null -eq $mask -or $mask.AddressFamily -ne $address.AddressFamily) { return }
                $hostMask=$max -bxor (ConvertTo-FirewallAddressNumber $mask)
                # A valid mask leaves a contiguous run of low host bits.
                if (($hostMask -band ($hostMask+1)) -ne 0) { return }
            }
            $start=$start -band ($max -bxor $hostMask)
            $end=$start + $hostMask
        }
        $intervals.Add([pscustomobject]@{Bits=$bits; Start=$start; End=$end})
    }
    $previous=$null
    foreach ($interval in ($intervals | Sort-Object Bits,Start)) {
        if ($null -ne $previous -and $interval.Bits -eq $previous.Bits -and $interval.Start -le ($previous.End+1)) {
            if ($interval.End -gt $previous.End) { $previous.End=$interval.End }
        } else {
            if ($null -ne $previous) { $previous }
            $previous=$interval
        }
    }
    if ($null -ne $previous) { $previous }
}

function Test-FirewallAddressScope($Actual,$Expected) {
    $actualIntervals=@(Get-FirewallAddressIntervals $Actual)
    $expectedIntervals=@(Get-FirewallAddressIntervals $Expected)
    if ($actualIntervals.Count -eq 0 -or $actualIntervals.Count -ne $expectedIntervals.Count) { return $false }
    for ($i=0; $i -lt $actualIntervals.Count; $i++) {
        $a=$actualIntervals[$i]
        $e=$expectedIntervals[$i]
        if ($a.Bits -ne $e.Bits -or $a.Start -ne $e.Start -or $a.End -ne $e.End) { return $false }
    }
    return $true
}

function Assert-NetBirdFirewall($Adapter) {
    $state=Get-NetBirdFirewallState
    if ($state.peer -ne $Adapter.Peer -or $state.local -ne $Adapter.Address -or $state.interface -ne $Adapter.Name) {
        throw 'NetBird peer or adapter changed since firewall setup.'
    }
    $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
    if ($profiles.Count -ne 3 -or @($profiles | Where-Object { $_.Enabled -ne 'True' -or $_.AllowLocalFirewallRules -eq 'False' }).Count) {
        throw 'Windows Firewall must enforce local rules on all profiles.'
    }
    $plan=Get-NetBirdFirewallPlan $Adapter
    foreach ($entry in $plan) {
        $rule=@(Get-NetFirewallRule -Name $entry.Name -PolicyStore ActiveStore -ErrorAction Stop)
        if ($rule.Count -ne 1 -or $rule.Enabled -ne 'True' -or $rule.Direction -ne 'Inbound' -or
            $rule.Profile -ne 'Any' -or $rule.Action -ne $entry.Action) {
            throw "Incorrect active firewall rule $($entry.Name)."
        }
        $addresses=$rule | Get-NetFirewallAddressFilter
        $ports=$rule | Get-NetFirewallPortFilter
        $aliases=($rule | Get-NetFirewallInterfaceFilter).InterfaceAlias
        $expectedLocal=if ($entry.LocalAddress) { $entry.LocalAddress } else { 'Any' }
        $expectedAliases=if ($entry.InterfaceAlias) { $entry.InterfaceAlias } else { 'Any' }
        if ($ports.Protocol -notin @('TCP','6') -or -not (Test-FirewallScope $ports.LocalPort $netbirdPorts) -or
            -not (Test-FirewallAddressScope $addresses.LocalAddress $expectedLocal) -or
            -not (Test-FirewallAddressScope $addresses.RemoteAddress $entry.RemoteAddress) -or
            -not (Test-FirewallScope $aliases $expectedAliases)) {
            throw "Incorrect address, port or interface scope for $($entry.Name)."
        }
    }
    $block=Get-NetFirewallRule -Name $state.block_name -PolicyStore ActiveStore -ErrorAction Stop
    $blockAddresses=$block | Get-NetFirewallAddressFilter
    if ($block.Enabled -ne 'True' -or $block.Direction -ne 'Inbound' -or $block.Action -ne 'Block' -or
        -not (Test-FirewallAddressScope $blockAddresses.RemoteAddress (Get-AddressComplement $Adapter.Peer))) {
        throw 'Active Ollama block does not exclude exactly the NetBird peer.'
    }
}

function Enable-NetBirdFirewall($Adapter) {
    if (Test-Path -LiteralPath $netbirdFirewallState) { throw 'NetBird firewall backup already exists. Run demo-firewall-off.ps1 -NetBird first.' }
    if (Get-NetFirewallRule -DisplayName 'AnchorGate Demo Allow' -PolicyStore ActiveStore -ErrorAction SilentlyContinue) {
        throw 'A demo firewall allow rule already exists.'
    }
    foreach ($name in $netbirdRuleNames) {
        if (Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue) {
            throw "A NetBird firewall rule already exists: $name."
        }
    }
    $block=@(Get-NetFirewallRule -DisplayName 'Block-Ollama-LAN' -PolicyStore PersistentStore -ErrorAction Stop)
    if ($block.Count -ne 1 -or $block.Enabled -ne 'True' -or $block.Profile -ne 'Any' -or
        $block.Direction -ne 'Inbound' -or $block.Action -ne 'Block') {
        throw 'Expected one enabled, inbound Block-Ollama-LAN rule on all profiles.'
    }
    if (-not $block.Name -or [System.Management.Automation.WildcardPattern]::ContainsWildcardCharacters($block.Name)) {
        throw 'Block-Ollama-LAN needs a literal rule name for exact restoration.'
    }
    $addresses=$block | Get-NetFirewallAddressFilter
    $aliases=($block | Get-NetFirewallInterfaceFilter).InterfaceAlias
    if (-not (Test-FirewallAddressScope $addresses.RemoteAddress 'Any') -or -not (Test-FirewallScope $aliases 'Any')) {
        throw 'Restore the original all-addresses, all-interfaces Ollama block before NetBird setup.'
    }
    $plan=Get-NetBirdFirewallPlan $Adapter
    New-Item -ItemType Directory -Force (Split-Path -Parent $netbirdFirewallState) | Out-Null
    # Save the writable Any spelling of the all-address scope verified above.
    $snapshot=@{block_name=$block[0].Name; remote=@('Any'); peer=$Adapter.Peer;
                local=$Adapter.Address; interface=$Adapter.Name} | ConvertTo-Json
    $backup=[System.IO.File]::Open($netbirdFirewallState,[System.IO.FileMode]::CreateNew)
    try {
        $bytes=[System.Text.Encoding]::UTF8.GetBytes($snapshot)
        $backup.Write($bytes,0,$bytes.Length)
    } finally { $backup.Dispose() }
    try {
        foreach ($entry in $plan) {
            New-NetFirewallRule @entry -PolicyStore PersistentStore -Direction Inbound -Profile Any -Protocol TCP -LocalPort $netbirdPorts -ErrorAction Stop | Out-Null
        }
        Set-NetFirewallRule -Name $block[0].Name -PolicyStore PersistentStore -RemoteAddress (Get-AddressComplement $Adapter.Peer) -ErrorAction Stop
        Assert-NetBirdFirewall $Adapter
    } catch {
        $failure=$_
        try { Restore-NetBirdFirewall }
        catch { throw "NetBird firewall setup failed: $failure. Restoration failed: $_. Keep $netbirdFirewallState and retry demo-firewall-off.ps1 -NetBird." }
        throw $failure
    }
}
