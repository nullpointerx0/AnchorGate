# Pure restart policy, shared by the collection supervisor and its tests.
function Test-ComponentRestartAllowed([string]$Name, [int]$Restarts) {
    if ($Name -eq 'capture') { return $false }
    if ($Name -eq 'agent') { return $Restarts -lt 5 }
    return $true
}

function Resolve-CollectionRedteam([bool]$Overnight, $MinutesOverride, [string]$WeightsOverride) {
    $minutes = if ($Overnight) { 45 } else { 20 }
    $weights = if ($Overnight) { 'A=0.4,B=0.4,C=0.2' } else { '' }
    if ($null -ne $MinutesOverride) { $minutes = [int]$MinutesOverride }
    if ($null -ne $WeightsOverride -and $WeightsOverride -ne '') { $weights = $WeightsOverride }
    if ($minutes -lt 3 -or $minutes -gt 60) { throw 'RedteamMinutesPerHour must be between 3 and 60.' }
    if ($weights) {
        $found = @{}
        foreach ($part in $weights.Split(',')) {
            $parts = $part.Split('=')
            if ($parts.Count -ne 2) { throw 'RoleWeights must have A, B and C weights.' }
            $name = $parts[0].Trim().ToUpperInvariant()
            $number = 0.0
            if ($name -notin @('A','B','C','L') -or $found.ContainsKey($name) -or
                -not [double]::TryParse($parts[1].Trim(), [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$number) -or
                [double]::IsNaN($number) -or [double]::IsInfinity($number) -or $number -lt 0) { throw 'RoleWeights must have nonnegative A, B and C weights.' }
            $found[$name] = $number
        }
        if (-not (($found.ContainsKey('A') -and $found.ContainsKey('B') -and $found.ContainsKey('C') -and $found.Count -in @(3,4)) -or ($found.Count -eq 1 -and $found.ContainsKey('L')))) { throw 'RoleWeights must contain A, B, C and optional L, or L alone.' }
        $total = 0.0; foreach ($value in $found.Values) { $total += $value }
        if ($total -le 0 -or [double]::IsInfinity($total)) { throw 'RoleWeights must have a positive finite total.' }
    }
    return @{ minutes=$minutes; weights=$weights }
}

function Write-SupervisorEvent([string]$Name, [string]$Event, [string]$Reason, [int]$Attempt) {
    $row = @{time=(Get-Date).ToUniversalTime().ToString('o'); component=$Name; event=$Event; reason=$Reason; attempt=$Attempt}
    $row | ConvertTo-Json -Compress | Add-Content -Encoding utf8 $eventLog
    Write-Host "[collect] $Name ${Event}: $Reason"
}
function Add-Component([string]$Name, [string]$Exe, [string[]]$Arguments) {
    $components[$Name] = [ordered]@{exe=$Exe; arguments=$Arguments; process=$null; launches=0; restarts=0; exit_codes=(New-Object System.Collections.ArrayList); restart_events=(New-Object System.Collections.ArrayList); launch_errors=(New-Object System.Collections.ArrayList); pending_reason=''; next_restart=[datetime]::MinValue; exhausted=$false; stderr=''}
}
function Start-Component([string]$Name, [bool]$Restart) {
    $state = $components[$Name]
    if ($Restart) {
        $state.restarts++
        $event = @{time=(Get-Date).ToUniversalTime().ToString('o'); reason=$state.pending_reason; number=$state.restarts}
        [void]$state.restart_events.Add($event)
        Write-SupervisorEvent $Name 'restart' $state.pending_reason $state.restarts
    }
    $state.launches++
    $suffix = '{0:D3}' -f $state.launches
    $state.stderr = Join-Path $control "$Name.$suffix.err.log"
    try {
        $state.process = Start-Process -FilePath $state.exe -ArgumentList $state.arguments -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $control "$Name.$suffix.out.log") -RedirectStandardError $state.stderr
        $state.pending_reason = ''
    } catch {
        $reason = "start failed: $($_.Exception.Message)"
        [void]$state.launch_errors.Add($reason)
        $state.process = $null
        $state.pending_reason = $reason
        $state.next_restart = (Get-Date).AddSeconds(5)
        Write-SupervisorEvent $Name 'start-failed' $reason $state.restarts
        if ($Name -eq 'capture') { throw }
    }
}
function Record-Exit([string]$Name, [bool]$ShuttingDown) {
    $state = $components[$Name]
    if ($null -eq $state.process) { return }
    $state.process.Refresh()
    if (-not $state.process.HasExited) { return }
    $code = $state.process.ExitCode
    [void]$state.exit_codes.Add($code)
    $state.process = $null
    if (-not $ShuttingDown) {
        $state.pending_reason = "exited with code $code; see $($state.stderr)"
        $state.next_restart = (Get-Date).AddSeconds(5)
        Write-SupervisorEvent $Name 'exit' $state.pending_reason $state.restarts
    }
}
function Stop-Component([string]$Name, [int]$Seconds) {
    if (-not $components.Contains($Name)) { return }
    $state = $components[$Name]
    if ($null -ne $state.process -and -not $state.process.HasExited) {
        if (-not $state.process.WaitForExit($Seconds * 1000)) {
            Stop-Process -Id $state.process.Id -Force
            $state.process.WaitForExit()
        }
    }
    Record-Exit $Name $true
}
