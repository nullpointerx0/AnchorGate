[CmdletBinding()]
param(
    [Parameter(Mandatory=$true,Position=0)][ValidateSet('on','off','status')][string]$Action,
    [switch]$Lan,
    [switch]$Force
)
$ErrorActionPreference='Stop'
if ($Lan -and $Action -ne 'on') { throw '-Lan applies only to on.' }
. "$PSScriptRoot/ollama-demo.ps1"

$expected=Get-ExpectedOllamaVersion
$install=Join-Path $env:LOCALAPPDATA 'Programs/Ollama'
$exe=Join-Path $install 'ollama.exe'
$trayExe=Join-Path $install 'ollama app.exe'
$startup=Join-Path $env:APPDATA 'Microsoft/Windows/Start Menu/Programs/Startup/Ollama.lnk'
$held=Join-Path $env:LOCALAPPDATA 'Ollama/startup-held/Ollama.lnk'
$log=Join-Path $env:LOCALAPPDATA 'Ollama/server-held.log'
$url='http://127.0.0.1:11434'

function Get-InstalledOllamaVersion {
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return }
    $oldHost=$env:OLLAMA_HOST
    try {
        # Query the binary itself. Against a running server the CLI normally prints the server version.
        $env:OLLAMA_HOST='http://127.0.0.1:0'
        $ErrorActionPreference='Continue'
        $lines=& $exe --version 2>&1
        if ($LASTEXITCODE -eq 0) {
            foreach ($line in $lines) {
                if ("$line" -match '^Warning: client version is (\S+)$') { return $Matches[1] }
            }
        }
    } finally {
        $env:OLLAMA_HOST=$oldHost
    }
}

function Get-OllamaConnections {
    Get-NetTCPConnection -ErrorAction Stop | Where-Object LocalPort -eq 11434
}

function Get-InstalledOllamaProcesses {
    Get-CimInstance Win32_Process -Filter "Name = 'ollama.exe' OR Name = 'ollama app.exe'"
}

function Get-Servers($Processes) {
    $Processes | Where-Object {
        $_.ExecutablePath -eq $exe -and $_.CommandLine -match '(?:^|\s)"?serve"?(?:\s|$)'
    }
}

function Stop-OllamaProcesses($Processes) {
    foreach ($process in $Processes) {
        $live=Get-Process -Id $process.ProcessId -ErrorAction SilentlyContinue
        if ($live -and $live.Path -eq $process.ExecutablePath -and
            [Math]::Abs(($live.StartTime.ToUniversalTime()-$process.CreationDate.ToUniversalTime()).TotalMilliseconds) -lt 1) {
            Stop-Process -InputObject $live
            Wait-Process -InputObject $live -Timeout 10 -ErrorAction Stop
        }
    }
}

function Assert-CanRestart($Connections,$Servers) {
    $owners=@($Connections | Where-Object State -eq 'Listen' | Select-Object -ExpandProperty OwningProcess -Unique)
    $serverIds=@($Servers | ForEach-Object ProcessId)
    if (@($owners | Where-Object { $_ -notin $serverIds }).Count) {
        throw 'TCP port 11434 has a listener outside the per-user Ollama installation.'
    }
    if (-not $Force -and @($Connections | Where-Object State -eq 'Established').Count) {
        throw 'Ollama has established client connections. Wait for clients to finish or use -Force.'
    }
}

function Move-OllamaShortcut([string]$Source,[string]$Destination) {
    if (Test-Path -LiteralPath $Source) {
        New-Item -ItemType Directory -Force (Split-Path -Parent $Destination) | Out-Null
        [IO.File]::Move($Source,$Destination)
    }
}

function Test-RequestedBinding($Listeners,$Servers) {
    if (-not $Listeners -or @($Listeners | Where-Object { $_.OwningProcess -notin $Servers.ProcessId }).Count) {
        return $false
    }
    if ($Lan) {
        # Go can implement the wildcard listener as a dual-stack socket.
        return '0.0.0.0' -in $Listeners.LocalAddress -or '::' -in $Listeners.LocalAddress
    }
    return (Test-OllamaLoopbackOnly $Listeners.LocalAddress)
}

function Start-HeldOllama {
    New-Item -ItemType Directory -Force (Split-Path -Parent $log) | Out-Null
    $bind=if ($Lan) { '0.0.0.0:11434' } else { '127.0.0.1:11434' }
    $quotedExe=$exe.Replace("'","''")
    $quotedLog=$log.Replace("'","''")
    $command="`$env:OLLAMA_HOST='$bind'; & '$quotedExe' serve *> '$quotedLog'"
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $powershell=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $startupInfo=New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ShowWindow=[uint16]0}
    $launch=Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{
        CommandLine='"'+$powershell+'" -NoProfile -NonInteractive -EncodedCommand '+$encoded
        CurrentDirectory=$install
        ProcessStartupInformation=$startupInfo
    }
    if ($launch.ReturnValue -ne 0) { throw "Could not launch detached Ollama (WMI error $($launch.ReturnValue))." }
    $deadline=[DateTime]::UtcNow.AddSeconds(20)
    try {
        do {
            $version=Get-OllamaServerVersion $url
            $servers=@(Get-Servers (Get-InstalledOllamaProcesses) | Where-Object ParentProcessId -eq $launch.ProcessId)
            $listeners=@(Get-OllamaConnections | Where-Object State -eq 'Listen')
            if ($version -and $version -ne $expected) { throw "Started API reported Ollama $version, expected $expected." }
            if ($version -and (Test-RequestedBinding $listeners $servers)) { return }
            Start-Sleep -Milliseconds 250
        } while ([DateTime]::UtcNow -lt $deadline)
        throw "Ollama did not report $expected with the requested listener. See $log."
    } catch {
        # Only terminate the server started by this invocation.
        Stop-OllamaProcesses @(Get-Servers (Get-InstalledOllamaProcesses) |
            Where-Object ParentProcessId -eq $launch.ProcessId)
        throw
    }
}

if ($Action -eq 'status') {
    $version=Get-OllamaServerVersion $url
    $listeners=@(Get-OllamaConnections | Where-Object State -eq 'Listen' | Select-Object -ExpandProperty LocalAddress -Unique)
    $shortcuts=@(@($startup,$held) | Where-Object { Test-Path -LiteralPath $_ })
    $models=@()
    try { $models=@((Invoke-RestMethod -Uri "$url/api/ps" -TimeoutSec 2 -Proxy $null).models.name) }
    catch { Write-Warning 'Could not read loaded Ollama models.' }
    [pscustomobject]@{
        Version=$version
        ExpectedVersion=$expected
        ListenAddresses=$listeners -join ', '
        TrayRunning=[bool](Get-Process -Name 'ollama app' -ErrorAction SilentlyContinue)
        ShortcutLocation=$shortcuts -join ', '
        LoadedModels=$models -join ', '
    } | Format-List
    return
}

$startupExists=Test-Path -LiteralPath $startup
$heldExists=Test-Path -LiteralPath $held
if ($startupExists -and $heldExists) {
    throw "Both Ollama shortcuts exist. Resolve the conflict before continuing: '$startup' and '$held'."
}
$processes=@(Get-InstalledOllamaProcesses)
$tray=@($processes | Where-Object Name -eq 'ollama app.exe')
$servers=@(Get-Servers $processes)
$connections=@(Get-OllamaConnections)
if ($Action -eq 'on') {
    $installed=Get-InstalledOllamaVersion
    if ($installed -ne $expected) { throw "Installed Ollama version '$installed' does not match expected $expected." }
    if (@($tray | Where-Object ExecutablePath -ne $trayExe).Count) {
        throw 'The running Ollama tray app is outside the per-user installation.'
    }
    $listeners=@($connections | Where-Object State -eq 'Listen')
    if ($tray -or -not (Test-RequestedBinding $listeners $servers) -or (Get-OllamaServerVersion $url) -ne $expected) {
        Assert-CanRestart $connections $servers
        Stop-OllamaProcesses $tray
        Stop-OllamaProcesses @(Get-Servers (Get-InstalledOllamaProcesses))
        Move-OllamaShortcut $startup $held
        Start-HeldOllama
    } else {
        Move-OllamaShortcut $startup $held
    }
    if ($Lan) {
        Write-Host "[ollama-hold] Ollama $expected is held on a network listener. Existing firewall rules still decide who can connect."
    } else {
        Write-Host "[ollama-hold] Ollama $expected is held on loopback."
    }
} else {
    if (-not (Test-Path -LiteralPath $trayExe -PathType Leaf)) { throw "Ollama tray app not found: $trayExe" }
    if (-not $tray) {
        Assert-CanRestart $connections $servers
        Stop-OllamaProcesses $servers
    }
    Move-OllamaShortcut $held $startup
    if (-not $tray) { Start-Process -FilePath $trayExe }
    Write-Host '[ollama-hold] The Ollama tray app is enabled.'
}
