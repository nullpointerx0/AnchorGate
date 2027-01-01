function Get-ExpectedOllamaVersion {
    (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../../docker/demo/ollama-version.txt')).Trim()
}

function Get-OllamaServerVersion([string]$BaseUrl) {
    try {
        $reply=Invoke-RestMethod -Uri "$BaseUrl/api/version" -TimeoutSec 2 -Proxy $null
        if ($reply.version -is [string] -and $reply.version.Trim()) { return $reply.version.Trim() }
    } catch {
        # A missing version is recorded as null.
    }
}

function Write-OllamaDemoWarnings([string]$Version) {
    $expected=Get-ExpectedOllamaVersion
    if (-not $Version) {
        Write-Warning "[demo] Could not read the running Ollama version. Expected $expected."
    } elseif ($Version -ne $expected) {
        Write-Warning "[demo] Running Ollama $Version differs from expected $expected."
    }
    if (Get-Process -Name 'ollama app' -ErrorAction SilentlyContinue) {
        Write-Warning '[demo] ollama app.exe is running and can update Ollama during the recording.'
    }
}

function Test-OllamaLoopbackOnly($Addresses) {
    if (-not $Addresses) { return $false }
    foreach ($address in $Addresses) {
        if (-not [Net.IPAddress]::IsLoopback([Net.IPAddress]::Parse($address))) { return $false }
    }
    return $true
}

function Get-OllamaListenAddresses {
    [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
        Where-Object Port -eq 11434 | ForEach-Object { $_.Address.ToString() }
}
