[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9T:Z+.\-]+$')][string]$StartAt,
    [double]$Hours=4,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9.]+$')][string]$PeerIP,
    [string]$Python=(Join-Path $PSScriptRoot '../../.venv/Scripts/python.exe'),
    [switch]$CheckOnly
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$exe=(Resolve-Path -LiteralPath $Python).Path
$shell=(Get-Process -Id $PID).Path
$duration=$Hours.ToString([System.Globalization.CultureInfo]::InvariantCulture)
$arguments=@('-u',"`"$root\scripts\test2_gateway.py`"",'--start',$StartAt,'--hours',$duration,
             '--peer',$PeerIP,'--shell',"`"$shell`"")
if ($CheckOnly) { $arguments+='--check-only' }
# The supervisor shares the console but is outside the PowerShell pipeline. It
# handles Ctrl+C itself and finishes cleanup even if PowerShell cancels its wait.
$runner=Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $root -NoNewWindow -PassThru
# Windows PowerShell only fills ExitCode if the handle was read while the process lived.
$null=$runner.Handle
$runner.WaitForExit()
exit $runner.ExitCode
