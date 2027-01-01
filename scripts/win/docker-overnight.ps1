[CmdletBinding()]
param(
    [Parameter(Mandatory=$true, Position=0)]
    [ValidateSet('start','dryrun','status','stop','check')][string]$Action,
    [string]$DataRoot,
    [string]$Folder,
    [string]$HardEnd,
    [long]$Seed,
    [string]$Python
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
if (-not $Python) {
    $Python=Join-Path $root '.venv/Scripts/python.exe'
    if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) {
        $gitDir=git -C $root rev-parse --path-format=absolute --git-common-dir
        if ($LASTEXITCODE -ne 0) { throw 'Could not locate the shared virtual environment.' }
        $Python=Join-Path (Split-Path -Parent $gitDir) '.venv/Scripts/python.exe'
    }
}
$arguments=@((Join-Path $root 'scripts/docker_overnight.py'), $Action)
if ($DataRoot) { $arguments+=@('--data-root',$DataRoot) }
if ($Folder) { $arguments+=@('--folder',$Folder) }
if ($HardEnd) { $arguments+=@('--hard-end',$HardEnd) }
if ($PSBoundParameters.ContainsKey('Seed')) { $arguments+=@('--seed',$Seed.ToString()) }
& $Python @arguments
exit $LASTEXITCODE
