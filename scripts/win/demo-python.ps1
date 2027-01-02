function Get-VerificationPython($root) {
    $python=Join-Path $root '.venv/Scripts/python.exe'
    if (Test-Path -LiteralPath $python -PathType Leaf) { return $python }
    $gitDir=git -C $root rev-parse --path-format=absolute --git-common-dir
    if ($LASTEXITCODE -ne 0) { throw 'Cannot locate the shared repository virtual environment.' }
    $python=Join-Path (Split-Path -Parent $gitDir) '.venv/Scripts/python.exe'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw "Python not found at $python." }
    return $python
}

function Stop-SoloProcessTree($processId) {
    if (-not (Get-Process -Id $processId -ErrorAction SilentlyContinue)) { return }
    # The Windows venv launcher can own a second Python process.
    $ErrorActionPreference='Continue'
    $result=& taskkill.exe /PID $processId /T /F 2>&1
    if ($LASTEXITCODE -ne 0 -and (Get-Process -Id $processId -ErrorAction SilentlyContinue)) {
        Write-Warning "Could not stop solo process tree $processId. $result"
    }
    Wait-Process -Id $processId -Timeout 10 -ErrorAction SilentlyContinue
}
