param([ValidateRange(1, 65535)][int]$Port = 8090)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$python = Join-Path $root '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'The repository .venv is missing. Run this launcher from the checkout with the project environment.'
}

& $python (Join-Path $root 'scripts/serve_explainer.py') --port $Port --open
exit $LASTEXITCODE
