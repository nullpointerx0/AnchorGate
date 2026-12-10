$ErrorActionPreference='Stop'
$kit=$PSScriptRoot
$bundle=Join-Path $kit 'p5-demo.bundle'
if (-not (Test-Path $bundle)) { throw 'FAIL: put p5-demo.bundle beside this script.' }
try { & py -3.13 -c 'import sys; sys.exit(sys.version_info[:3] != (3,13,9))'; if ($LASTEXITCODE -ne 0) { throw 'wrong version' } } catch { throw 'FAIL: install Python 3.13.9 from python.org.' }
$target=Join-Path $kit 'AnchorGate-device'
if (Test-Path $target) { throw 'FAIL: AnchorGate-device exists; use a fresh kit folder.' }
New-Item -ItemType Directory $target | Out-Null
git -C $target init
if ($LASTEXITCODE -ne 0) { throw 'git init failed.' }
git -C $target fetch $bundle refs/heads/main
if ($LASTEXITCODE -ne 0) { throw 'Bundle fetch failed.' }
git -C $target checkout --detach FETCH_HEAD
if ($LASTEXITCODE -ne 0) { throw 'Checkout failed.' }
py -3.13 -m venv (Join-Path $target '.venv')
if ($LASTEXITCODE -ne 0) { throw 'Venv creation failed.' }
$python=Join-Path $target '.venv/Scripts/python.exe'
$deps=@(& $python (Join-Path $target 'scripts/device-requirements.py'))
if ($LASTEXITCODE -ne 0) { throw 'Could not read device requirements.' }
& $python -m pip install @deps
if ($LASTEXITCODE -ne 0) { throw 'Device dependency installation failed.' }
& $python -m pip install --no-deps -e $target
if ($LASTEXITCODE -ne 0) { throw 'Package installation failed.' }
Write-Host 'OK: setup complete. Run device-check.ps1 with Wi-Fi off.'
