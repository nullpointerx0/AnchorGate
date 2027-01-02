import os
from pathlib import Path
import shutil
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_windows_demo_scripts_parse():
    ps = shutil.which('powershell') or shutil.which('pwsh')
    if not ps:
        pytest.skip('PowerShell unavailable')
    script = r"""$errorsFound=$false
Get-ChildItem scripts/win/demo-*.ps1,scripts/win/ollama-*.ps1,scripts/win/setup-device.ps1,scripts/win/device-check.ps1 | ForEach-Object {
    $tokens=$null; $parseErrors=$null
    [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$tokens,[ref]$parseErrors)
    if ($parseErrors) { $errorsFound=$true; $parseErrors | ForEach-Object { Write-Host $_ } }
}
if ($errorsFound) { exit 1 }
"""
    result = subprocess.run([ps, '-NoProfile', '-NonInteractive', '-Command', script], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_device_launchers_share_anchor_directory_with_logger():
    unix = (ROOT / 'scripts/demo-device.sh').read_text()
    windows = (ROOT / 'scripts/win/demo-device.ps1').read_text()
    assert 'ANCHORGATE_ANCHOR_DIR' in unix and '--anchors "$anchors"' in unix
    assert 'ANCHORGATE_ANCHOR_DIR' in windows and "'--anchors'" in windows
    for name in ('benign', 'attack-a', 'attack-b', 'attack-c', 'lookalike'):
        assert (ROOT / f'scripts/demo-{name}.sh').exists()
        assert (ROOT / f'scripts/win/demo-{name}.ps1').exists()


def test_gateway_starts_serve_before_capture():
    text = (ROOT / 'scripts/win/demo-start.ps1').read_text()
    assert text.index("Start-DemoJob 'serve'") < text.index("Start-DemoJob 'capture'")
    assert text.index('11434/api/tags') < text.index("Start-DemoJob 'proclog'")
    assert '--only-new' in text and '-StopFile' in text
    assert text.index('11434/api/tags') < text.index('11434/api/generate') < text.index("Start-DemoJob 'proclog'")


FAKE_SOLO = r"""
$ErrorActionPreference='Stop'
$global:fakeProcesses=@{}
$global:fakeNextPid=100
$global:fakeSeconds=0
function Get-Date($Format) {
    $now=[datetime]'2027-01-02T06:00:00'
    $now=$now.AddSeconds($global:fakeSeconds)
    if ($Format) { return $now.ToString($Format) }
    $now
}
function git {
    if ($args[-1] -ne '--git-common-dir') { throw 'Unexpected git command' }
    $global:LASTEXITCODE=0
    $env:FAKE_GIT_DIR
}
function Get-NetAdapter { [pscustomobject]@{Status='Up';InterfaceIndex=1} }
function Get-NetIPAddress { [pscustomobject]@{IPAddress='192.168.1.10'} }
function Get-NetTCPConnection { [CmdletBinding()] param($State,$LocalPort) }
function Start-Sleep($Seconds) { $global:fakeSeconds+=$Seconds }
function Invoke-WebRequest { return @{} }
function Invoke-RestMethod($Uri,$Method,$Body,$ContentType,$TimeoutSec,$Proxy) {
    if ($Uri.EndsWith('/version')) { return @{version='0.40.26'} }
    if ($Uri.EndsWith('/generate')) { return @{done=$true} }
    if ($Uri.EndsWith('/status')) { return @{model_loaded=($env:FAKE_MODE -ne 'failed');model_version='solo-fixture'} }
    return @{models=@(@{name='qwen3:4b'})}
}
function Start-Process($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle,[switch]$PassThru,$RedirectStandardOutput,$RedirectStandardError) {
    if ($FilePath -like 'http:*') { return }
    Write-Host "launch|$FilePath|$($ArgumentList -join ' ')|$WorkingDirectory|$env:PYTHONPATH"
    $global:fakeNextPid++
    $process=[pscustomobject]@{Id=$global:fakeNextPid;StartTime=[datetime]::UtcNow;HasExited=$false}
    $process | Add-Member ScriptMethod WaitForExit { return $false }
    $global:fakeProcesses[$process.Id]=$process
    $process
}
function Get-Process { [CmdletBinding()]param([int]$Id,$Name); $global:fakeProcesses[$Id] }
function Wait-Process {
    [CmdletBinding()] param([int]$Id,$Timeout)
    if ($global:fakeProcesses.ContainsKey($Id) -and (Test-Path './data/demo-active/capture.stop')) {
        $global:fakeProcesses.Remove($Id)
    }
}
function taskkill.exe {
    $global:fakeProcesses.Remove([int]$args[1])
    $global:LASTEXITCODE=0
}
$env:PYTHONPATH='original-pythonpath'
$env:ANCHORGATE_ANCHOR_DIR='original-anchor'
try {
    if ($env:FAKE_MODE -eq 'lan') {
        & ./scripts/win/demo-start.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi' -NoBrowser
        exit
    }
    & ./scripts/win/demo-solo.ps1 -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi' -Minutes 3 -DataRoot $env:FAKE_DATA
} finally {
    if ($env:PYTHONPATH -ne 'original-pythonpath' -or $env:ANCHORGATE_ANCHOR_DIR -ne 'original-anchor') {
        throw 'Solo environment was not restored'
    }
    if ($env:FAKE_MODE -ne 'lan' -and $global:fakeProcesses.Count) { throw 'Solo process leaked' }
}
"""


@pytest.mark.parametrize("mode", ["default", "relative", "absolute", "missing", "failed", "lan"])
def test_solo_worktree_runtime_and_model(tmp_path, mode):
    ps = shutil.which('powershell') or shutil.which('pwsh')
    if not ps:
        pytest.skip('PowerShell unavailable')
    worktree = tmp_path / "demo worktree"
    scripts = worktree / "scripts/win"
    scripts.mkdir(parents=True)
    for name in ("demo-start.ps1", "demo-stop.ps1", "demo-solo.ps1", "demo-python.ps1", "ollama-demo.ps1"):
        shutil.copy(ROOT / "scripts/win" / name, scripts)
    pin = worktree / "docker/demo/ollama-version.txt"
    pin.parent.mkdir(parents=True)
    shutil.copy(ROOT / "docker/demo/ollama-version.txt", pin)
    main = tmp_path / "fake main"
    python = main / ".venv/Scripts/python.exe"
    python.parent.mkdir(parents=True)
    python.touch()
    data = main / "data"
    default = data / "models/stage-i-hosted-candidate.joblib"
    default.parent.mkdir(parents=True)
    default.touch()
    alternate = worktree / "another model.joblib"
    alternate.touch()
    override = {"relative": alternate.name, "absolute": str(alternate), "missing": "missing.joblib",
                "lan": "missing.joblib"}.get(mode, "")
    result = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", FAKE_SOLO], cwd=worktree,
                            capture_output=True, text=True, timeout=20,
                            env={**os.environ, "FAKE_MODE": mode, "FAKE_DATA": str(data),
                                 "FAKE_GIT_DIR": str(main / ".git"), "ANCHORGATE_DEMO_MODEL": override})
    output = result.stdout + result.stderr
    launches = [line.split("|")[1:] for line in result.stdout.splitlines() if line.startswith("launch|")]
    assert "Solo process leaked" not in output and "Solo environment was not restored" not in output
    if mode == "missing":
        assert result.returncode != 0 and "Model bundle not found" in output
        assert not launches
    elif mode == "lan":
        assert result.returncode == 0, output
        assert all(exe == str(worktree / ".venv/Scripts/anchorgate.exe") for exe, *_ in launches[:3])
        assert "--gateway-ip 192.168.1.10" in launches[2][1] and "--model" not in launches[2][1]
        assert "-Solo" not in launches[3][1]
    else:
        expected_model = alternate if override else default
        assert f'Model file: {expected_model}' in output
        assert all(path == str(worktree / "src") and cwd == str(worktree) for _, _, cwd, path in launches)
        assert [args.split()[2] for exe, args, *_ in launches if exe == str(python)] == (
            ["proclog", "sink", "serve"] + ([] if mode == "failed" else ["lab-client"] * 3)), output
        assert f'--model "{expected_model}"' in launches[2][1]
        assert "--gateway-ip" not in launches[2][1] and "firewall-on.ps1" not in output
        if mode == "failed":
            assert result.returncode != 0 and "Dashboard has no model loaded" in output
        else:
            assert result.returncode == 0, output
            assert "model_version: solo-fixture" in output
            assert "capture.ps1" in launches[3][1] and "-Solo" in launches[3][1]
            assert "demo-device.ps1" in launches[4][1] and "-Solo" in launches[4][1]
    if mode != "lan":
        assert not (worktree / "data/demo-active/state.json").exists()
    assert sorted(p.relative_to(data).as_posix() for p in data.rglob("*") if p.is_file()) == [
        "models/stage-i-hosted-candidate.joblib"]

    if mode == "default":
        from test_docker_demo_client import run_fake_launcher

        docker_root = tmp_path / "docker"
        expected = docker_root / "data/models/docker-candidate-b.joblib"
        result, lines = run_fake_launcher(docker_root, Path(ps).stem, [], ["start"])
        assert result.returncode == 0, result.stdout + result.stderr
        assert f"model={expected}" in lines

        rollback_root = tmp_path / "docker-rollback"
        rollback = rollback_root / "data/models/stage-i-hosted-candidate.joblib"
        result, lines = run_fake_launcher(rollback_root, Path(ps).stem, [], ["start"],
                                          model_override=str(rollback))
        assert result.returncode == 0, result.stdout + result.stderr
        assert f"model={rollback}" in lines


def test_device_launches_logger_only_for_lan(tmp_path):
    ps = shutil.which("powershell") or shutil.which("pwsh")
    if not ps:
        pytest.skip("PowerShell unavailable")
    worktree = tmp_path / "demo worktree"
    scripts = worktree / "scripts/win"
    scripts.mkdir(parents=True)
    for name in ("demo-device.ps1", "demo-python.ps1"):
        shutil.copy(ROOT / "scripts/win" / name, scripts)
    python = worktree / ".venv/Scripts/python.exe"
    python.parent.mkdir(parents=True)
    python.touch()

    fake_launch = r"""
$ErrorActionPreference='Stop'
function Invoke-FakePython { $global:LASTEXITCODE=0 }
Set-Alias -Name (Join-Path $PWD '.venv/Scripts/python.exe') -Value Invoke-FakePython
function opencode {
    Write-Host "opencode|$($args[0..2] -join '|')|$env:ANCHORGATE_ANCHOR_DIR"
    $global:LASTEXITCODE=0
}
function Start-Process($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle,[switch]$PassThru) {
    Write-Host "launch|$FilePath|$($ArgumentList -join '|')|$WorkingDirectory|$WindowStyle|$PassThru"
    [pscustomobject]@{Id=123;HasExited=$false}
}
function Stop-Process { [CmdletBinding()] param([int]$Id); Write-Host "stop|$Id" }
function Get-Process { [CmdletBinding()] param([int]$Id) }
function Start-Sleep($Seconds) {}
$env:ANCHORGATE_NETBIRD_GATEWAY=''
& ./scripts/win/demo-device.ps1 -Role benign -Gateway 192.168.1.10
Write-Host 'solo'
& ./scripts/win/demo-device.ps1 -Role benign -Gateway 127.0.0.1 -Solo
"""
    result = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", fake_launch],
                            cwd=worktree, capture_output=True, text=True, timeout=20)
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    lan, solo = result.stdout.split("\nsolo\n")
    lan_anchor = next(line.split("|")[-1] for line in lan.splitlines() if line.startswith("opencode|"))
    assert Path(lan_anchor).parent == worktree / "data/demo-anchors"
    cli = worktree / ".venv/Scripts/anchorgate.exe"
    assert [line for line in lan.splitlines() if line.startswith(("launch|", "opencode|", "stop|"))] == [
        f'launch|{cli}|device-logger|--gateway|192.168.1.10|--anchors|"{lan_anchor}"|{worktree}|Hidden|True',
        f"opencode|run|--model|ollama/qwen3:4b|{lan_anchor}",
        "stop|123",
    ]
    assert "logger PID: 123" in lan
    assert "opencode|run|--model|ollama/qwen3:4b|" in solo
    assert "launch|" not in solo, solo
    assert "logger PID:" not in solo


def test_ollama_warmup_and_preflight_with_stub():
    ps = shutil.which('powershell') or shutil.which('pwsh')
    if not ps:
        pytest.skip('PowerShell unavailable')
    start = (ROOT / 'scripts/win/demo-start.ps1').read_text()
    warm = start[start.index("try {\n    Write-Host '[demo] Warming"):start.index('New-Item -ItemType Directory')]
    check = (ROOT / 'scripts/win/demo-check.ps1').read_text()
    models = check[check.index("Check 'Ollama and models'"):check.index("Check 'demo model'")]
    script = r"""
$ErrorActionPreference='Stop'
$ip='127.0.0.1'
function Get-NetIPAddress { [pscustomobject]@{IPAddress='127.0.0.1'} }
function Check($name,$action) { & $action }
function Invoke-RestMethod($Uri,$Body) {
    if ($Uri.EndsWith('/tags')) { return @{models=@([pscustomobject]@{name='qwen3:4b'},[pscustomobject]@{name='qwen3:8b'})} }
    if ($Uri.EndsWith('/ps')) {
        Write-Host 'ps'
        if ($script:loaded) { return @{models=@([pscustomobject]@{name=$script:loaded})} }
        return @{models=@()}
    }
    $request=$Body | ConvertFrom-Json
    if ($request.options.num_ctx) { throw 'unexpected num_ctx' }
    Write-Host "generate $($request.model) $($request.keep_alive)"
    if ($request.model -eq $script:broken) { throw 'stub load failure' }
    $script:loaded=$request.model
    return @{done=$true;response='OK'}
}
function Warm {
WARM_BLOCK
}
function Preflight {
CHECK_BLOCK
}
Warm
$script:broken='qwen3:4b'
try { Warm; throw 'missed warm-up failure' } catch {
    if ($_.Exception.Message -notlike '*qwen3:4b warm-up failed*') { throw }
}
$script:loaded=$null
$script:broken=$null
Preflight
$script:broken='qwen3:8b'
try { Preflight; throw 'missed 8b failure' } catch {
    if ($_.Exception.Message -notlike '*qwen3:8b failed*') { throw }
}
Write-Host 'Expected failures handled'
""".replace('WARM_BLOCK', warm).replace('CHECK_BLOCK', models)
    result = subprocess.run([ps, '-NoProfile', '-NonInteractive', '-Command', script],
                            capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    events = [s.strip() for s in result.stdout.splitlines() if s.startswith(('ps', 'generate'))]
    assert events == ['generate qwen3:4b 30m', 'ps', 'generate qwen3:4b 30m'] + [
        'ps', 'generate qwen3:8b', 'generate qwen3:4b 30m', 'ps'] * 2
    assert 'loaded before checks = False' in result.stdout
    assert result.stdout.count('loaded after checks = True') == 2


@pytest.mark.parametrize("shell", ["powershell", "pwsh"])
def test_ollama_hold_with_fake_processes(tmp_path, shell):
    ps = shutil.which(shell)
    if not ps or os.name != "nt":
        pytest.skip("Windows PowerShell environment unavailable")
    work = tmp_path / "scripts/win"
    work.mkdir(parents=True)
    for name in ("ollama-demo.ps1", "ollama-hold.ps1"):
        shutil.copyfile(ROOT / "scripts/win" / name, work / name)
    pin = tmp_path / "docker/demo/ollama-version.txt"
    pin.parent.mkdir(parents=True)
    shutil.copyfile(ROOT / "docker/demo/ollama-version.txt", pin)
    appdata = tmp_path / "Roaming App Data"
    shortcut = appdata / "Microsoft/Windows/Start Menu/Programs/Startup/Ollama.lnk"
    shortcut.parent.mkdir(parents=True)
    shortcut.write_bytes(b"fake shortcut")
    localappdata = tmp_path / "Local App Data"
    install = localappdata / "Programs/Ollama"
    install.mkdir(parents=True)
    for name in ("ollama.exe", "ollama app.exe"):
        (install / name).touch()
    script = r"""
$ErrorActionPreference='Stop'
$global:installed='0.40.26'
$global:tray=$true
$global:serve=$true
$global:busy=$true
$global:binding='127.0.0.1'
$global:parentId=20
$global:stamp=Get-Date
$global:launches=0
$exePath=Join-Path $env:LOCALAPPDATA 'Programs/Ollama/ollama.exe'
$trayPath=Join-Path $env:LOCALAPPDATA 'Programs/Ollama/ollama app.exe'
$startupPath=Join-Path $env:APPDATA 'Microsoft/Windows/Start Menu/Programs/Startup/Ollama.lnk'
$heldPath=Join-Path $env:LOCALAPPDATA 'Ollama/startup-held/Ollama.lnk'
$env:OLLAMA_HOST='existing-host-value'
function fake-ollama {
    if ($args[0] -ne '--version' -or $env:OLLAMA_HOST -ne 'http://127.0.0.1:0') { throw 'Unexpected CLI invocation' }
    $global:LASTEXITCODE=0
    "Warning: client version is $global:installed"
}
Set-Alias -Name $exePath -Value fake-ollama
function Get-CimInstance($Class,$Filter) {
    if ($Class -ne 'Win32_Process') { throw 'Unexpected WMI query' }
    if ($global:tray) {
        [pscustomobject]@{Name='ollama app.exe'; ExecutablePath=$trayPath; ProcessId=1; CreationDate=$global:stamp}
    }
    if ($global:serve) {
        [pscustomobject]@{Name='ollama.exe'; ExecutablePath=$exePath; ProcessId=2; CommandLine="`"$exePath`" serve";
            CreationDate=$global:stamp; ParentProcessId=$global:parentId}
    }
}
function Get-Process {
    [CmdletBinding()]param($Id,$Name)
    if (($Id -eq 1 -or $Name -eq 'ollama app') -and $global:tray) {
        [pscustomobject]@{Id=1;Path=$trayPath;StartTime=$global:stamp}
    }
    if ($Id -eq 2 -and $global:serve) {
        [pscustomobject]@{Id=2;Path=$exePath;StartTime=$global:stamp}
    }
}
function Get-NetTCPConnection {
    [CmdletBinding()]param()
    if ($global:serve) {
        [pscustomobject]@{OwningProcess=2;State='Listen';LocalPort=11434;LocalAddress=$global:binding}
        if ($global:busy) { [pscustomobject]@{OwningProcess=2;State='Established';LocalPort=11434} }
    }
}
function Invoke-RestMethod($Uri,$TimeoutSec,$Proxy) {
    if (-not $global:serve) { throw 'server is stopped' }
    if ($Uri.EndsWith('/version')) { return @{version=$global:installed} }
    if ($Uri.EndsWith('/ps')) { return @{models=@(@{name='qwen3:4b'})} }
    throw 'Unexpected API call'
}
function Stop-Process($InputObject) {
    if ($InputObject.Id -eq 1) { $global:tray=$false }
    elseif ($InputObject.Id -eq 2) { $global:serve=$false }
    else { throw 'Unexpected process stop' }
}
function Wait-Process { [CmdletBinding()]param($InputObject,$Timeout) }
function New-CimInstance { param($ClassName,[switch]$ClientOnly,$Property); return $Property }
function Invoke-CimMethod($ClassName,$MethodName,$Arguments) {
    if ($global:tray -or $global:serve) { throw 'Restart attempted with an existing process' }
    if ($ClassName -ne 'Win32_Process' -or $MethodName -ne 'Create' -or
        $Arguments.ProcessStartupInformation.ShowWindow -ne 0) { throw 'Not a hidden detached launch' }
    $encoded=($Arguments.CommandLine -split ' ')[-1]
    $command=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($encoded))
    if ($command -notmatch '\$env:OLLAMA_HOST=''([^'']+):11434''; .+ serve \*> ') { throw 'Bad launch command' }
    $global:binding=$Matches[1]
    if ($command -notlike '*server-held.log*') { throw 'Missing held server log' }
    $global:parentId=21
    $global:launches++
    $global:serve=$true
    $global:busy=$false
    @{ReturnValue=0; ProcessId=21}
}
function Start-Sleep { throw 'Stub server did not become ready' }
function Start-Process($FilePath) {
    if ($FilePath -ne $trayPath -or $global:serve -or -not (Test-Path $startupPath)) { throw 'Invalid tray restart' }
    $global:tray=$true
}
function Assert-Refused($Action,$Message,[switch]$Lan) {
    try {
        & "$PSScriptRoot/ollama-hold.ps1" $Action -Lan:$Lan
        throw 'Expected an Ollama hold error'
    } catch {
        if ($_.Exception.Message -notlike "*$Message*") { throw }
    }
}
$global:installed='0.40.27'
Assert-Refused on 'does not match expected'
$global:installed='0.40.26'
Assert-Refused on 'established client connections'
if (-not $global:tray -or -not (Test-Path $startupPath)) { throw 'Changed state on refusal' }

& "$PSScriptRoot/ollama-hold.ps1" on -Force
if ($global:binding -ne '127.0.0.1' -or $global:tray -or (Test-Path $startupPath)) { throw 'Failed to hold on loopback' }
& "$PSScriptRoot/ollama-hold.ps1" on
if ($global:launches -ne 1) { throw 'Repeated hold restarted the server' }
Set-Content -LiteralPath $startupPath 'different shortcut'
Assert-Refused on 'Both Ollama shortcuts exist'
if ((Get-Content -Raw -LiteralPath $heldPath) -ne 'fake shortcut') { throw 'Held shortcut was overwritten' }
Remove-Item -LiteralPath $startupPath
& "$PSScriptRoot/ollama-hold.ps1" on -Lan
if ($global:binding -ne '0.0.0.0' -or $global:launches -ne 2) { throw 'LAN listener missing' }
if ($env:OLLAMA_HOST -ne 'existing-host-value') { throw 'Parent environment changed' }
& "$PSScriptRoot/ollama-hold.ps1" status
$global:busy=$true
Assert-Refused off 'established client connections'
& "$PSScriptRoot/ollama-hold.ps1" off -Force
& "$PSScriptRoot/ollama-hold.ps1" off
if (-not $global:tray -or $global:serve -or (Test-Path $heldPath)) { throw 'Failed to restore the tray app' }
"""
    script_path = work / "fake-hold.ps1"
    script_path.write_text(script, encoding="utf-8")
    result = subprocess.run(
        [ps, "-NoProfile", "-NonInteractive", "-File", str(script_path)],
        cwd=tmp_path, capture_output=True, text=True, timeout=20,
        env={**os.environ, "APPDATA": str(appdata), "LOCALAPPDATA": str(localappdata)},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Existing firewall rules still decide who can connect" in result.stdout
    assert "qwen3:4b" in result.stdout
    assert shortcut.read_bytes() == b"fake shortcut"


def test_dashboard_without_remote_devices(tmp_path):
    import socket
    from fastapi.testclient import TestClient
    from anchorgate.api import create_app
    from anchorgate.store import Store

    db = tmp_path / 'gateway.sqlite'
    app = create_app(str(db), None, str(tmp_path), watch=False, demo_mode=True)
    store = Store(db)
    store.upsert_session(dict(session_id='local', device_id=socket.gethostname(), pid=5,
        process_name='python', client_ip='127.0.0.1', window_start=0, window_end=60,
        decision='benign', top_label='benign', probabilities={'benign':1},
        prediction_set=['benign'], outlier_score=0, model_version='test'))
    client = TestClient(app)
    assert client.get('/').status_code == 200
    devices = client.get('/api/v1/devices').json()
    assert len(devices) == 1 and devices[0]['gateway']
    assert client.get('/api/v1/sessions').json()[0]['device_id'] == devices[0]['device_id']


def test_replay_is_read_only_and_returns_stored_sessions(tmp_path):
    import sqlite3
    from fastapi.testclient import TestClient
    from anchorgate.api import create_app
    from anchorgate.store import Store
    db = tmp_path / 'recorded.sqlite'
    store = Store(db)
    store.upsert_session(dict(session_id='recorded', client_ip='127.0.0.1', window_start=10,
        window_end=70, decision='A', top_label='A', probabilities={'A':1}, prediction_set=['A'],
        outlier_score=0, model_version='demo'))
    store.conn.close()
    before = db.read_bytes()
    client = TestClient(create_app(str(db), None, str(tmp_path), replay=True))
    assert client.get('/api/v1/status').json()['replay'] is True
    assert client.get('/api/v1/sessions').json()[0]['session_id'] == 'recorded'
    assert client.post('/api/v1/detect', json={'pcap_path':'x'}).status_code == 403
    assert client.post('/api/v1/devices/example/proclog', json={'os':'Linux','device_ip':'127.0.0.1','clock_offset':0,'records':[]}).status_code == 403
    assert db.read_bytes() == before
    with pytest.raises(sqlite3.OperationalError):
        Store(db, readonly=True).conn.execute('DELETE FROM sessions')


def test_dashboard_range_and_replay_controls_exist():
    html = (ROOT / 'src/anchorgate/static/dashboard.html').read_text(encoding='utf-8')
    for value in ('1800', '21600', '86400', 'all'):
        assert f'value="{value}"' in html
    assert 'REPLAY' in html and "state.status.replay?'all':'1800'" in html
