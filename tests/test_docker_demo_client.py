import os
from pathlib import Path
import re
import runpy
import shutil
import sqlite3
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "docker/demo/client"
COMMAND = runpy.run_path(str(CLIENT / "demo-run"))["command"]


@pytest.mark.parametrize("role", ["A", "B", "C", "L1", "L2", "L3"])
def test_demo_run_command(role):
    lookalike = role.startswith("L")
    # Without --model a look-alike picks its model at random.
    tail = ["--subtype", role] if lookalike else []
    for args, seconds in (([], "600"), (["30"], "30"), (["3600"], "3600")):
        assert COMMAND(args, role, "172.30.0.2") == [
            "lab-client", "--role", "L" if lookalike else role,
            "--target-host", "172.30.0.2", "--model", "qwen3:4b", "--run-seconds", seconds, *tail,
        ]


def test_ollama_cli_pin_matches_recording_version():
    expected = (ROOT / "docker/demo/ollama-version.txt").read_text().strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", expected)
    assert f"ARG OLLAMA_VERSION={expected}" in (CLIENT / "Dockerfile").read_text().splitlines()


@pytest.mark.parametrize("args", [
    ["29"], ["3601"], ["30.0"], ["-30"], ["+30"], [" 30"], ["３０"], ["--role", "A"],
    ["600", "--model"], [""],
])
def test_demo_run_rejects_arguments(args):
    with pytest.raises(SystemExit, match="integer from 30 to 3600"):
        COMMAND(args, "A", "172.30.0.2")


@pytest.mark.parametrize("role", [None, "", "L", "benign"])
def test_demo_run_requires_an_emulator_service(role):
    with pytest.raises(SystemExit, match="requires an emulator service"):
        COMMAND([], role, "172.30.0.2")


def test_client_image_user_and_copy_scope():
    dockerfile = (CLIENT / "Dockerfile").read_text()
    assert [line for line in dockerfile.splitlines() if line.startswith("USER ")] == ["USER agent"]
    assert "useradd --uid 1000" in dockerfile
    assert "COPY --from=ollama /bin/ollama /usr/local/bin/ollama" in dockerfile
    copy_lines = [line for line in dockerfile.splitlines() if line.startswith("COPY ")]
    assert len(copy_lines) == 5
    assert all(not any(item in line for item in (" data/", ".env", ".joblib", ".git", ".venv")) for line in copy_lines)
    assert "scikit-learn" not in (CLIENT / "requirements.txt").read_text()


@pytest.mark.parametrize("shell", ["powershell", "pwsh"])
@pytest.mark.parametrize(("guard", "error"), [
    ("docker", "Docker command failed"),
    ("state", "existing solo or LAN demo"),
    ("port", "8080 is already in use"),
    ("model", "Model bundle not found"),
    ("tags", "Ollama does not have"),
    ("warm", "did not finish loading"),
    ("loaded", "did not list"),
])
def test_start_preflight_guards(tmp_path, guard, error, shell):
    ps = shutil.which(shell)
    if not ps:
        pytest.skip("PowerShell unavailable")
    work = tmp_path / "scripts/win"
    work.mkdir(parents=True)
    for name in ("docker-demo.ps1", "ollama-demo.ps1", "demo-python.ps1"):
        shutil.copy(ROOT / "scripts/win" / name, work)
    pin = tmp_path / "docker/demo/ollama-version.txt"
    pin.parent.mkdir(parents=True)
    shutil.copy(ROOT / "docker/demo/ollama-version.txt", pin)
    if guard == "state":
        state = tmp_path / "data/demo-active/state.json"
        state.parent.mkdir(parents=True)
        state.write_text("{}")
    elif guard in {"tags", "warm", "loaded"}:
        bundle = tmp_path / "data/models/docker-candidate-b.joblib"
        bundle.parent.mkdir(parents=True)
        bundle.touch()
    (tmp_path / "docker.ps1").write_text(
        "if ($args[0] -ne 'info') { throw 'Compose called before preflight passed' }\n"
        "$global:LASTEXITCODE = [int]($env:DEMO_GUARD -eq 'docker')\n"
    )
    script = r"""
$ErrorActionPreference='Stop'
function New-Object {
    $socket=[pscustomobject]@{}
    $socket | Add-Member ScriptMethod Dispose {}
    $socket | Add-Member ScriptMethod Connect {
        if ($env:DEMO_GUARD -ne 'port') {
            throw [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::ConnectionRefused)
        }
    }
    $socket
}
function Get-Process { [CmdletBinding()]param($Name); return @{Name='ollama app'} }
function Invoke-RestMethod($Uri,$TimeoutSec,$Method,$ContentType,$Body,$Proxy) {
    if ($Uri.EndsWith('/version')) { return @{version='0.40.99'} }
    if ($Uri.EndsWith('/tags')) {
        if ($env:DEMO_GUARD -eq 'tags') { return @{models=@()} }
        return @{models=@(@{name='qwen3:4b'})}
    }
    if ($Uri.EndsWith('/generate')) {
        $request=$Body | ConvertFrom-Json
        if ($request.keep_alive -ne '30m') { throw 'Incorrect keep_alive' }
        return @{done=($env:DEMO_GUARD -ne 'warm')}
    }
    if ($Uri.EndsWith('/ps')) { return @{models=@()} }
    throw "Unexpected endpoint $Uri"
}
& ./scripts/win/docker-demo.ps1 start
"""
    result = subprocess.run(
        [ps, "-NoProfile", "-NonInteractive", "-Command", script],
        cwd=tmp_path, capture_output=True, text=True, timeout=15,
        env={**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "DEMO_GUARD": guard,
             "ANCHORGATE_DEMO_MODEL": ""},
    )
    assert result.returncode != 0
    assert error in result.stderr, result.stdout + result.stderr
    if guard in {"tags", "warm", "loaded"}:
        assert "Running Ollama 0.40.99 differs from expected 0.40.26" in result.stdout
        assert "ollama app.exe is running and can update Ollama" in result.stdout


FAKE_STACK = r"""
$ErrorActionPreference='Stop'
function docker {
    $line=$args -join ' '
    Add-Content -LiteralPath $env:FAKE_LOG -Value $line
    if ($line -like '* up -d') {
        Add-Content -LiteralPath $env:FAKE_LOG -Value "model=$env:ANCHORGATE_DEMO_MODEL_FILE"
    }
    $global:LASTEXITCODE=0
    if ($line -like 'inspect *') { return 'healthy' }
    if ($line -like 'ps -a -q --filter *') { if ($env:FAKE_CLAUDE_EXISTS) { return 'claude-id' }; return }
    if ($line -like 'cp *:/data/. *') { Copy-Item -Recurse -Path "$env:FAKE_DATA/*" -Destination $args[2]; return }
    if ($line -like 'cp *') { New-Item -ItemType Directory -Path $args[2] | Out-Null; return }
    if ($line -like '* ps --services --status running') { return $env:FAKE_RUNNING -split ',' }
    if ($line -like '*--profile recording ps -a -q lookalike-l1 lookalike-l3') { return }
    if ($line -match ' ps( -a)? -q (\S+)$') { return "id-$($Matches[2])" }
}
function git { $global:LASTEXITCODE=0; return $env:FAKE_GIT_DIR }
function Start-Sleep {}
function Get-Process { [CmdletBinding()]param($Name) }
function New-Object {
    $socket=[pscustomobject]@{}
    $socket | Add-Member ScriptMethod Dispose {}
    $socket | Add-Member ScriptMethod Connect {
        throw [Net.Sockets.SocketException]::new([int][Net.Sockets.SocketError]::ConnectionRefused)
    }
    $socket
}
function Invoke-RestMethod($Uri,$TimeoutSec,$Method,$ContentType,$Body,$Proxy) {
    if ($Uri.EndsWith('/version')) { return @{version='0.40.26'} }
    if ($Uri.EndsWith('/tags') -or $Uri.EndsWith('/ps')) { return @{models=@(@{name='qwen3:4b'})} }
    if ($Uri.EndsWith('/generate')) { return @{done=$true} }
    if ($Uri.EndsWith('/status')) { return @{model_loaded=$true;model_version='fake-version'} }
    return @()
}
$switches=@{}
foreach ($name in ($env:FAKE_SWITCHES -split ',' | Where-Object { $_ })) { $switches[$name]=$true }
foreach ($action in ($env:FAKE_ACTIONS -split ',')) {
    Add-Content -LiteralPath $env:FAKE_LOG -Value "== $action"
    try { & ./scripts/win/docker-demo.ps1 $action @switches }
    finally {
        if ($env:ANCHORGATE_DEMO_MODEL_FILE -ne 'incoming-mount') { throw 'Model mount environment was not restored' }
    }
}
"""


def run_fake_launcher(tmp_path, shell, switches, actions, claude_exists=False, model_override=""):
    """Run the launcher with every Docker, Ollama and socket call replaced by a PowerShell function."""
    ps = shutil.which(shell)
    git_dir = Path(sys.prefix).parent / ".git"
    if not ps or not (git_dir.parent / ".venv/Scripts/python.exe").is_file():
        pytest.skip("PowerShell or the Windows virtual environment is unavailable")
    (tmp_path / "scripts/win").mkdir(parents=True)
    for name in ("docker-demo.ps1", "ollama-demo.ps1", "demo-python.ps1"):
        shutil.copy(ROOT / "scripts/win" / name, tmp_path / "scripts/win")
    for source, target in (("docker/demo/ollama-version.txt", "docker/demo/ollama-version.txt"),):
        (tmp_path / target).parent.mkdir(parents=True)
        shutil.copy(ROOT / source, tmp_path / target)
    # Stands in for the payload check; the read-only database check runs for real.
    package = tmp_path / "src/anchorgate"
    package.mkdir(parents=True)
    (package / "__init__.py").touch()
    (package / "cli.py").write_text("print('fake verify')\n")
    (tmp_path / "data/models").mkdir(parents=True)
    (tmp_path / "data/models/stage-i-hosted-candidate.joblib").touch()
    (tmp_path / "data/models/docker-candidate-b.joblib").touch()
    (tmp_path / "alternate model.joblib").touch()
    recording = tmp_path / "gateway-data"
    (recording / "pcap").mkdir(parents=True)
    database = sqlite3.connect(recording / "demo-fake.sqlite")
    database.execute("CREATE TABLE sessions (id)")
    database.execute("INSERT INTO sessions VALUES (1)")
    database.commit()
    database.close()
    clients = ["opencode", "ollama-chat", "emulator-a", "emulator-b", "emulator-c", "lookalike-l2",
               "lookalike-l1", "lookalike-l3", "claude-code"]
    log = tmp_path / "docker.log"
    env = {**os.environ, "FAKE_LOG": str(log), "FAKE_DATA": str(recording), "FAKE_GIT_DIR": str(git_dir),
           "FAKE_RUNNING": ",".join(clients), "FAKE_SWITCHES": ",".join(switches),
           "FAKE_ACTIONS": ",".join(actions), "FAKE_CLAUDE_EXISTS": "1" if claude_exists else "",
           "ANCHORGATE_DEMO_MODEL": model_override, "ANCHORGATE_DEMO_MODEL_FILE": "incoming-mount"}
    result = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", FAKE_STACK],
                            cwd=tmp_path, capture_output=True, text=True, timeout=60, env=env)
    return result, log.read_text(encoding="utf-8-sig").splitlines()


@pytest.mark.parametrize("shell", ["powershell", "pwsh"])
@pytest.mark.parametrize("switches", [[], ["ClaudeCode"], ["Recording", "ClaudeCode"]])
def test_launcher_claude_code_switch(tmp_path, shell, switches):
    enabled = "ClaudeCode" in switches
    result, lines = run_fake_launcher(tmp_path, shell, switches, ["build", "start", "status", "stop"],
                                      claude_exists=enabled)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"model={tmp_path / 'data/models/docker-candidate-b.joblib'}" in lines
    assert result.stdout.count("model_version: fake-version") == 2
    files = "compose -f docker-compose.demo.yml "
    if enabled:
        files += "-f docker-compose.claude.yml "
    files += "-p anchorgate-demo "
    # The recording guard of a stop without -Recording names only the base file.
    composed = [line for line in lines if line.startswith("compose ") and not line.endswith("lookalike-l1 lookalike-l3")]
    assert composed and all(line.startswith(files) for line in composed), composed
    assert not [line for line in lines if "volume rm" in line or "volume prune" in line or ".claude " in line]
    assert files + ("--profile recording " if "Recording" in switches else "") + "down --volumes" in lines
    copies = [line for line in lines if line.startswith("cp id-claude-code:")]
    creates = [line for line in lines if line.startswith("volume ")]
    if enabled:
        assert [line.split()[1] for line in copies] == [
            "id-claude-code:/home/agent/anchors", "id-claude-code:/home/agent/device-log"]
        assert creates == ["volume create anchorgate-demo-claude-login"]
        assert lines.index(creates[0]) < next(i for i, line in enumerate(lines) if line.endswith(" up -d"))
        assert "docker exec -it claude-code claude" in result.stdout
        assert "claude-code" in next(line for line in composed if " stop opencode " in line)
    else:
        assert not copies and not creates
        assert "claude-code" not in result.stdout
        assert [line for line in lines if "claude-code" in line] == [
            "ps -a -q --filter label=com.docker.compose.project=anchorgate-demo "
            "--filter label=com.docker.compose.service=claude-code"]


@pytest.mark.parametrize("shell", ["powershell", "pwsh"])
@pytest.mark.parametrize("switches", [[], ["Recording"]])
def test_launcher_stop_refuses_to_leave_claude_code_behind(tmp_path, shell, switches):
    result, lines = run_fake_launcher(tmp_path, shell, switches, ["stop"], claude_exists=True)
    assert result.returncode != 0
    assert "stop -ClaudeCode" in result.stderr.replace("\n", "").replace("\r", "")
    assert not [line for line in lines if " stop " in line or " down " in line or line.startswith("cp ")]


@pytest.mark.parametrize("absolute", [False, True])
def test_start_mounts_bundle_override(tmp_path, absolute):
    model = tmp_path / "alternate model.joblib"
    result, lines = run_fake_launcher(tmp_path, "powershell", [], ["start"],
                                      model_override=str(model) if absolute else model.name)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"model={model}" in lines
    assert f"Model file: {model}" in result.stdout


def test_missing_override_blocks_start_but_allows_stop(tmp_path):
    result, lines = run_fake_launcher(tmp_path / "start", "powershell", [], ["start"],
                                      model_override="missing.joblib")
    assert result.returncode != 0 and "Model bundle not found" in result.stderr
    assert not any(line.endswith(" up -d") for line in lines)
    result, lines = run_fake_launcher(tmp_path / "stop", "powershell", [], ["stop"],
                                      model_override="missing.joblib")
    assert result.returncode == 0, result.stdout + result.stderr
    assert any(line.endswith(" down --volumes") for line in lines)


def test_files_copied_into_linux_images_keep_lf_line_endings():
    """A CRLF shebang line makes the container exit with "No such file or directory"."""
    rules = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert "docker/demo/** text eol=lf" in rules
