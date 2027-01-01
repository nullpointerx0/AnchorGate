import os
from pathlib import Path
import runpy
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
CLIENT = ROOT / "docker/demo/client"
COMMAND = runpy.run_path(str(CLIENT / "demo-run"))["command"]


@pytest.mark.parametrize("role", ["A", "B", "C", "L2"])
def test_demo_run_command(role):
    expected = [
        "lab-client", "--role", "L" if role == "L2" else role,
        "--target-host", "172.30.0.2", "--model", "qwen3:4b", "--run-seconds", "600",
    ]
    if role == "L2":
        expected += ["--subtype", "L2"]
    assert COMMAND([], role, "172.30.0.2") == expected
    for seconds in ("30", "3600"):
        expected[8] = seconds
        assert COMMAND([seconds], role, "172.30.0.2") == expected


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
    shutil.copy(ROOT / "scripts/win/docker-demo.ps1", work)
    if guard == "state":
        state = tmp_path / "data/demo-active/state.json"
        state.parent.mkdir(parents=True)
        state.write_text("{}")
    elif guard in {"tags", "warm", "loaded"}:
        bundle = tmp_path / "data/models/stage-i-hosted-candidate.joblib"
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
function Invoke-RestMethod($Uri,$TimeoutSec,$Method,$ContentType,$Body) {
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
        env={**os.environ, "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"], "DEMO_GUARD": guard},
    )
    assert result.returncode != 0
    assert error in result.stderr, result.stdout + result.stderr


def test_files_copied_into_linux_images_keep_lf_line_endings():
    """A CRLF shebang line makes the container exit with "No such file or directory"."""
    rules = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
    assert "docker/demo/** text eol=lf" in rules
