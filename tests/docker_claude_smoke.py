"""Opt-in live Docker smoke test. Requires a built demo, local Ollama and a model."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from urllib.request import urlopen
from uuid import uuid4

from docker_claude_fixture import HOSTS, MARKER


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).with_name("docker_claude_fixture.py").resolve()
BASE = ("compose", "-p", "anchorgate-demo", "-f", "docker-compose.demo.yml")
CLAUDE = (*BASE, "-f", "docker-compose.claude.yml")
CLIENTS = ("opencode", "ollama-chat", "emulator-a", "emulator-b", "emulator-c", "lookalike-l2")
CLAUDE_CLIENT = "claude-code"
DASHBOARD = "http://127.0.0.1:8080/api/v1"


def docker(*args, quiet=False):
    completed = subprocess.run(["docker", *map(str, args)], cwd=ROOT, capture_output=True,
                               text=True, encoding="utf-8", errors="replace", timeout=125)
    if completed.returncode:
        raise RuntimeError(f"Docker {args[:3]} returned {completed.returncode}\n{completed.stdout}{completed.stderr}")
    if completed.stdout.strip() and not quiet:
        print(completed.stdout.strip(), flush=True)
    return completed.stdout.strip()


def wait_for(probe, description, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = probe()
        if result:
            return result
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {description}")


def api(path: str):
    with urlopen(f"{DASHBOARD}/{path}", timeout=3) as response:
        return json.load(response)


def config_file(output: Path, volume: str) -> Path:
    file = output / "mock-compose.json"
    mount = {"type": "bind", "source": FIXTURE.as_posix(), "target": "/test.py", "read_only": True}
    file.write_text(json.dumps({
        "services": {
            "gateway": {"entrypoint": ["python", "/test.py", "gateway"], "volumes": [mount],
                        "environment": {"T7_MOCK_DNS": "${T7_MOCK_DNS:-online}"},
                        "extra_hosts": {host: "172.31.78.10" for host in HOSTS}},
            "mock-upstream": {"image": "anchorgate-demo-gateway", "container_name": "anchorgate-demo-mock-upstream",
                              "entrypoint": ["python", "/test.py", "server"], "volumes": [mount],
                              "networks": {"wan": {"ipv4_address": "172.31.78.10"}}},
        },
        "networks": {"wan": {"ipam": {"config": [{"subnet": "172.31.78.0/24"}]}}},
        "volumes": {"claude-login": {"name": volume}},
    }), encoding="utf-8")
    return file


def blocked(container: str, *destinations: str) -> None:
    docker("exec", container, "python", "/tmp/t7-fixture.py", "block", *destinations)


def archive(compose: tuple, output: Path) -> None:
    docker(*compose, "stop", *CLIENTS, CLAUDE_CLIENT)
    docker(*compose, "stop", "gateway")
    output.mkdir()
    docker("cp", "gateway:/data/.", output)
    for client in (*CLIENTS, CLAUDE_CLIENT):
        target = output / client
        target.mkdir()
        for folder in ("anchors", "device-log"):
            docker("cp", f"{client}:/home/agent/{folder}", target / folder)
    subprocess.run([sys.executable, "-m", "anchorgate.cli", "verify-no-payload", "--pcap-dir", str(output / "pcap")],
                   check=True, cwd=ROOT, timeout=30)
    files = [path for path in output.rglob("*") if path.is_file()]
    assert all(MARKER not in path.read_bytes() for path in files)
    assert list((output / "pcap").glob("demo-claude_*.pcap"))
    assert list((output / "pcap").glob("demo-ipv4_*.pcap"))
    print(f"PASS marker absent from {len(files)} archived files across both capture streams", flush=True)


def ollama_check() -> None:
    docker("exec", "ollama-chat", "python", "-c",
           "import json,urllib.request; assert json.load(urllib.request.urlopen('http://172.30.0.2:11434/api/version', timeout=2))['version']; print('PASS local Ollama via gateway')")


# The mock relay runs as "python /test.py <lab> <host>"; the supervisor as "python /test.py gateway".
KILL_RELAY = """
import glob, os, signal
for path in glob.glob('/proc/[0-9]*/cmdline'):
    argv = open(path, 'rb').read().split(b'\\0')
    if argv[1:2] == [b'/test.py'] and argv[2] != b'gateway':
        os.kill(int(path.split('/')[2]), signal.SIGKILL)
"""


def relay_exit_check() -> None:
    docker("exec", "gateway", "python", "-c", KILL_RELAY)
    wait_for(lambda: "claude-gateway exited unexpectedly" in docker("logs", "gateway", quiet=True), "relay exit log")
    time.sleep(2)
    assert docker("inspect", "--format", "{{.State.Running}}", "gateway", quiet=True) == "true"
    docker("exec", "gateway", "python", "/app/gateway.py", "--healthcheck")
    assert api("status")["model_loaded"]
    ollama_check()
    assert docker("logs", "gateway", quiet=True).count("claude-gateway exited unexpectedly") == 1
    print("PASS relay exit logged once; gateway, Ollama path and dashboard keep running", flush=True)


def main() -> None:
    existing = docker("ps", "-aq", "--filter", "label=com.docker.compose.project=anchorgate-demo", quiet=True)
    if existing:
        raise SystemExit("Stop the existing anchorgate-demo project before running this check")
    volumes = docker("volume", "ls", "--format", "{{.Name}}", "--filter", "name=anchorgate-demo_recording", quiet=True)
    if "anchorgate-demo_recording" in volumes.splitlines():
        raise SystemExit("Archive the existing anchorgate-demo recording volume before running this check")
    if not Path(os.environ["ANCHORGATE_DEMO_MODEL_FILE"]).is_file():
        raise SystemExit("ANCHORGATE_DEMO_MODEL_FILE must point to the local model")
    os.environ["ANCHORGATE_ATTRIBUTION"] = "both"
    (ROOT / "data").mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(prefix="t7-smoke-", dir=ROOT / "data"))
    volume = f"anchorgate-demo-t7-login-{uuid4().hex[:8]}"
    mock = (*CLAUDE, "-f", config_file(output, volume))
    aliases = tuple(f"{ip},443" for ip in HOSTS.values())
    try:
        docker(*BASE, "up", "-d", "--no-build", "--wait", "--wait-timeout", "90")
        assert set(docker(*BASE, "ps", "--services").splitlines()) == {"gateway", *CLIENTS}
        assert "claude-https" not in docker("logs", "gateway", quiet=True)
        docker("cp", FIXTURE, "opencode:/tmp/t7-fixture.py")
        blocked("opencode", *aliases, "172.30.0.2,443")
        ollama_check()
        print("PASS standard stack and original capture mode", flush=True)
        docker(*BASE, "down", "--volumes")

        docker("volume", "create", volume)
        docker(*mock, "up", "-d", "--no-build", "mock-upstream")
        wait_for(lambda: "mock HTTPS ready" in docker("logs", "anchorgate-demo-mock-upstream", quiet=True), "mock TLS")
        docker(*mock, "up", "-d", "--no-build", "--wait", "--wait-timeout", "90")
        wait_for(lambda: docker("logs", "gateway", quiet=True).count(":443 ready") == 2, "both gateway aliases")
        docker("exec", CLAUDE_CLIENT, "claude", "--version")
        docker("exec", CLAUDE_CLIENT, "sh", "-c", "test -w \"$CLAUDE_CONFIG_DIR\" && touch \"$CLAUDE_CONFIG_DIR/t7-volume-sentinel\"")
        docker("cp", "anchorgate-demo-mock-upstream:/tmp/mock.crt", output / "mock.crt")
        docker("cp", output / "mock.crt", f"{CLAUDE_CLIENT}:/tmp/mock.crt")
        with ThreadPoolExecutor() as pool:
            list(pool.map(lambda client: docker("cp", FIXTURE, f"{client}:/tmp/t7-fixture.py"), (*CLIENTS, CLAUDE_CLIENT)))
            list(pool.map(lambda client: blocked(client, *aliases), CLIENTS))
        blocked(CLAUDE_CLIENT, "1.1.1.1,443", "2606:4700:4700::1111,443", "8.8.8.8,53",
                "172.30.0.2,443", "172.30.0.2,11434", "172.30.0.2,18080", "172.30.0.21,80", "172.30.0.22,80")
        docker("exec", CLAUDE_CLIENT, "python", "/tmp/t7-fixture.py", "dns")
        ollama_check()
        docker("exec", CLAUDE_CLIENT, "python", "/tmp/t7-fixture.py", "client")

        def session_visible():
            rows = [s for s in api("sessions") if s["device_id"] == CLAUDE_CLIENT and s["process_name"] == "claude"]
            names = sorted({host for s in rows for host in HOSTS if host in s["provider"]})
            return names if set(names) == HOSTS.keys() else None

        names = wait_for(session_visible, "dashboard sessions for both Claude SNI names", timeout=75)
        print(f"PASS dashboard device={CLAUDE_CLIENT}, process=claude, SNI={','.join(names)}", flush=True)
        docker(*mock, "stop", "mock-upstream")
        wait_for(lambda: docker("logs", "gateway", quiet=True).count(":443 closed (unreachable)") == 2,
                 "upstream loss closing both aliases")
        blocked(CLAUDE_CLIENT, *aliases)
        print("PASS refresh closes both HTTPS aliases after upstream loss", flush=True)
        relay_exit_check()
        archive(mock, output / "archive")
        recorded = json.loads((output / "archive" / "run.json").read_text(encoding="utf-8"))
        assert (recorded["exit_status"], recorded["claude_gateway_exit_status"]) == (0, -9)
        assert recorded["ollama_version_start"] and recorded["ollama_version_stop"]
        print("PASS clean archive after relay exit; run.json records it", flush=True)
        docker(*mock, "down", "--volumes")
        docker("volume", "inspect", volume, quiet=True)

        os.environ["T7_MOCK_DNS"] = "offline"
        docker(*mock, "up", "-d", "--no-build", "--wait", "--wait-timeout", "90", "gateway", *CLIENTS, CLAUDE_CLIENT)
        wait_for(lambda: docker("logs", "gateway", quiet=True).count(":443 closed (no usable IPv4 DNS result)") == 2,
                 "offline closure on both aliases")
        docker("exec", CLAUDE_CLIENT, "sh", "-c", "test -f \"$CLAUDE_CONFIG_DIR/t7-volume-sentinel\"")
        docker("cp", FIXTURE, f"{CLAUDE_CLIENT}:/tmp/t7-fixture.py")
        blocked(CLAUDE_CLIENT, *aliases)
        ollama_check()
        assert api("status")["model_loaded"]
        print("PASS offline start, both HTTPS aliases closed, login volume survives down --volumes", flush=True)
        print(f"Verified mock archive: {output / 'archive'}", flush=True)
    finally:
        try:
            if docker("ps", "-aq", "--filter", "name=^/gateway$", quiet=True):
                print(docker("logs", "--tail", "20", "gateway", quiet=True), flush=True)
            docker(*mock, "down", "--volumes", "--remove-orphans")
        finally:
            if volume in docker("volume", "ls", "--format", "{{.Name}}", "--filter", f"name={volume}", quiet=True).splitlines():
                docker("volume", "rm", volume)
    assert not docker("ps", "-aq", "--filter", "label=com.docker.compose.project=anchorgate-demo", quiet=True)


if __name__ == "__main__":
    main()
