"""Run the three demo processes and finish the recording before container exit."""
from __future__ import annotations

import json
import logging
import os
import platform
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from collections.abc import Callable
from contextlib import closing
from datetime import datetime, timezone
from http.client import HTTPException
from importlib.metadata import version
from pathlib import Path

from anchorgate import __version__
from anchorgate.config import DEMO_CLAUDE_HOSTS, extra_device_gateways
from anchorgate.netsetup import DEMO_GATEWAY, setup_demo_gateway


DATA = Path("/data")
PCAPS = DATA / "pcap"
PROCLOG = DATA / "proclog"
MODEL = Path("/model.joblib")
CAPTURE_PID = Path("/run/anchorgate-demo-capture.pid")
API = "http://127.0.0.1:8080"
OLLAMA = f"http://{DEMO_GATEWAY}:11434"
CAPTURE_READY = "[capture] header-only ready "
CLAUDE_CAPTURE_READY = "[capture] claude-https ready "
CLAUDE_RELAY = Path("/app/claude_gateway.py")
LOG = logging.getLogger("gateway")
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get_json(url: str) -> dict:
    with HTTP.open(url, timeout=2) as response:
        return json.load(response)


def _serve_status() -> dict:
    return _get_json(f"{API}/api/v1/status")


def _ollama_version() -> str | None:
    try:
        reply = _get_json(f"{OLLAMA}/api/version")
    except (OSError, ValueError, HTTPException):
        return None
    value = reply.get("version") if isinstance(reply, dict) else None
    if isinstance(value, str):
        return value.strip() or None
    return None


def healthcheck() -> None:
    pid = int(CAPTURE_PID.read_text())
    stat = (Path("/proc") / str(pid) / "stat").read_text()
    if stat.rsplit(")", 1)[1].split()[0] in {"Z", "X"}:
        raise RuntimeError("capture has exited")
    if not _serve_status().get("model_loaded"):
        raise RuntimeError("serve has no model loaded")
    with socket.create_connection(("127.0.0.1", 18080), timeout=0.5):
        pass
    # Local traffic enters the same DNAT chain via OUTPUT that clients enter
    # via PREROUTING, then uses the WAN path to the Windows Ollama endpoint.
    if not _get_json(f"{OLLAMA}/api/version").get("version"):
        raise RuntimeError("Ollama did not report its version")


def _launch(name: str, *args: str, ready: threading.Event | None = None,
            ready_line: str = CAPTURE_READY, script: Path | None = None) -> subprocess.Popen:
    entry = [str(script)] if script else ["-m", "anchorgate.cli", name]
    child = subprocess.Popen(
        [sys.executable, *entry, *args],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace", start_new_session=True,
    )

    def forward_logs() -> None:
        with child.stdout as lines:
            for line in lines:
                line = line.rstrip()
                if line.startswith("["):
                    LOG.info("%s", line)
                else:
                    LOG.info("[%s] %s", name, line)
                if ready is not None and line.startswith(ready_line):
                    ready.set()

    threading.Thread(target=forward_logs, name=f"{name}-logs").start()
    return child


def _require_running(children: dict[str, subprocess.Popen]) -> None:
    for name, child in children.items():
        # The Claude relay is optional; _drop_exited_relay handles its exit.
        if name != "claude-gateway" and (code := child.poll()) is not None:
            raise RuntimeError(f"{name} exited unexpectedly (status {code})")


def _drop_exited_relay(children: dict[str, subprocess.Popen], record: dict) -> None:
    """Record an exited Claude relay once and carry on without it."""
    relay = children.get("claude-gateway")
    if relay is None or (code := relay.poll()) is None:
        return
    del children["claude-gateway"]
    LOG.error("[gateway] claude-gateway exited unexpectedly (status %s); Claude Code is unavailable, "
              "everything else keeps running", code)
    record["claude_gateway_exit_status"] = code
    _write_metadata(record)


def _wait_ready(
    name: str, probe: Callable[[], bool], children: dict[str, subprocess.Popen],
    stopping: threading.Event, timeout: float,
) -> bool:
    deadline = time.monotonic() + timeout
    while not stopping.is_set():
        _require_running(children)
        try:
            if probe():
                return True
        except (OSError, ValueError):
            pass
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{name} did not become ready in {timeout:g}s")
        stopping.wait(0.2)
    return False


def _stop(name: str, child: subprocess.Popen | None, timeout: float) -> bool:
    if child is None:
        return True
    LOG.info("[gateway] stopping %s", name)
    child.send_signal(signal.SIGINT if name == "sink" else signal.SIGTERM)
    try:
        code = child.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        LOG.error("[gateway] %s exceeded %.0fs shutdown deadline", name, timeout)
        child.kill()
        child.wait()
        return False
    if code not in (0, -signal.SIGTERM) or (name in {"capture", "claude-capture"} and code != 0):
        LOG.error("[gateway] %s exited with status %s", name, code)
        return False
    return True


def _wait_for_recording(child: subprocess.Popen, db: Path, expected: set[str]) -> None:
    if not expected:
        return
    deadline = time.monotonic() + 45
    pending = expected
    while time.monotonic() < deadline:
        _require_running({"serve": child})
        with closing(sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True, timeout=1)) as connection:
            processed = {row[0] for row in connection.execute("SELECT path FROM processed_files")}
        pending = expected - processed
        if not pending:
            LOG.info("[gateway] serve processed all %s capture files", len(expected))
            return
        time.sleep(0.25)
    raise RuntimeError(f"serve did not process {', '.join(sorted(pending))}")


def _finish_db(db: Path) -> None:
    with closing(sqlite3.connect(db, timeout=2)) as connection:
        if connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] != 0:
            raise RuntimeError("SQLite checkpoint is busy")
        if connection.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
            raise RuntimeError("SQLite did not leave WAL mode")
    if any(Path(f"{db}{suffix}").exists() for suffix in ("-wal", "-shm")):
        raise RuntimeError("SQLite sidecars remain after shutdown")


def _shutdown(children: dict[str, subprocess.Popen], db: Path, previous: set[Path]) -> bool:
    CAPTURE_PID.unlink(missing_ok=True)
    ok = _stop("claude-gateway", children.get("claude-gateway"), 5)
    ok = _stop("claude-capture", children.get("claude-capture"), 5) and ok
    ok = _stop("capture", children.get("capture"), 5) and ok
    serve = children.get("serve")
    if serve and "capture" in children:
        new_files = {str(p) for p in set(PCAPS.glob("*.pcap")) - previous}
        try:
            _wait_for_recording(serve, db, new_files)
        except (RuntimeError, sqlite3.Error) as exc:
            LOG.error("[gateway] incomplete recording: %s", exc)
            ok = False
    ok = _stop("serve", serve, 10) and ok
    if db.is_file():
        try:
            _finish_db(db)
        except (RuntimeError, sqlite3.Error) as exc:
            LOG.error("[gateway] cannot finish %s: %s", db.name, exc)
            ok = False
    return _stop("sink", children.get("sink"), 5) and ok


def _write_metadata(record: dict) -> None:
    temporary = DATA / "run.json.part"
    temporary.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    temporary.replace(DATA / "run.json")


def run() -> int:
    started = datetime.now(timezone.utc)
    stamp = started.strftime("%Y%m%dT%H%M%S%fZ")
    DATA.mkdir(parents=True, exist_ok=True)
    PCAPS.mkdir(exist_ok=True)
    PROCLOG.mkdir(exist_ok=True)
    CAPTURE_PID.unlink(missing_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(message)s", handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(DATA / f"demo-{stamp}.log", encoding="utf-8"),
    ])
    stopping = threading.Event()

    def stop(*_: object) -> None:
        stopping.set()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    children: dict[str, subprocess.Popen] = {}
    db = DATA / f"demo-{stamp}.sqlite"
    previous = set(PCAPS.glob("*.pcap"))
    record = {
        "started_at": started.isoformat(),
        "ended_at": None,
        "database": db.name,
        "host_ipv4": None,
        "ollama_version_start": None,
        "ollama_version_stop": None,
        "attribution": os.environ.get("ANCHORGATE_ATTRIBUTION", "legacy"),
        "versions": {
            "anchorgate": __version__,
            "python": platform.python_version(),
            **{name: version(name) for name in ("lightgbm", "scikit-learn", "numpy", "pandas", "joblib")},
        },
        "image": {
            "base": os.environ.get("DEMO_IMAGE_BASE"),
            "revision": os.environ.get("DEMO_IMAGE_REVISION"),
            "arch": platform.machine(),
            "kernel": platform.release(),
        },
    }
    _write_metadata(record)
    result = 0
    try:
        lab, record["host_ipv4"] = setup_demo_gateway()
        record["ollama_version_start"] = _ollama_version()
        https_gateways = extra_device_gateways()
        if https_gateways:
            if https_gateways != DEMO_CLAUDE_HOSTS.keys():
                raise RuntimeError("Claude demo requires exactly its two configured IPv4 gateway aliases")
            record["extra_device_gateways"] = sorted(https_gateways)
        _write_metadata(record)
        if not MODEL.is_file():
            raise RuntimeError(f"model file is missing at {MODEL}")
        if not stopping.is_set():
            children["sink"] = _launch("sink", "--demo")
            children["serve"] = _launch(
                "serve", "--demo", "--only-new", "--pcap-dir", str(PCAPS), "--proclog", str(PROCLOG),
                "--db", str(db), "--gateway-ip", DEMO_GATEWAY, "--model", str(MODEL),
            )
        if children and _wait_ready("serve", lambda: bool(_serve_status().get("model_loaded")), children, stopping, 60):
            ready = threading.Event()
            children["capture"] = _launch("capture", "--iface", lab, "--out-dir", str(PCAPS),
                                          "--header-only", ready=ready)
            if _wait_ready("capture", ready.is_set, children, stopping, 10):
                if https_gateways:
                    https_ready = threading.Event()
                    children["claude-capture"] = _launch(
                        "capture", "--iface", lab, "--out-dir", str(PCAPS), "--claude-https",
                        ready=https_ready, ready_line=CLAUDE_CAPTURE_READY,
                    )
                    if _wait_ready("claude capture", https_ready.is_set, children, stopping, 10):
                        relay_ready = threading.Event()
                        relay = children["claude-gateway"] = _launch(
                            "claude-gateway", lab, record["host_ipv4"], script=CLAUDE_RELAY,
                            ready=relay_ready, ready_line="[claude-gateway] relay ready ",
                        )
                        _wait_ready("claude gateway", lambda: relay_ready.is_set() or relay.poll() is not None,
                                    children, stopping, 10)
                        _drop_exited_relay(children, record)
                if not stopping.is_set():
                    CAPTURE_PID.write_text(str(children["capture"].pid), encoding="ascii")
        while not stopping.wait(0.2):
            _drop_exited_relay(children, record)
            _require_running(children)
        _require_running(children)
    except (OSError, RuntimeError, SystemExit, ValueError) as exc:
        LOG.error("[gateway] %s", exc)
        result = 1
    finally:
        _drop_exited_relay(children, record)
        if not _shutdown(children, db, previous):
            result = 1
        if record["host_ipv4"] is not None:
            record["ollama_version_stop"] = _ollama_version()
        before, after = record["ollama_version_start"], record["ollama_version_stop"]
        if before and after and before != after:
            LOG.warning("[gateway] Ollama version changed during recording (%s to %s)", before, after)
        record.update(ended_at=datetime.now(timezone.utc).isoformat(), exit_status=result)
        _write_metadata(record)
    return result


if __name__ == "__main__":
    if sys.argv[1:] == ["--healthcheck"]:
        try:
            healthcheck()
        except (OSError, RuntimeError, ValueError) as exc:
            sys.exit(f"[healthcheck] {exc}")
    else:
        sys.exit(run())
