from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import runpy
import signal
from types import SimpleNamespace

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from anchorgate import device_logger, host, legacy_attribution
from anchorgate.api import create_app
from anchorgate.capture import ClaudePcapWriter, DemoPcapWriter, demo_tcp_header
from anchorgate.config import DEMO_CLAUDE_CLIENT, DEMO_CLAUDE_HOSTS, DEVICE_PORTS, Settings, extra_device_gateways
from anchorgate.features.flows import load_pcaps
from anchorgate.features.sessions import build_sessions
from anchorgate.linux_tcp import matching_sockets
from anchorgate.netsetup import DEMO_GATEWAY
from anchorgate.rebuild import _device_clients
from anchorgate.store import Store
from anchorgate.tcp_observation import Address
from anchorgate.winpcap import _sanitize_network_frame, verify_details
from conftest import _frame, client_hello


ROOT = Path(__file__).resolve().parents[1]

@pytest.mark.parametrize("mode", ["legacy", "lifetime"])
@pytest.mark.parametrize("enabled", [False, True])
def test_device_https_reporting_and_attribution_are_opt_in(tmp_path, monkeypatch, mode, enabled):
    monkeypatch.delenv("ANCHORGATE_EXTRA_DEVICE_GATEWAYS", raising=False)
    if enabled:
        monkeypatch.setenv("ANCHORGATE_EXTRA_DEVICE_GATEWAYS", ",".join(DEMO_CLAUDE_HOSTS))
    allowed = next(iter(DEMO_CLAUDE_HOSTS))
    targets = [(DEMO_GATEWAY, 11434), (DEMO_GATEWAY, 18080), (allowed, 443),
               (DEMO_GATEWAY, 443), ("203.0.113.40", 443), (allowed, 11434)]
    connections = [(SimpleNamespace(pid=27, laddr=Address(DEMO_CLAUDE_CLIENT, 50000 + i),
                                    raddr=Address(*target)), "claude") for i, target in enumerate(targets)]
    sampler = legacy_attribution if mode == "legacy" else device_logger
    sampled = sampler.batches(DEMO_GATEWAY, 100, connections)[DEMO_CLAUDE_CLIENT]
    expected = targets[:3] if enabled else targets[:2]
    assert [(r["raddr"], r["rport"]) for r in sampled] == expected
    assert all(set(r) == {"ts", "pid", "process_name", "laddr", "lport", "raddr", "rport"} for r in sampled)

    proc = "sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n"
    for i, (remote, port) in enumerate(targets):
        ip = bytes(reversed(bytes(map(int, remote.split('.'))))).hex()
        proc += f"{i}: 11001EAC:{50000+i:04x} {ip}:{port:04x} 01 00:00 00:00 00 1000 0 {i+8}\n"
    sockets = matching_sockets(proc, 4, DEMO_GATEWAY, set(DEVICE_PORTS), extra_device_gateways())
    assert [(remote.ip, remote.port) for _, _, remote in sockets] == expected

    db = tmp_path / "recording.db"
    app = create_app(str(db), None, str(tmp_path), watch=False)
    with TestClient(app, client=(DEMO_CLAUDE_CLIENT, 50000)) as client:
        route = "/api/v1/devices/claude-code/proclog"
        if mode == "lifetime":
            sampled = [dict(r, seen_until=101) for r in sampled]
        batch = dict(os="Linux", device_ip=DEMO_CLAUDE_CLIENT, clock_offset=0, records=sampled)
        assert client.post(route, json=batch).json() == {"accepted": len(expected)}
        for remote in ["203.0.113.40", DEMO_GATEWAY] + ([] if enabled else [allowed]):
            rejected = dict(batch, records=[dict(sampled[0], raddr=remote, rport=443)])
            assert client.post(route, json=rejected).status_code == 422
    with closing(Store(db, readonly=True).conn) as connection:
        rows = [dict(r) for r in connection.execute("SELECT * FROM device_connections ORDER BY rowid")]
    assert [(r["raddr"], r["rport"]) for r in rows] == expected
    assert all(r["seen_until"] == (101 if mode == "lifetime" else None) for r in rows)

    forbidden = dict(rows[0], raddr="203.0.113.40", rport=443, lport=50004)
    packets = pd.DataFrame([dict(ts=100.5, client_ip=DEMO_CLAUDE_CLIENT, client_port=50000 + i,
                                 server_ip=ip, server_port=port, pid=0, process_name="unknown")
                            for i, (ip, port) in enumerate(targets)])
    attributed = host.attribute_device_packets(packets, [*rows, forbidden],
                                               [{"ip": DEMO_CLAUDE_CLIENT, "device_id": "claude-code"}],
                                               "gateway", mode, extra_gateways=extra_device_gateways())
    assert list(attributed.process_name) == ["claude"] * len(expected) + ["unknown"] * (6 - len(expected))
    assert _device_clients(packets.iloc[2:5], extra_device_gateways()) == ({DEMO_CLAUDE_CLIENT} if enabled else set())


def test_claude_and_header_only_rotations_preserve_windows(tmp_path):
    alias, sni = next(iter(DEMO_CLAUDE_HOSTS.items()))
    marker = b"test-content-in-plaintext"
    hello = client_hello(sni)
    https = ClaudePcapWriter(tmp_path)
    headers = DemoPcapWriter(tmp_path)
    for writer, sanitize, ts, frame in (
        (https, _sanitize_network_frame, 59, _frame(DEMO_CLAUDE_CLIENT, alias, 51000, 443, hello + marker)),
        (https, _sanitize_network_frame, 60, _frame(alias, DEMO_CLAUDE_CLIENT, 443, 51000, marker)),
        (headers, demo_tcp_header, 61, _frame("172.30.0.11", DEMO_GATEWAY, 51000, 11434, marker)),
    ):
        writer.write_header(ts * 1_000_000_000, sanitize(frame, len(frame)), len(frame))
    https.close()
    headers.close()
    paths = list(tmp_path.glob("*.pcap"))
    assert len(paths) == 3
    assert verify_details(tmp_path)["failures"] == 0
    assert all(marker not in file.read_bytes() for file in paths)
    settings = Settings(window_s=60, ai_endpoints=[f"{DEMO_GATEWAY}:11434"])
    packets = load_pcaps(paths, settings.tls_ports)
    assert set(packets.loc[packets.server_port == 443, "sni"]) == {sni}
    assert list(packets.sort_values("ts")["size"]) == [len(hello + marker), len(marker), len(marker)]
    sessions = build_sessions(packets, settings)
    assert set(zip(sessions.client_ip, sessions.window_start, sessions.n_packets)) == {
        (DEMO_CLAUDE_CLIENT, 0, 1), (DEMO_CLAUDE_CLIENT, 60, 1), ("172.30.0.11", 60, 1),
    }


class FakeChild:
    pid = 4242

    def __init__(self):
        self.code = None
        self.signals = []
        self.on_poll = lambda: None

    def poll(self):
        self.on_poll()
        return self.code

    def send_signal(self, sent):
        self.signals.append(sent)
        if self.code is None:
            self.code = 0

    def wait(self, timeout=None):
        return self.code


@pytest.mark.parametrize("case", ["relay_while_running", "relay_before_ready", "relay_at_shutdown", "claude_capture"])
def test_only_the_optional_relay_may_exit(tmp_path, monkeypatch, caplog, case):
    """A dead Claude relay is logged once and dropped; any other dead child still fails the gateway."""
    run = runpy.run_path(str(ROOT / "docker/demo/gateway/gateway.py"))["run"]
    scope = run.__globals__
    model = tmp_path / "model.joblib"
    model.touch()
    monkeypatch.setenv("ANCHORGATE_EXTRA_DEVICE_GATEWAYS", ",".join(DEMO_CLAUDE_HOSTS))
    handlers = {}
    monkeypatch.setattr(signal, "signal", handlers.__setitem__)
    children = {name: FakeChild() for name in ("sink", "serve", "capture", "claude-capture", "claude-gateway")}
    relay = children["claude-gateway"]
    loops = []

    def tick():
        if not (tmp_path / "capture.pid").exists():
            return
        loops.append(None)
        if len(loops) == 1:
            if case == "claude_capture":
                children["claude-capture"].code = 1
            elif case != "relay_before_ready":
                relay.code = 3
            if case == "relay_at_shutdown":
                handlers[signal.SIGTERM]()
        elif len(loops) == 4:
            handlers[signal.SIGTERM]()

    children["sink"].on_poll = tick

    def launch(name, *args, ready=None, **_):
        if name == "capture" and "--claude-https" in args:
            name = "claude-capture"
        if name == "claude-gateway" and case == "relay_before_ready":
            relay.code = 3
        elif ready is not None:
            ready.set()
        return children[name]

    for key, value in {
        "DATA": tmp_path, "PCAPS": tmp_path / "pcap", "PROCLOG": tmp_path / "proclog",
        "CAPTURE_PID": tmp_path / "capture.pid", "MODEL": model, "_launch": launch,
        "setup_demo_gateway": lambda: ("lab", "192.168.65.254"),
        "_ollama_version": lambda: None, "_serve_status": lambda: {"model_loaded": True},
    }.items():
        monkeypatch.setitem(scope, key, value)
    fatal = case == "claude_capture"
    assert run() == int(fatal)
    record = json.loads((tmp_path / "run.json").read_text())
    assert record["exit_status"] == int(fatal)
    assert record.get("claude_gateway_exit_status") == (None if fatal else 3)
    assert caplog.text.count("claude-gateway exited unexpectedly") == int(not fatal)
    assert "incomplete recording" not in caplog.text
    # The others are stopped at shutdown; a relay that already exited is not signalled.
    assert bool(relay.signals) == fatal
    assert all(children[name].signals for name in ("sink", "serve", "capture"))
