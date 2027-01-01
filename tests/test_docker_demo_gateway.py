from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import runpy
from pathlib import Path

import pytest

from anchorgate import capture, netsetup
from anchorgate.features.flows import read_packets
from anchorgate.winpcap import verify_details
from conftest import _frame


CLIENT = "172.30.0.11"
GATEWAY = netsetup.DEMO_GATEWAY
MARKER = b"DEMO_HEADER_TEST_PAYLOAD"
ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("versions", "expected"), [
    ([{"version": "0.40.26"}, {"version": "0.40.27"}], ("0.40.26", "0.40.27")),
    ([ConnectionRefusedError(), {"version": "0.40.26"}], (None, "0.40.26")),
    ([{"version": "0.40.26"}, ValueError("invalid JSON")], ("0.40.26", None)),
])
def test_recording_ollama_versions(tmp_path, monkeypatch, caplog, versions, expected):
    run = runpy.run_path(str(ROOT / "docker/demo/gateway/gateway.py"))["run"]
    scope = run.__globals__
    model = tmp_path / "model.joblib"
    model.touch()
    stop_handlers = {}
    replies = iter(versions)
    result_order = []

    def get_json(url):
        assert url == f"http://{GATEWAY}:11434/api/version"
        result_order.append("version")
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def shutdown(*_):
        result_order.append("shutdown")
        return True

    def wait_ready(name, *_):
        if name == "capture":
            stop_handlers[signal.SIGTERM]()
            return False
        return True

    monkeypatch.setattr(signal, "signal", stop_handlers.__setitem__)
    for key, value in {
        "DATA": tmp_path, "PCAPS": tmp_path / "pcap", "PROCLOG": tmp_path / "proclog",
        "CAPTURE_PID": tmp_path / "capture.pid", "MODEL": model,
        "_get_json": get_json, "setup_demo_gateway": lambda: ("lab", "192.168.65.254"),
        "_launch": lambda *_args, **_kwargs: object(), "_wait_ready": wait_ready,
        "_require_running": lambda _: None, "_shutdown": shutdown,
    }.items():
        monkeypatch.setitem(scope, key, value)
    assert run() == 0
    metadata = json.loads((tmp_path / "run.json").read_text())
    assert (metadata["ollama_version_start"], metadata["ollama_version_stop"]) == expected
    assert result_order == ["version", "shutdown", "version"]
    assert ("Ollama version changed" in caplog.text) == all(expected)


def frame_with_options() -> bytes:
    frame = bytearray(_frame(CLIENT, GATEWAY, 40000, 11434, MARKER))
    frame[14] = 0x46
    struct.pack_into("!H", frame, 16, len(frame) - 14 + 12)
    frame[46] = 0x70
    frame[54:54] = b"\x01" * 8
    frame[34:34] = b"\x01" * 4
    return bytes(frame)


def test_frame_cut_keeps_ip_and_tcp_options():
    frame = frame_with_options()
    header = capture.demo_tcp_header(frame, len(frame))
    assert header == frame[:66]
    assert header.endswith(b"\x01" * 8)
    assert MARKER not in header


@pytest.mark.parametrize(
    ("offset", "replacement"),
    [
        (12, b"\x86\xdd"),  # IPv6
        (12, b"\x08\x06"),  # ARP
        (14, b"\x44"),      # invalid IPv4 header length
        (16, b"\x00\x00"),  # invalid IPv4 total length
        (16, b"\xff\xff"),  # IPv4 claims bytes the kernel did not see
        (20, b"\x20\x01"),  # non-first fragment
        (23, b"\x11"),      # UDP
        (36, b"\x1f\x90"),  # unrecorded TCP port (8080)
        (46, b"\x40"),      # invalid TCP header length
        (46, b"\xf0"),      # TCP options extend beyond the IP packet
    ],
)
def test_unrelated_or_bad_ethernet_frames_are_dropped(offset, replacement):
    frame = bytearray(_frame(CLIENT, GATEWAY, 40000, 11434, MARKER))
    frame[offset:offset + len(replacement)] = replacement
    assert capture.demo_tcp_header(bytes(frame), len(frame)) is None


def test_first_fragment_can_keep_tcp_header_but_truncated_options_cannot():
    frame = bytearray(frame_with_options())
    frame[20:22] = b"\x20\x00"
    assert capture.demo_tcp_header(bytes(frame), len(frame)) == frame[:66]
    assert capture.demo_tcp_header(bytes(frame[:63]), len(frame)) is None


def test_rotation_verification_and_offloaded_payload_lengths(tmp_path):
    writer = capture.DemoPcapWriter(tmp_path)
    send = frame_with_options()
    receive = _frame(GATEWAY, CLIENT, 11434, 40000, b"x" * 12_000)
    upload = _frame(CLIENT, GATEWAY, 40001, 18080, MARKER)
    for timestamp, frame in (
        (59_999_999_900, send), (59_999_999_999, receive), (60_000_000_000, upload),
    ):
        writer.write_header(timestamp, capture.demo_tcp_header(frame, len(frame)), len(frame))
        assert len(list(tmp_path.glob("*.pcap.part"))) == 1
    assert len(list(tmp_path.glob("*.pcap"))) == 1
    writer.close()
    paths = sorted(tmp_path.glob("demo-ipv4_*.pcap"))
    assert len(paths) == 2
    assert not list(tmp_path.glob("*.part"))
    verification = verify_details(tmp_path)
    assert verification["failures"] == 0
    assert verification["network_frames"] == 3
    assert all(MARKER not in path.read_bytes() for path in paths)
    sec, usec, caplen, origlen = struct.unpack_from("<IIII", paths[0].read_bytes(), 24)
    assert (sec, usec, caplen, origlen) == (59, 999999, 66, len(send))
    assert struct.unpack_from("<I", paths[0].read_bytes(), 24 + 16 + 66 + 12)[0] == len(receive)
    packets, sni = read_packets(paths[0], [11434, 18080])
    assert list(packets["dir"]) == [1, -1]
    assert list(packets["size"]) == [len(MARKER), 12_000]
    assert set(packets["client_ip"]) == {CLIENT}
    assert set(packets["server_ip"]) == {GATEWAY}
    assert sni == {}
    uploads, _ = read_packets(paths[1], [11434, 18080])
    assert list(uploads["server_port"]) == [18080]


def test_idle_rotation_closes_at_boundary(tmp_path, monkeypatch):
    writer = capture.DemoPcapWriter(tmp_path)
    frame = frame_with_options()
    writer.write_header(59_000_000_000, frame[:66], len(frame))
    ticks = iter([59.9, 60.0])
    monkeypatch.setattr(capture.time, "time", lambda: next(ticks))
    stopped = False

    class IdleSocket:
        def settimeout(self, timeout):
            assert timeout == pytest.approx(0.1)

        def recvmsg(self, *args):
            nonlocal stopped
            stopped = True
            raise socket.timeout

    monkeypatch.setattr(socket, "CMSG_SPACE", lambda size: size + 16, raising=False)
    capture._capture_demo_loop(IdleSocket(), writer, lambda: stopped, float("inf"))
    assert len(list(tmp_path.glob("*.pcap"))) == 1
    assert not list(tmp_path.glob("*.part"))


def test_demo_receive_uses_kernel_length_and_timestamp(monkeypatch):
    frame = _frame(GATEWAY, CLIENT, 11434, 40000, b"x" * 8000)
    stats = struct.pack("=IIIHHHH", 0, len(frame), 54, 0, 14, 0, 0)
    timestamp = struct.pack("=qq", 123, 456789123)

    class PacketSocket:
        def recvmsg(self, size, ancillary_size):
            assert size == capture.DEMO_SNAP
            return frame[:54], [
                (capture._SOL_PACKET, capture._PACKET_AUXDATA, stats),
                (socket.SOL_SOCKET, capture._SO_TIMESTAMPNS_NEW, timestamp),
            ], 0, None

    for name, value in {"CMSG_SPACE": lambda size: size + 16, "MSG_TRUNC": 32, "MSG_CTRUNC": 8}.items():
        monkeypatch.setattr(socket, name, value, raising=False)
    assert capture._receive_demo_frame(PacketSocket()) == (123456789123, frame[:54], len(frame))


def test_firewall_plan_forwards_only_original_ollama_mapping():
    host = "192.168.65.254"
    tables, hooks = netsetup.demo_firewall_plan("lab-if", "wan-if", "172.31.0.2", host)
    for chain in ("INPUT", "FORWARD", "OUTPUT"):
        assert f":{chain} DROP" in tables["ipv4"]
        assert f":{chain} DROP" in tables["ipv6"]
    assert "-A " not in tables["ipv6"]
    forward = [line for line in tables["ipv4"].splitlines() if line.startswith("-A FORWARD")]
    assert len(forward) == 2
    assert all(f"--ctorigdst {GATEWAY} --ctorigdstport 11434" in rule for rule in forward)
    assert f"-i lab-if -o wan-if -s 172.30.0.0/24 -d {host} -p tcp --dport 11434" in forward[0]
    assert f"-i wan-if -o lab-if -s {host} -d 172.30.0.0/24 -p tcp --sport 11434" in forward[1]
    assert "--ctstate ESTABLISHED --ctdir REPLY" in forward[1]
    assert f"-d {GATEWAY} -p tcp -m multiport --dports 18080,8080" in tables["ipv4"]
    assert f"DNAT --to-destination {host}:11434" in tables["nat"]
    assert "-j MASQUERADE" in tables["nat"]
    assert hooks["PREROUTING"][:8] == ["-i", "lab-if", "-d", GATEWAY, "-p", "tcp", "--dport", "11434"]
    assert hooks["OUTPUT"][:6] == ["-d", GATEWAY, "-p", "tcp", "--dport", "11434"]


def test_firewall_reapply_keeps_single_nat_hook_and_docker_rules(monkeypatch):
    inserted = set()

    def run(command, **kwargs):
        if command[0] == "iptables":
            action, *rule = command[5:]
            if action == "-C":
                return subprocess.CompletedProcess(command, int(tuple(rule) not in inserted))
            assert action == "-I" and tuple(rule) not in inserted
            inserted.add(tuple(rule))
        elif kwargs["input"].startswith("*nat"):
            assert "--noflush" in command
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(netsetup.subprocess, "run", run)
    for _ in range(2):
        netsetup._apply_demo_firewall("lab-if", "wan-if", "172.31.0.2", "192.168.65.254")
    assert {rule[0] for rule in inserted} == {"PREROUTING", "OUTPUT", "POSTROUTING"}


@pytest.mark.parametrize("recording", [False, True])
def test_compose_isolation_and_client_contract(recording):
    if not shutil.which("docker"):
        pytest.skip("docker compose config is unavailable")
    compose = Path(__file__).resolve().parents[1] / "docker-compose.demo.yml"
    result = subprocess.run(
        ["docker", "compose", "-f", str(compose),
         *(["--profile", "recording"] if recording else []), "config", "--format", "json"],
        capture_output=True, text=True, timeout=10,
        env={**os.environ, "ANCHORGATE_ATTRIBUTION": "both", "ANCHORGATE_DEMO_MODEL_FILE": ""},
    )
    if result.returncode and ("not a docker command" in result.stderr or "unknown flag" in result.stderr):
        pytest.skip("docker compose config --format json is unavailable")
    assert result.returncode == 0, result.stderr
    project = json.loads(result.stdout)
    services = project["services"]
    assert project["name"] == "anchorgate-demo"
    lab = project["networks"]["lab"]
    assert lab["internal"] and not lab.get("enable_ipv6")
    assert lab["ipam"]["config"] == [{"subnet": "172.30.0.0/24"}]
    assert lab["driver_opts"]["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated"
    gateway = services["gateway"]
    assert set(gateway["networks"]) == {"lab", "wan"}
    assert gateway["networks"]["lab"]["ipv4_address"] == GATEWAY
    assert len(gateway["ports"]) == 1
    assert gateway["ports"][0]["host_ip"] == "127.0.0.1"
    assert str(gateway["ports"][0]["published"]) == "8080"
    assert gateway["ports"][0]["target"] == 8080
    assert gateway["cap_drop"] == ["ALL"]
    assert set(gateway["cap_add"]) == {"NET_ADMIN", "NET_RAW"}
    assert not gateway.get("privileged")
    assert "docker.sock" not in result.stdout
    assert len(gateway["volumes"]) == 2
    disk, model = sorted(gateway["volumes"], key=lambda m: m["target"])
    assert (disk["type"], disk["target"]) == ("volume", "/data")
    assert model["type"] == "bind" and model["read_only"] and model["target"] == "/model.joblib"
    assert Path(model["source"]).name == "stage-i-hosted-candidate.joblib"
    client_roles = {"opencode": "", "ollama-chat": "", "emulator-a": "A",
                    "emulator-b": "B", "emulator-c": "C", "lookalike-l2": "L2"}
    ips = dict(zip(client_roles, range(11, 17)))
    if recording:
        client_roles.update({"lookalike-l1": "L1", "lookalike-l3": "L3"})
        ips.update({"lookalike-l1": 18, "lookalike-l3": 19})
    assert set(services) == {"gateway", *client_roles}
    for name, role in client_roles.items():
        client = services[name]
        assert not client.get("ports") and not client.get("volumes")
        assert client["container_name"] == client["hostname"] == name
        assert client["user"] == "agent" and client["init"]
        assert client["cap_drop"] == ["ALL"] and not client.get("cap_add")
        assert client["security_opt"] == ["no-new-privileges:true"]
        assert client["mem_limit"] and client["pids_limit"]
        assert client["sysctls"]["net.ipv6.conf.all.disable_ipv6"] == "1"
        assert client["depends_on"]["gateway"]["condition"] == "service_healthy"
        assert client["image"] == "anchorgate-demo-client"
        assert client["build"]["dockerfile"] == "docker/demo/client/Dockerfile"
        assert client["networks"] == {"lab": {"ipv4_address": f"172.30.0.{ips[name]}"}}
        assert client.get("profiles", []) == (["recording"] if ips[name] >= 18 else [])
        assert client["environment"] == {
            "DEMO_ROLE": role, "DEMO_GATEWAY": GATEWAY,
            "OLLAMA_HOST": f"http://{GATEWAY}:11434", "ANCHORGATE_ATTRIBUTION": "both",
        }
