"""CPU cost and coverage of the two loggers in each attribution mode, on this machine.

Runs `anchorgate proclog` and `anchorgate device-logger` as real processes
against a loopback listener and a stand-in gateway API. No packet capture and no
model server. The listener takes a free port, which the loggers are told to
watch in place of the sink's, so nothing else on the machine is in the way. One connection stays open (the device logger's samples of it show
the sampling gaps) and short ones are opened at a steady rate.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import socket
import statistics
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psutil

import anchorgate
from anchorgate.tcp_observation import is_named

HOST = "127.0.0.1"
MODES = ("legacy", "lifetime", "both")
# The device logger watches fixed ports; give it the listener's before it starts.
LOGGER = """
import sys
from anchorgate import cli, device_logger, legacy_attribution
for ports in (device_logger.PORTS, legacy_attribution.PORTS):
    ports.add(int(sys.argv[1]))
cli.main(sys.argv[2:])
"""


class Gateway(BaseHTTPRequestHandler):
    records: list[dict] = []

    def log_message(self, *args) -> None:
        pass

    def reply(self, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        self.reply({"unix_time": time.time()})

    def do_POST(self) -> None:
        self.records.extend(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["records"])
        self.reply({})


def cpu_seconds(process: psutil.Process) -> float:
    """The process and its children: a Windows venv python starts the interpreter as a child."""
    total = 0.0
    for part in [process, *process.children(recursive=True)]:
        times = part.cpu_times()
        total += times.user + times.system
    return total


def stop(process: psutil.Process) -> None:
    for part in [*process.children(recursive=True), process]:
        try:
            part.kill()
        except psutil.NoSuchProcess:
            pass
    process.wait(timeout=10)


def seen(records: list[dict], ports: set[int], target: int) -> dict[str, str]:
    """Short connections each sampler named an owner for, out of those opened."""
    streams: dict[str, set[int]] = {}
    for row in records:
        if (row.get("rport") == target and row.get("lport") in ports
                and is_named(row.get("pid"), row.get("process_name"))):
            stream = row.get("observer") or ("lifetime" if row.get("seen_until") is not None else "legacy")
            streams.setdefault(stream, set()).add(row["lport"])
    return {name: f"{len(found)}/{len(ports)}" for name, found in sorted(streams.items())}


def measure(mode: str, out: Path, seconds: float, hold: float) -> dict:
    out = out / mode
    out.mkdir(parents=True)
    Gateway.records = []
    api = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
    server = socket.socket()
    server.bind((HOST, 0))
    server.listen(64)
    target = server.getsockname()
    def serve(peer: socket.socket) -> None:
        # Close when the client does, as the sink would, so ended connections do not linger.
        with peer:
            try:
                peer.recv(1)
            except OSError:
                pass

    def accept() -> None:
        while True:
            try:
                peer = server.accept()[0]
            except OSError:
                return
            threading.Thread(target=serve, args=(peer,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    threading.Thread(target=api.serve_forever, daemon=True).start()
    steady = socket.create_connection(target)
    env = dict(os.environ, PYTHONPATH=str(Path(anchorgate.__file__).resolve().parents[1]),
               ANCHORGATE_AI_ENDPOINTS=f"{HOST}:{target[1]}")
    cli = [sys.executable, "-c", LOGGER, str(target[1])]
    commands = {"proclog": cli + ["proclog", "--out", "proclog", "--attribution", mode],
                "device-logger": cli + ["device-logger", "--gateway", HOST, "--api-port",
                                        str(api.server_address[1]), "--attribution", mode]}
    jobs, logs = {}, []
    try:
        for name, command in commands.items():
            logs.append((out / f"{name}.log").open("w"))
            jobs[name] = psutil.Popen(command, cwd=out, env=env, stdout=logs[-1], stderr=subprocess.STDOUT)
        time.sleep(5)
        before = {name: cpu_seconds(job) for name, job in jobs.items()}
        started = time.time()
        ports: set[int] = set()
        jitter = random.Random(642)
        while time.time() - started < seconds:
            time.sleep(jitter.uniform(0.2, 0.6))
            with socket.create_connection(target) as client:
                ports.add(client.getsockname()[1])
                time.sleep(hold)
        elapsed = time.time() - started
        cost = {name: round(100 * (cpu_seconds(job) - before[name]) / elapsed, 2) for name, job in jobs.items()}
        time.sleep(3)
        for name, job in jobs.items():
            if job.poll() is not None:
                raise RuntimeError(f"{name} stopped in {mode} mode; see {out / (name + '.log')}")
    finally:
        for job in jobs.values():
            if job.poll() is None:
                stop(job)
        for log in logs:
            log.close()
        api.shutdown()
        server.close()
        steady_port = steady.getsockname()[1]
        steady.close()
    host = [json.loads(line) for f in (out / "proclog").glob("*.jsonl") for line in f.read_text().splitlines()]
    result = {"mode": mode, "seconds": round(elapsed, 1), "cpu_percent_of_one_core": cost,
              "short_connections": len(ports), "hold_ms": round(1000 * hold),
              "host_seen": seen(host, ports, target[1]), "device_seen": seen(Gateway.records, ports, target[1])}
    samples = sorted({r["ts"] for r in Gateway.records if r.get("lport") == steady_port
                      and (r.get("observer") == "legacy" or (r.get("observer") is None and mode == "legacy"))})
    if len(samples) > 1:
        gaps = [b - a for a, b in zip(samples, samples[1:])]
        result["device_legacy_sample_gap_s"] = {"median": round(statistics.median(gaps), 3),
                                                "max": round(max(gaps), 3)}
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, help="new folder for the loggers' output")
    parser.add_argument("--seconds", type=float, default=60)
    parser.add_argument("--hold-ms", type=float, default=50)
    args = parser.parse_args()
    for mode in MODES:
        print(json.dumps(measure(mode, Path(args.out).resolve(), args.seconds, args.hold_ms / 1000)), flush=True)


if __name__ == "__main__":
    main()
