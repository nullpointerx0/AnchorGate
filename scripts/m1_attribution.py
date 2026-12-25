"""Measure local TCP ownership from header-only capture and independent truth."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from functools import partial
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import statistics
import subprocess
import sys
import threading
import time

import psutil

import anchorgate

ROOT = Path(__file__).resolve().parents[1]
MAIN = Path(r"C:\My_projects_1\AIML_Proj")
BASE = "5b45eed"
PORTS = (11434, 18080)
DUMPCAP = Path(r"C:\Program Files\Wireshark\dumpcap.exe")
OPENCODE = (Path(os.environ.get("APPDATA", ".")) /
            "npm/node_modules/opencode-ai/node_modules/opencode-windows-x64/bin/opencode.exe")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def old_module(out, name):
    path = out / f"old_{name}.py"
    spec = importlib.util.spec_from_file_location(f"old_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def poll_worker(out, mode):
    if mode == "old":
        poll = old_module(out, "proclog").poll
        previous = set()

        def snapshot():
            nonlocal previous
            previous = poll(out / mode, previous)
            return 0.25
    else:
        from anchorgate.proclog import Poller
        # Keep the high-frequency experiment reproducible without making it the live default.
        poller = Poller(native_delays=(0.002, 0.025))
        def snapshot():
            poller.poll(out / mode)
            return poller.delay()
    started = time.perf_counter()
    cpu = time.process_time()
    polls, work = [], []
    snapshot_work = 0.0
    (out / mode).mkdir()
    while not (out / "stop").exists():
        tick = time.perf_counter()
        polls.append(tick)
        delay = snapshot()
        if mode == "new":
            snapshot_work += poller.snapshot_seconds
        work.append(time.perf_counter() - tick)
        time.sleep(delay)
    if mode == "new":
        poller.flush(out / mode)
    gaps = [1000 * (b - a) for a, b in zip(polls, polls[1:])]
    write_json(out / f"{mode}-polls.json", {
        "module": anchorgate.__file__, "pid": os.getpid(), "polls": len(polls),
        "cpu_one_core_pct": 100 * (time.process_time() - cpu) / (time.perf_counter() - started),
        "mean_gap_ms": statistics.mean(gaps), "median_gap_ms": statistics.median(gaps),
        "p95_gap_ms": statistics.quantiles(gaps, n=100)[94],
        "mean_poll_work_ms": 1000 * statistics.mean(work),
        "mean_snapshot_ms": 1000 * snapshot_work / len(polls) if mode == "new" else None,
        "backend": poller.backend if mode == "new" else "psutil",
    })


def lab_worker(out, role, seconds):
    """Observe actual client ports in-process without touching the lab code."""
    from anchorgate.cli import main

    connect = socket.socket.connect
    seen = []

    def record(sock, address):
        start = time.time()
        try:
            return connect(sock, address)
        finally:
            if isinstance(address, tuple) and address[0] == "127.0.0.1" and address[1] in PORTS:
                local = sock.getsockname()
                if local[1]:
                    seen.append([start, time.time(), local[0], local[1], address[0], address[1], os.getpid()])

    random.seed(role)
    socket.socket.connect = record
    args = ["lab-client", "--role", "L" if role == "L2" else role,
            "--run-seconds", str(seconds), "--model", "qwen3:4b", "--run-id", role]
    if role == "L2":
        args += ["--subtype", "L2"]
    try:
        main(args)
    finally:
        socket.socket.connect = connect
        write_json(out / f"truth-{role}.json", {"pid": os.getpid(), "connections": seen})


def opencode_env(out, env):
    work = out / "opencode"
    work.mkdir()
    for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME",
                "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "TEMP", "TMP"):
        path = work / key
        path.mkdir()
        env[key] = str(path)
    env.update(OPENCODE_DISABLE_AUTOUPDATE="true", OPENCODE_DISABLE_MODELS_FETCH="true",
               OPENCODE_DISABLE_LSP_DOWNLOAD="true", OPENCODE_DISABLE_DEFAULT_PLUGINS="true",
               OPENCODE_DISABLE_SHARE="true", OPENCODE_DISABLE_EXTERNAL_SKILLS="true",
               npm_config_offline="true", NO_PROXY="127.0.0.1,localhost,::1")
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[key] = "http://127.0.0.1:1"
    (work / "stats.py").write_text("def average(values):\n    return sum(values) / len(values)\n")
    write_json(work / "opencode.json", {
        "autoupdate": False, "share": "disabled", "enabled_providers": ["ollama"],
        "permission": {"*": "deny", "edit": "allow", "read": "allow", "glob": "allow"},
        "provider": {"ollama": {"npm": "@ai-sdk/openai-compatible",
                               "options": {"baseURL": "http://127.0.0.1:11434/v1"},
                               "models": {"qwen3:4b": {"name": "Qwen3 4B"}}}},
    })
    return work


def observe_opencode(processes, observations):
    """Collect ground truth only from sockets owned by the launched process tree."""
    for proc in list(processes.values()):
        try:
            if proc.is_running():
                processes.update((child.pid, child) for child in proc.children(recursive=True))
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
    for proc in list(processes.values()):
        try:
            now = time.time()
            for conn in proc.net_connections(kind="tcp"):
                if conn.raddr and conn.raddr.ip == "127.0.0.1" and conn.raddr.port in PORTS:
                    key = (*conn.laddr, *conn.raddr, proc.pid)
                    observations.setdefault(key, now)
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue


def collect(out, mode, seconds):
    if not out.is_relative_to(ROOT / "data") or out.is_relative_to(MAIN / "data"):
        raise ValueError("use a new output directory under this worktree's data/")
    out.mkdir(parents=True)
    for name in ("proclog", "host"):
        source = subprocess.check_output(["git", "show", f"{BASE}:src/anchorgate/{name}.py"], cwd=ROOT)
        (out / f"old_{name}.py").write_bytes(source)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ANCHORGATE_", "OPENCODE_", "LLM_", "MCP_", "UPLOAD_"))
           and k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    env.update(PYTHONPATH=str(ROOT / "src"), PYTHONUNBUFFERED="1",
               ANCHORGATE_ANCHOR_DIR=str(out / "anchors"))
    pids, children, observations = {}, {}, {}
    with ExitStack() as stack:
        def launch(name, command, cwd=ROOT, child_env=env):
            log = stack.enter_context((out / f"{name}.log").open("wb"))
            child = subprocess.Popen(command, cwd=cwd, env=child_env, stdout=log,
                                     stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
            pids[name] = child.pid
            children[name] = child
            return child

        def worker(name, action, *args):
            return launch(name, [sys.executable, __file__, action, str(out), *args])

        def require_running(*names):
            for name in names:
                if children[name].poll() is not None:
                    raise RuntimeError(f"{name} stopped during startup; see {out / (name + '.log')}")

        try:
            launch("sink", [sys.executable, "-m", "anchorgate.cli", "sink"])
            worker("old", "poll", "old")
            if mode == "after":
                worker("new", "poll", "new")
            duration = str(seconds + 6)
            for version, address, snap in (("ip", "127.0.0.1", "38"), ("ip6", "::1", "58")):
                launch(version, [str(DUMPCAP), "-i", r"\Device\NPF_Loopback", "-y", "NULL",
                                 "-f", f"{version} and src host {address} and dst host {address} and "
                                       "(tcp port 11434 or tcp port 18080)",
                                 "-s", snap, "-F", "pcap", "-a", f"duration:{duration}",
                                 "-w", str(out / f"{version}.pcap")])
            time.sleep(1.5)
            require_running(*children)
            start = time.time()
            oc_env = env.copy()
            work = opencode_env(out, oc_env)
            opencode = launch("OpenCode", [str(OPENCODE), "run", "--model", "ollama/qwen3:4b",
                                           "Handle empty input in stats.py and write a matching test."], work, oc_env)
            processes = {opencode.pid: psutil.Process(opencode.pid)}
            for role in ("A", "B", "C", "L2"):
                worker(role, "lab", role, str(seconds))
            write_json(out / "run.json", {"anchorgate": anchorgate.__file__, "pids": pids,
                                          "start": start, "seconds": seconds})
            while time.time() < start + seconds:
                if opencode.poll() is None:
                    observe_opencode(processes, observations)
                time.sleep(0.12 if opencode.poll() is None else 0.5)
            for role in ("A", "B", "C", "L2", "ip", "ip6"):
                if children[role].wait(timeout=70):
                    raise RuntimeError(f"{role} failed; see {out / (role + '.log')}")
            write_json(out / "truth-OpenCode.json", {"pids": sorted(processes),
                       "connections": [[ts, ts, *key] for key, ts in observations.items()],
                       "returncode": opencode.poll()})
        finally:
            (out / "stop").touch()
            for name, proc in reversed(list(children.items())):
                if name in ("old", "new"):
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                if proc.poll() is None:
                    subprocess.run(["taskkill.exe", "/PID", str(proc.pid), "/T", "/F"],
                                   capture_output=True, check=False)
                    proc.wait(timeout=10)
            # A launcher may have exited before its descendant. Use recorded identities.
            for proc in locals().get("processes", {}).values():
                if proc.is_running():
                    proc.kill()
                    proc.wait(timeout=10)


def score(out, *, save=True):
    import dpkt
    import pandas as pd
    from anchorgate.config import Settings
    from anchorgate.features.flows import build_flows, load_pcaps
    from anchorgate.features.sessions import build_sessions
    from anchorgate.host import attribute_device_packets, attribute_flows, load_proclog
    from anchorgate.models import baseline
    from anchorgate.tcp_observation import is_named

    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    capture_sizes = {}
    for name, snap in (("ip", 38), ("ip6", 58)):
        with (out / f"{name}.pcap").open("rb") as stream:
            reader = dpkt.pcap.Reader(stream)
            maximum = max((len(frame) for _, frame in reader), default=0)
            if reader.datalink() != 0 or maximum > snap:
                raise RuntimeError(f"{name} capture exceeds the header-only bounds")
            capture_sizes[name] = maximum
    settings = Settings()
    packets = load_pcaps([out / "ip.pcap", out / "ip6.pcap"], settings.tls_ports)
    packets = packets[packets.ts.between(run["start"], run["start"] + run["seconds"])]
    flows = build_flows(packets)
    truth, roles_by_pid = defaultdict(list), {}
    anchors = set()
    for path in (out / "anchors").glob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            anchor = json.loads(line)
            anchors.add((anchor["pid"], anchor["src_ip"], anchor["lport"], anchor["rport"]))
    process_inputs = {}
    for path in out.glob("truth-*.json"):
        role = path.stem.removeprefix("truth-")
        record = json.loads(path.read_text(encoding="utf-8"))
        pids = record["pids"] if role == "OpenCode" else [record["pid"]]
        roles_by_pid.update((pid, role) for pid in pids)
        process_inputs[role] = {"pids": pids, "connections": len(record["connections"])}
        if role == "OpenCode":
            process_inputs[role]["returncode"] = record["returncode"]
        for start, end, local, lport, remote, rport, pid in record["connections"]:
            truth[(local, lport, remote, rport)].append((start, end, pid, role))

    result = {"capture": run, "max_captured_frame_bytes": capture_sizes, "truth": process_inputs, "passes": {}}
    old = old_module(out, "host")
    model = None
    if (out / "new").is_dir():
        model = baseline.load(str(MAIN / "data/models/stage-i-hosted-candidate.joblib"))
        settings.window_s = float(model.get("window_s", settings.window_s))
        settings.session_key = "process"
        result["model"] = model["version"]
    for mode, join in (("old", old.attribute_flows), ("new", partial(attribute_flows, attribution="lifetime"))):
        if not (out / mode).is_dir():
            continue
        table = defaultdict(Counter)
        measured = join(flows, pd.DataFrame(), load_proclog(out / mode))
        for flow in measured.itertuples():
            key = (flow.client_ip, flow.client_port, flow.server_ip, flow.server_port)
            candidates = {(pid, role) for start, _, pid, role in truth[key]
                          if role == "OpenCode" or start <= flow.end_ts + 0.01}
            pid, role = next(iter(candidates)) if len(candidates) == 1 else (None, "Unverified")
            counts = table[(role, flow.server_port)]
            counts["flows"] += 1
            counts["anchor_confirmed"] += (pid, flow.client_ip, flow.client_port, flow.server_port) in anchors
            named = is_named(flow.pid, flow.process_name)
            if not named:
                counts["unattributed"] += 1
            else:
                counts["attributed"] += 1
                if pid is not None and pid != flow.pid:
                    counts["wrong"] += 1
        entry = {"attribution": [{"role": role, "port": port, **counts} for (role, port), counts in sorted(table.items())],
                 "polling": json.loads((out / f"{mode}-polls.json").read_text(encoding="utf-8"))}
        if model is not None:
            owned = packets.merge(measured[["flow_key", "pid", "process_name"]], on="flow_key", validate="many_to_one")
            sessions = build_sessions(attribute_device_packets(owned, [], [], socket.gethostname(),
                                                               attribution="lifetime"), settings)
            predictions = sessions.merge(baseline.predict(model, sessions), on="session_id")
            by_role = defaultdict(Counter)
            windows = {}
            for row in predictions.itertuples():
                role = roles_by_pid.get(row.pid, "Unverified")
                by_role[role][row.decision] += 1
                windows[f"{row.pid}@{row.window_start}"] = [role, row.decision]
            entry.update(verdicts=by_role, windows=windows)
        result["passes"][mode] = entry
    if save:
        write_json(out / "scores.json", result)
    print(json.dumps(result, indent=2))


def synthetic(out, repetitions):
    """Measure Windows device ownership observations for known socket lifetimes."""
    from anchorgate.device_logger import DeviceObserver, POLL_INTERVAL
    from anchorgate.host import load_proclog
    from anchorgate.proclog import Poller

    if not out.is_relative_to(ROOT / "data") or out.is_relative_to(MAIN / "data"):
        raise ValueError("use a new output directory under this worktree's data/")
    out.mkdir(parents=True)
    target = ("127.0.0.1", 18080)
    durations = [1, 5, 20, 50, 100] * repetitions
    jitter = random.Random(642)
    jitter.shuffle(durations)
    stop = threading.Event()
    observations, samples, gaps = [], [], []
    sampler_cpu = host_cpu = 0.0
    host_gaps = []
    observer = DeviceObserver(target[0], "Windows")
    host = Poller()

    def sample():
        nonlocal sampler_cpu
        started_cpu = time.thread_time()
        last = time.perf_counter()
        while not stop.is_set():
            now = time.perf_counter()
            gaps.append(1000 * (now - last))
            observations.extend(observer.poll())
            last = now
            stop.wait(POLL_INTERVAL)
        sampler_cpu = time.thread_time() - started_cpu

    def sample_host():
        nonlocal host_cpu
        started_cpu = time.thread_time()
        last = time.perf_counter()
        while not stop.is_set():
            now = time.perf_counter()
            host_gaps.append(1000 * (now - last))
            host.poll(out / "host")
            last = now
            stop.wait(host.delay())
        host.flush(out / "host")
        host_cpu = time.thread_time() - started_cpu

    with socket.socket() as server:
        server.bind(target)
        server.listen()

        def accept():
            server.settimeout(0.2)
            while not stop.is_set():
                try:
                    peer, _ = server.accept()
                except TimeoutError:
                    continue
                with peer:
                    peer.recv(1)

        threads = [threading.Thread(target=worker) for worker in (accept, sample, sample_host)]
        cpu, start = time.process_time(), time.perf_counter()
        for thread in threads:
            thread.start()
        try:
            for nominal in durations:
                time.sleep(jitter.uniform(0.005, 0.045))
                with socket.create_connection(target, timeout=1) as client:
                    holding = time.perf_counter()
                    port = client.getsockname()[1]
                    time.sleep(nominal / 1000)
                samples.append((nominal, port, 1000 * (time.perf_counter() - holding)))
            time.sleep(2 * POLL_INTERVAL)
        finally:
            stop.set()
            for thread in threads:
                thread.join()
    owners = defaultdict(set)
    for row in observations:
        owners[row["lport"]].add(row["pid"])
    host_owners = defaultdict(set)
    for row in load_proclog(out / "host"):
        if row["raddr"] == target[0] and row["rport"] == target[1]:
            host_owners[row["lport"]].add(row["pid"])
    table = {}
    for nominal in sorted(set(durations)):
        subset = [(port, hold) for duration, port, hold in samples if duration == nominal]
        table[nominal] = {"flows": len(subset),
                          "caught": sum(owners[port] == {os.getpid()} for port, _ in subset),
                          "wrong": sum(bool(owners[port] - {os.getpid()}) for port, _ in subset),
                          "host_caught": sum(host_owners[port] == {os.getpid()} for port, _ in subset),
                          "host_wrong": sum(bool(host_owners[port] - {os.getpid()}) for port, _ in subset),
                          "median_hold_ms": statistics.median(hold for _, hold in subset)}
    elapsed = time.perf_counter() - start
    result = {"anchorgate": anchorgate.__file__, "sample_pid": os.getpid(), "results": table,
              "backend": observer.snapshots.backend, "median_gap_ms": statistics.median(gaps[1:]),
              "sampler_cpu_one_core_pct": 100 * sampler_cpu / elapsed,
              "host_median_gap_ms": statistics.median(host_gaps[1:]),
              "host_cpu_one_core_pct": 100 * host_cpu / elapsed,
              "total_cpu_one_core_pct": 100 * (time.process_time() - cpu) / elapsed}
    write_json(out / "synthetic.json", result)
    print(json.dumps(result, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("before", "after", "poll", "lab", "score", "synthetic"))
    parser.add_argument("out", type=Path)
    parser.add_argument("extra", nargs="*")
    parser.add_argument("--stdout-only", action="store_true", help="print scores without writing scores.json")
    args = parser.parse_args()
    out = args.out.resolve()
    if Path(anchorgate.__file__).resolve().parent != ROOT / "src" / "anchorgate":
        parser.error("set PYTHONPATH to this worktree's src")
    if args.action == "poll":
        poll_worker(out, args.extra[0])
    elif args.action == "lab":
        lab_worker(out, args.extra[0], int(args.extra[1]))
    elif args.action == "score":
        score(out, save=not args.stdout_only)
    elif args.action == "synthetic":
        synthetic(out, int(args.extra[0]) if args.extra else 50)
    else:
        collect(out, args.action, int(args.extra[0]) if args.extra else 600)


if __name__ == "__main__":
    main()
