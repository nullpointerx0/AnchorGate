#!/usr/bin/env python3
"""Native smoke test (no Docker). Linux + root required (raw capture on loopback).

Runs the whole lab on one machine: mock services on 127.0.0.1:8443, four lab
clients bound to their own loopback IPs (127.0.0.11-14), capture on `lo`, then
extract -> label -> train -> detect. Prints a summary and exits non-zero if a
stage fails.

    sudo python3 scripts/local_smoke.py --minutes 4 --time-scale 0.2

Numbers produced here only show the pipeline works on mock traffic. They are
NOT research results.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTORS = [
    ("agent-research", "benign", "research", "127.0.0.11"),
    ("agent-coding", "benign", "coding", "127.0.0.12"),
    ("emulator-a", "A", "research", "127.0.0.13"),
    ("emulator-b", "B", "research", "127.0.0.14"),
    ("emulator-c", "C", "research", "127.0.0.15"),
]


def run(cmd: list[str], **kw) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=4.0)
    ap.add_argument("--time-scale", type=float, default=0.2, help="multiply client sleeps (smaller = denser traffic)")
    ap.add_argument("--window", type=float, default=20.0, help="session window seconds")
    ap.add_argument("--out", default=str(ROOT / "data" / "local"))
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root (raw packet capture on lo needs CAP_NET_RAW)")

    out = Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    for d in ("certs", "pcap", "anchors", "models"):
        (out / d).mkdir(parents=True)
    ag = [sys.executable, "-m", "anchorgate.cli"]
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "ANCHORGATE_WINDOW_S": str(a.window)}
    run(ag + ["certs", "--out", str(out / "certs")], env=env)

    procs = []
    procs.append(subprocess.Popen(ag + ["capture", "--iface", "lo", "--out-dir", str(out / "pcap"), "--rotate", "60"], env=env))
    procs.append(subprocess.Popen(ag + ["mock-llm", "--certs", str(out / "certs"), "--host", "127.0.0.1", "--port", "8443"], env={**env, "MOCK_TOKEN_DELAY": "0.02"}))
    time.sleep(3)
    resolve = ",".join(f"{h}=127.0.0.1:8443" for h in ("api.mockllm.test", "mcp.mocktools.test", "files.mockcdn.test"))
    run_s = a.minutes * 60
    for actor, role, profile, ip in ACTORS:
        cenv = {
            **env,
            "ANCHORGATE_ACTOR": actor,
            "ANCHORGATE_ANCHOR_DIR": str(out / "anchors"),
            "ANCHORGATE_CA": str(out / "certs" / "ca.pem"),
            "ANCHORGATE_RESOLVE": resolve,
            "ANCHORGATE_BIND": ip,
            "ANCHORGATE_TIME_SCALE": str(a.time_scale),
            "ANCHORGATE_RUN_SECONDS": str(run_s),
        }
        procs.append(subprocess.Popen(ag + ["lab-client", "--role", role, "--profile", profile], env=cenv))

    print(f"[smoke] generating traffic for {a.minutes} min ...", flush=True)
    try:
        time.sleep(run_s + 5)
    finally:
        for p in reversed(procs):
            p.send_signal(signal.SIGTERM)
        for p in procs:
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.kill()

    pcaps = sorted((out / "pcap").glob("*.pcap"))
    if not pcaps:
        sys.exit("no pcap files produced")
    run(ag + ["extract", "--pcap-dir", str(out / "pcap"), "--out", str(out / "sessions.csv"), "--flows-out", str(out / "flows.csv")], env=env)
    run(ag + ["label", "--sessions", str(out / "sessions.csv"), "--anchors", str(out / "anchors"), "--out", str(out / "labeled.csv")], env=env)
    run(ag + ["train", "--labeled", str(out / "labeled.csv"), "--model-out", str(out / "models" / "baseline.joblib"), "--metrics-out", str(out / "metrics.json")], env=env)
    run(ag + ["detect", "--pcap-dir", str(out / "pcap"), "--model", str(out / "models" / "baseline.joblib"), "--db", str(out / "anchorgate.db")], env=env)
    m = json.loads((out / "metrics.json").read_text())
    print("\n[smoke] PASS: capture -> extract -> label -> train -> detect all ran.")
    print(f"[smoke] class counts {m.get('class_counts')}, test macro-F1 {m.get('macro_f1_top'):.3f}, abstain {m.get('abstain_rate'):.2f}")
    print("[smoke] Reminder: mock traffic only. These numbers are not research results.")


if __name__ == "__main__":
    main()
