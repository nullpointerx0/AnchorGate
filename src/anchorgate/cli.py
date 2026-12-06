"""Command-line entry point: `anchorgate <command>`. Every command is documented in docs/API.md (CLI)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from anchorgate import __version__


def _pcaps(args) -> list[Path]:
    paths: list[Path] = []
    for p in args.pcap or []:
        paths.append(Path(p))
    if args.pcap_dir:
        paths.extend(sorted(Path(args.pcap_dir).glob("*.pcap")))
    if not paths:
        sys.exit("no pcap files given (use --pcap or --pcap-dir)")
    return paths


def cmd_capture(a):
    from anchorgate.capture import capture

    capture(a.iface, a.out_dir, a.rotate, a.duration)


def cmd_extract(a):
    from anchorgate.config import Settings
    from anchorgate.features.flows import build_flows, load_pcaps
    from anchorgate.features.sessions import build_sessions

    s = Settings()
    if a.window:
        s.window_s = a.window
    packets = load_pcaps(_pcaps(a), s.tls_ports)
    sessions = build_sessions(packets, s)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    sessions.to_csv(a.out, index=False)
    print(f"packets={len(packets)} sessions={len(sessions)} -> {a.out}")
    if a.flows_out:
        flows = build_flows(packets)
        flows.to_csv(a.flows_out, index=False)
        print(f"flows={len(flows)} -> {a.flows_out}")


def cmd_label(a):
    import pandas as pd

    from anchorgate.labeling import load_anchors, label_flows, label_sessions

    anchors = load_anchors(a.anchors)
    df = pd.read_csv(a.sessions)
    out = label_sessions(df, anchors)
    out.to_csv(a.out, index=False)
    counts = out["label"].replace("", "(unlabeled)").value_counts().to_dict()
    print(f"anchors={len(anchors)} sessions={len(out)} labels={counts} -> {a.out}")
    if a.flows:
        f = label_flows(pd.read_csv(a.flows), anchors)
        f.to_csv(a.flows_out or a.flows, index=False)


def cmd_train(a):
    import pandas as pd

    from anchorgate.models import baseline

    df = pd.read_csv(a.labeled, keep_default_na=False)
    bundle, metrics = baseline.train(df, alpha=a.alpha, seed=a.seed)
    Path(a.model_out).parent.mkdir(parents=True, exist_ok=True)
    baseline.save(bundle, a.model_out)
    summary = {k: v for k, v in metrics.items() if k != "report_top"}
    print(json.dumps(summary, indent=2, default=str))
    if a.metrics_out:
        Path(a.metrics_out).write_text(json.dumps(metrics, indent=2, default=str))
    print(f"model {bundle['version']} -> {a.model_out}")


def cmd_detect(a):
    from anchorgate.detect import Detector
    from anchorgate.store import Store

    det = Detector(a.model, Store(a.db))
    total = {"sessions": 0, "alerts": 0, "decisions": {}}
    for p in _pcaps(a):
        r = det.process_file(p)
        total["sessions"] += r["sessions"]
        total["alerts"] += r["alerts"]
        for k, v in r["decisions"].items():
            total["decisions"][k] = total["decisions"].get(k, 0) + v
    print(json.dumps(total, indent=2))


def cmd_serve(a):
    import uvicorn

    from anchorgate.api import create_app

    uvicorn.run(create_app(a.db, a.model, a.pcap_dir, watch=not a.no_watch), host=a.host, port=a.port, log_level="info")


def cmd_mock_llm(a):
    from anchorgate.lab.mock_llm import run

    run(a.certs, a.host, a.port)


def cmd_gateway(a):
    from anchorgate.capture import capture
    from anchorgate.netsetup import setup_gateway

    lab_iface = setup_gateway(a.lab_ip, a.wan_ip, a.dnat_to)
    capture(lab_iface, a.out_dir, a.rotate, a.duration)


def cmd_lab_client(a):
    from anchorgate.lab.clients import main

    if a.gateway:
        from anchorgate.netsetup import setup_client

        setup_client(a.gateway)
    if a.run_seconds is not None:
        import os
        os.environ["ANCHORGATE_RUN_SECONDS"] = str(a.run_seconds)
    main(a.role, a.profile)


def cmd_certs(a):
    from anchorgate.lab.certs import ensure_certs

    print(ensure_certs(a.out))


def cmd_proclog(a):
    from anchorgate.proclog import run
    run(a.out, a.interval)


def cmd_coverage(a):
    from anchorgate.proclog_coverage import report
    report(a.flows, a.proclog)


def cmd_sanitize(a):
    import time
    from anchorgate.winpcap import sanitize_directory
    try:
        while True:
            n = sanitize_directory(Path(a.input), Path(a.out), include_newest=a.closed)
            print(f"[sanitize] files={n}", flush=True)
            if not a.watch:
                break
            time.sleep(10)
    except KeyboardInterrupt:
        print("[sanitize] stopped")


def cmd_verify(a):
    from anchorgate.winpcap import verify
    files, frames, failures = verify(Path(a.pcap_dir))
    ok = files > 0 and frames > 0 and failures == 0
    print(f"{'PASS' if ok else 'FAIL'} loopback_files={files} frames={frames} failures={failures}")
    if not ok:
        raise SystemExit(1)


def cmd_sink(a):
    from anchorgate.lab.sink import run
    run(a.port)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="anchorgate", description="AnchorGate: AI-channel misuse detection from encrypted traffic metadata")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("sink", help="run a loopback-only inert upload sink")
    c.add_argument("--port", type=int, default=18080)
    c.set_defaults(fn=cmd_sink)

    c = sub.add_parser("proclog", help="log new TCP connections")
    c.add_argument("--out", default="data/proclog")
    c.add_argument("--interval", type=float, default=0.25, help="poll interval in seconds")
    c.set_defaults(fn=cmd_proclog)

    c = sub.add_parser("proclog-coverage", help="report flow process-name coverage")
    c.add_argument("--flows", required=True)
    c.add_argument("--proclog", required=True)
    c.set_defaults(fn=cmd_coverage)

    c = sub.add_parser("sanitize", help="sanitize closed raw Wi-Fi pcaps")
    c.add_argument("--in", dest="input", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--watch", action="store_true")
    c.add_argument("--closed", action="store_true", help="include newest only after capture is stopped")
    c.set_defaults(fn=cmd_sanitize)

    c = sub.add_parser("verify-no-payload", help="verify loopback capture lengths")
    c.add_argument("--pcap-dir", required=True)
    c.set_defaults(fn=cmd_verify)

    c = sub.add_parser("capture", help="capture packets on an interface to rotating pcaps (Linux, needs NET_RAW)")
    c.add_argument("--iface", required=True)
    c.add_argument("--out-dir", required=True)
    c.add_argument("--rotate", type=float, default=60.0, help="seconds per pcap file")
    c.add_argument("--duration", type=float, default=None, help="stop after N seconds")
    c.set_defaults(fn=cmd_capture)

    for name, fn, helptext in (("extract", cmd_extract, "pcaps -> session feature CSV"), ("detect", cmd_detect, "pcaps -> predictions + alerts in SQLite")):
        c = sub.add_parser(name, help=helptext)
        c.add_argument("--pcap", action="append", help="pcap file (repeatable)")
        c.add_argument("--pcap-dir")
        if name == "extract":
            c.add_argument("--out", required=True, help="sessions CSV")
            c.add_argument("--flows-out", help="optional flows CSV")
            c.add_argument("--window", type=float, help="session window seconds (default ANCHORGATE_WINDOW_S or 60)")
        else:
            c.add_argument("--model", required=True)
            c.add_argument("--db", required=True)
        c.set_defaults(fn=fn)

    c = sub.add_parser("label", help="join anchor logs to sessions (lab only)")
    c.add_argument("--sessions", required=True)
    c.add_argument("--anchors", required=True, help="directory of *.jsonl anchor logs")
    c.add_argument("--out", required=True)
    c.add_argument("--flows", help="optional flows CSV to label too")
    c.add_argument("--flows-out")
    c.set_defaults(fn=cmd_label)

    c = sub.add_parser("train", help="train baseline + conformal + open-set bundle")
    c.add_argument("--labeled", required=True)
    c.add_argument("--model-out", required=True)
    c.add_argument("--metrics-out")
    c.add_argument("--alpha", type=float, default=0.1)
    c.add_argument("--seed", type=int, default=0)
    c.set_defaults(fn=cmd_train)

    c = sub.add_parser("serve", help="REST API + background detection on new pcaps")
    c.add_argument("--db", required=True)
    c.add_argument("--model")
    c.add_argument("--pcap-dir", required=True)
    c.add_argument("--host", default="0.0.0.0")
    c.add_argument("--port", type=int, default=8080)
    c.add_argument("--no-watch", action="store_true")
    c.set_defaults(fn=cmd_serve)

    c = sub.add_parser("mock-llm", help="run mock LLM/MCP/upload services over TLS (lab only)")
    c.add_argument("--certs", required=True)
    c.add_argument("--host", default="0.0.0.0")
    c.add_argument("--port", type=int, default=443)
    c.set_defaults(fn=cmd_mock_llm)

    c = sub.add_parser("gateway", help="Docker lab gateway: forwarding + NAT, then capture on the lab interface")
    c.add_argument("--lab-ip", required=True)
    c.add_argument("--wan-ip", required=True)
    c.add_argument("--dnat-to", help="forward lab-side TCP 443 to this server IP (Docker lab)")
    c.add_argument("--out-dir", required=True)
    c.add_argument("--rotate", type=float, default=60.0)
    c.add_argument("--duration", type=float, default=None)
    c.set_defaults(fn=cmd_gateway)

    c = sub.add_parser("lab-client", help="run a lab traffic generator (lab only)")
    c.add_argument("--role", required=True, choices=["benign", "A", "B", "C"])
    c.add_argument("--profile", default="research", choices=["research", "coding"])
    c.add_argument("--gateway", help="set default route via this IP first (Docker lab)")
    c.add_argument("--run-seconds", type=float, help="stop after this many seconds")
    c.set_defaults(fn=cmd_lab_client)

    c = sub.add_parser("certs", help="generate lab CA + server cert")
    c.add_argument("--out", required=True)
    c.set_defaults(fn=cmd_certs)
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
