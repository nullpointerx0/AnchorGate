"""Connect command-line tasks across capture, extraction, labeling and serving.

Commands coordinate pipeline components; docs/API.md lists the options.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from anchorgate import __version__
from anchorgate.config import ATTRIBUTIONS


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
    if a.claude_https:
        from anchorgate.capture import capture_claude

        if a.rotate != 60:
            raise SystemExit("capture --claude-https requires 60-second rotations")
        capture_claude(a.iface, a.out_dir, a.duration)
        return
    if a.header_only:
        from anchorgate.capture import capture_demo

        if a.rotate != 60:
            raise SystemExit("capture --header-only requires 60-second rotations")
        capture_demo(a.iface, a.out_dir, a.duration)
        return

    from anchorgate.capture import capture

    capture(a.iface, a.out_dir, a.rotate, a.duration)


def cmd_extract(a):
    from anchorgate.collections import NETBIRD_COLLECTION, is_evaluation_only_path
    from anchorgate.config import Settings
    from anchorgate.features.flows import build_flows, load_pcaps
    from anchorgate.features.sessions import build_sessions, _ai_mask

    s = Settings()
    if a.window:
        s.window_s = a.window
    from anchorgate.winpcap import is_netbird_capture
    paths = _pcaps(a)
    evaluation_only = any(is_netbird_capture(p) or is_evaluation_only_path(p) for p in paths)
    evaluation_only |= bool(a.proclog and is_evaluation_only_path(a.proclog))
    packets = load_pcaps(paths, s.tls_ports)
    flows = build_flows(packets)
    if s.session_key == "process":
        if not a.proclog:
            sys.exit("process extraction requires --proclog")
        from anchorgate.host import attribute_flows, load_proclog
        import pandas as pd
        print(f"attribution={s.attribution}")
        flows = attribute_flows(flows, pd.DataFrame(), load_proclog(a.proclog), s.attribution)
        packets = packets.merge(flows[["flow_key", "pid", "process_name", "anchor_label", "anchor_actor", "n_anchors"]], on="flow_key", how="left", validate="many_to_one")
        dropped = packets[(packets["process_name"] == "unknown") & ~_ai_mask(packets, s)]["flow_key"].nunique()
        print(f"dropped unknown non-AI flows={dropped}")
    sessions = build_sessions(packets, s)
    if evaluation_only:
        sessions["source"] = NETBIRD_COLLECTION
        flows["source"] = NETBIRD_COLLECTION
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    sessions.to_csv(a.out, index=False)
    print(f"packets={len(packets)} sessions={len(sessions)} -> {a.out}")
    if a.flows_out:
        flows.to_csv(a.flows_out, index=False)
        print(f"flows={len(flows)} -> {a.flows_out}")


def cmd_label(a):
    """Attach labels from available evidence after extraction.

    Anchor, reconciled run-window and process-name evidence do not change the
    model inputs; each has limitations and is not proof of intent.
    """
    import pandas as pd

    from anchorgate.collections import NETBIRD_COLLECTION, has_evaluation_rows, is_evaluation_only_path
    from anchorgate.labeling import load_anchors, label_flows, label_sessions

    from anchorgate.config import Settings
    from anchorgate.host import attribute_flows, load_proclog
    from anchorgate.run_windows import load_run_windows, match_run_window

    anchors = load_anchors(a.anchors)
    df = pd.read_csv(a.sessions, keep_default_na=False)
    evaluation_only = (
        (a.source or "").casefold() == NETBIRD_COLLECTION
        or has_evaluation_rows(df)
        or any(is_evaluation_only_path(p) for p in (a.sessions, a.anchors, a.proclog, a.runs_log) if p)
    )
    flow_data = None
    if a.flows:
        flow_data = pd.read_csv(a.flows, keep_default_na=False)
        evaluation_only |= is_evaluation_only_path(a.flows) or has_evaluation_rows(flow_data)
    settings = Settings()
    if settings.session_key == "process":
        if not a.proclog:
            sys.exit("process labeling requires --proclog")
        required = {"process_name", "pid", "endpoint_kind"}
        if not required.issubset(df.columns):
            sys.exit("sessions lack attribution; extract again with ANCHORGATE_SESSION_KEY=process")
        allowed = {x.casefold() for x in settings.benign_processes}
        out = df.copy()
        runs, reconciliation = load_run_windows(a.runs_log, anchors, load_proclog(a.proclog))
        print(f"run reconciliation: {dict(reconciliation)}")
        labels, tools, counts, subtypes, sources = [], [], [], [], []
        for row in out.itertuples(index=False):
            # Prefer direct evidence, then a reconciled run, then an allow-listed
            # process name. The source remains visible for later evaluation.
            matches = anchors[(anchors.pid == row.pid) & (anchors.pid != 0) & (anchors.ts_start <= row.window_end) & (anchors.ts_end >= row.window_start)]
            if flow_data is not None and not matches.empty:
                sf = flow_data[(flow_data.pid == row.pid) & (flow_data.start_ts < row.window_end) & (flow_data.end_ts >= row.window_start)]
                matches = matches[matches.apply(lambda a: not a.lport or ((sf.client_port == a.lport) & (sf.server_port == a.rport) & (sf.start_ts <= a.ts_end + 1) & (sf.end_ts >= a.ts_start - 1)).any(), axis=1)]
            if not matches.empty:
                counts_by_label = matches.groupby(["label", "actor"]).size().sort_values(ascending=False)
                label, tool = counts_by_label.index[0]
                labels.append(label); tools.append(tool); counts.append(len(matches))
                chosen = matches[(matches.label == label) & (matches.actor == tool)]
                values = chosen.loc[chosen.subtype != "", "subtype"]
                subtypes.append(values.value_counts().index[0] if not values.empty else "")
                sources.append("anchor")
            elif (run := match_run_window(row, runs)) is not None:
                labels.append("benign" if run["role"] == "L" else run["role"])
                tools.append(run["actor"]); counts.append(0); subtypes.append(run["subtype"]); sources.append("run_window")
            elif row.process_name.casefold() in allowed:
                labels.append("benign"); tools.append(row.process_name.casefold().removesuffix(".exe")); counts.append(0); subtypes.append(""); sources.append("process_name")
            else:
                labels.append(""); tools.append(""); counts.append(0); subtypes.append(""); sources.append("")
        out["label"] = labels; out["tool"] = tools; out["n_anchors"] = counts; out["subtype"] = subtypes; out["label_source"] = sources
        out["label_purity"] = (out["label"] != "").astype(float)
    else:
        out = label_sessions(df, anchors)
        out["tool"] = ""
        out["label_source"] = out["label"].map(lambda label: "anchor" if label else "")
        out["endpoint_kind"] = "unknown"
    out["source"] = NETBIRD_COLLECTION if evaluation_only else (a.source or "")
    out.to_csv(a.out, index=False)
    if settings.session_key == "process":
        print(f"run_window labels: {out.loc[out.label_source == 'run_window', 'label'].value_counts().to_dict()}")
    for column in ("label", "tool", "endpoint_kind"):
        print(f"{column} counts: {out[column].replace('', '(unlabeled)' if column == 'label' else '(none)').value_counts().to_dict()}")
    share = (out["label"] == "").mean() if len(out) else 0.0
    print(f"anchors={len(anchors)} sessions={len(out)} unlabeled_share={share:.2%} -> {a.out}")
    if settings.session_key == "process":
        unattributable = (out["endpoint_kind"] == "hosted") & (out["process_name"] == "unknown")
        scoped = out["endpoint_kind"].isin(["local", "mixed"]) | ((out["endpoint_kind"] == "hosted") & ~unattributable)
        eligible = out.loc[scoped]
        n_unlabeled = int((eligible["label"] == "").sum())
        gate_share = f"{n_unlabeled / len(eligible):.2%}" if len(eligible) else "undefined"
        print(f"Gate 1 scope: unlabeled={n_unlabeled}/{len(eligible)} share={gate_share}")
        print(f"unattributable (privacy filter): {int(unattributable.sum())}/{len(out)} share={(unattributable.mean() if len(out) else 0):.2%}")
    if a.flows:
        f = flow_data.copy()
        if settings.session_key == "process":
            labels, tools, subtypes = [], [], []
            gap = {}
            for flow in f.to_dict("records"):
                matching = anchors[(anchors.lport == flow["client_port"]) & (anchors.lport > 0) & (anchors.rport == flow["server_port"]) & (anchors.ts_start <= flow["end_ts"] + 1) & (anchors.ts_end >= flow["start_ts"] - 1)]
                if not matching.empty:
                    for role in matching["label"].unique():
                        if not any(int(x) == int(flow["pid"]) for x in matching.loc[matching.label == role, "pid"]):
                            gap[role] = gap.get(role, 0) + 1
                exact = matching[matching.pid == flow["pid"]] if flow["pid"] else matching.iloc[0:0]
                if not exact.empty:
                    labels.append(exact.iloc[0]["label"]); tools.append(exact.iloc[0]["actor"]); subtypes.append(exact.iloc[0]["subtype"])
                elif flow["process_name"].casefold() in allowed:
                    labels.append("benign"); tools.append(flow["process_name"].casefold().removesuffix(".exe")); subtypes.append("")
                else:
                    labels.append(""); tools.append(""); subtypes.append("")
            f["label"] = labels; f["tool"] = tools; f["subtype"] = subtypes; f["source"] = a.source or ""
            print(f"anchored flows missed by proclog attribution per role: {gap}")
        else:
            f = label_flows(f, anchors)
        if evaluation_only:
            f["source"] = NETBIRD_COLLECTION
        f.to_csv(a.flows_out or a.flows, index=False)


def cmd_train(a):
    from anchorgate.collections import read_training_csv
    from anchorgate.models import baseline

    try:
        df = read_training_csv(a.labeled)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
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

    from anchorgate.config import Settings
    settings = Settings()
    if a.session_key: settings.session_key = a.session_key
    det = Detector(a.model, Store(a.db), settings, a.proclog)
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

    if a.demo and not a.proclog and not a.replay:
        raise SystemExit('demo mode requires --proclog for gateway attribution')
    if not a.replay and (not a.db or not a.pcap_dir):
        raise SystemExit('serve requires --db and --pcap-dir unless --replay is supplied')
    key = 'process' if a.demo else a.session_key
    uvicorn.run(create_app(a.replay or a.db, a.model, a.pcap_dir or '.', watch=not a.no_watch, proclog=a.proclog, session_key=key, runs_log=a.runs_log, only_new=a.only_new, demo_mode=a.demo, replay=bool(a.replay), gateway_ip=a.gateway_ip), host=a.host, port=a.port, log_level="info")


def cmd_mock_llm(a):
    from anchorgate.lab.mock_llm import run

    run(a.certs, a.host, a.port)


def cmd_gateway(a):
    from anchorgate.capture import capture
    from anchorgate.netsetup import setup_gateway

    lab_iface = setup_gateway(a.lab_ip, a.wan_ip, a.dnat_to)
    capture(lab_iface, a.out_dir, a.rotate, a.duration)


def cmd_rebuild(a):
    from anchorgate.rebuild import rebuild_both_attributions
    rebuild_both_attributions(a.model, a.out, proclog=a.proclog, recording=a.recording, pcaps=a.pcap,
                              anchors=a.anchors or (), device_logs=a.device_log or (), gateway_id=a.gateway_id,
                              allow_missing_streams=a.allow_missing_streams)
    print((Path(a.out) / "summary.md").read_text(encoding="utf-8"), end="")


def cmd_lab_client(a):
    from anchorgate.lab.clients import main
    from anchorgate.lab.netbird import is_netbird_ipv4

    if a.gateway and a.target_host and is_netbird_ipv4(a.target_host):
        sys.exit("NetBird demo mode uses the existing route, without --gateway")
    if a.role == "L" and a.gateway:
        sys.exit("role L cannot use a gateway")
    if a.gateway:
        from anchorgate.netsetup import setup_client

        setup_client(a.gateway)
    if a.run_seconds is not None:
        import os
        os.environ["ANCHORGATE_RUN_SECONDS"] = str(a.run_seconds)
    import os
    if a.model:
        os.environ["LLM_MODEL"] = a.model
    if a.run_id:
        os.environ["ANCHORGATE_RUN_ID"] = a.run_id
    names = {"A": ("poll_s", "jitter", "result_probability", "result_size"), "B": ("cycle_s", "prompt_size", "upload_size", "streaming"), "C": ("gap", "jitter", "calls", "chunk_size"), "L": ("subtype", "interval_s", "jitter", "prompt_size", "turns", "upload_size")}
    params = {k: getattr(a, k) for k in names.get(a.role, ()) if getattr(a, k) is not None}
    main(a.role, a.profile, params, target_host=a.target_host)


def cmd_redteam(a):
    from anchorgate.redteam import run
    run(a.minutes_per_hour, a.max_parallel, a.runs_log, a.stop_file, a.role_weights)


def cmd_agent_runner(a):
    from anchorgate.agent_runner import run
    run(a.tool, a.model, a.tasks, a.workdir, a.runs_log, a.stop_file)


def cmd_certs(a):
    from anchorgate.lab.certs import ensure_certs

    print(ensure_certs(a.out))


def cmd_proclog(a):
    from anchorgate.config import Settings
    from anchorgate.proclog import run
    run(a.out, a.interval, a.attribution or Settings().attribution)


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
    """Make verification failures visible and return a failure exit status."""
    from anchorgate.winpcap import verify_details
    result = verify_details(Path(a.pcap_dir))
    files = result['loopback_files'] + result['network_files']
    frames = result['loopback_frames'] + result['network_frames']
    ok = files > 0 and frames > 0 and result['failures'] == 0
    print(f"{'PASS' if ok else 'FAIL'} loopback_files={result['loopback_files']} loopback_frames={result['loopback_frames']} network_files={result['network_files']} network_frames={result['network_frames']} failures={result['failures']}")
    print(f"failure_types={result['failure_types']}")
    for item in result['examples']:
        print(f"failure file={item['file']} frame={item['frame']} reason={item['reason']}")
    if not ok:
        raise SystemExit(1)


def cmd_sink(a):
    from anchorgate.lab.sink import run
    run(a.port, demo_mode=a.demo)


def cmd_device_logger(a):
    from anchorgate.device_logger import run
    from anchorgate.lab.clients import validate_demo_target
    from anchorgate.config import Settings
    from anchorgate.lab.netbird import is_netbird_ipv4
    gateway = validate_demo_target(a.gateway)
    if is_netbird_ipv4(gateway) and a.api_port != 8080:
        raise SystemExit("NetBird device-logger uses the demo API port 8080")
    spool = {"spool_dir": a.spool_dir} if a.spool_dir else {}
    run(gateway, a.api_port, a.interval, a.anchors, a.poll_interval, a.attribution or Settings().attribution,
        **spool)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="anchorgate", description="AnchorGate: AI-channel misuse detection from encrypted traffic metadata")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("redteam", help="run budgeted randomized emulators")
    c.add_argument("--minutes-per-hour", type=float, default=20)
    c.add_argument("--max-parallel", type=int, default=2)
    c.add_argument("--role-weights", help="relative weights A=<n>,B=<n>,C=<n>, optional L=<n>; default shuffled round-robin")
    c.add_argument("--runs-log", default="data/runs.jsonl")
    c.add_argument("--stop-file")
    c.set_defaults(fn=cmd_redteam)

    c = sub.add_parser("agent-runner", help="run coding tasks in an isolated worktree")
    c.add_argument("--tool", choices=["opencode", "codex-oss"], default="opencode")
    c.add_argument("--model", default="ollama/qwen3:8b", help="accepted for compatibility; task models are chosen randomly")
    c.add_argument("--tasks", default="tasks/agent_tasks.txt")
    c.add_argument("--workdir", default="data/agentwork")
    c.add_argument("--runs-log", default="data/runs.jsonl")
    c.add_argument("--stop-file")
    c.set_defaults(fn=cmd_agent_runner)

    c = sub.add_parser("sink", help="run an inert upload sink")
    c.add_argument("--port", type=int, default=18080)
    c.add_argument("--demo", action='store_true', help='listen on all IPv4 interfaces')
    c.set_defaults(fn=cmd_sink)

    c = sub.add_parser('device-logger', help='send process connection metadata to a demo gateway')
    c.add_argument('--gateway', required=True, help='gateway IP address')
    c.add_argument('--api-port', type=int, default=8080)
    c.add_argument('--interval', type=float, default=1.0, help='POST interval in seconds')
    c.add_argument('--poll-interval', type=float, help='lifetime TCP snapshot interval in seconds')
    c.add_argument('--attribution', choices=ATTRIBUTIONS, help='default ANCHORGATE_ATTRIBUTION or legacy')
    c.add_argument('--spool-dir', help='folder for the local copy of a "both" recording (default data/device-log)')
    c.add_argument('--anchors', help='optional local demo anchors for expected-run badges only')
    c.set_defaults(fn=cmd_device_logger)

    c = sub.add_parser("proclog", help="log new TCP connections")
    c.add_argument("--out", default="data/proclog")
    c.add_argument("--interval", type=float, help="fixed delay in seconds (default: 0.25 in legacy mode, else adaptive)")
    c.add_argument("--attribution", choices=ATTRIBUTIONS, help="default ANCHORGATE_ATTRIBUTION or legacy")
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

    c = sub.add_parser("verify-no-payload", help="verify loopback and sanitized network pcaps")
    c.add_argument("--pcap-dir", required=True)
    c.set_defaults(fn=cmd_verify)

    c = sub.add_parser("capture", help="capture packets on an interface to rotating pcaps (Linux, needs NET_RAW)")
    c.add_argument("--iface", required=True)
    c.add_argument("--out-dir", required=True)
    c.add_argument("--rotate", type=float, default=60.0, help="seconds per pcap file")
    capture_mode = c.add_mutually_exclusive_group()
    capture_mode.add_argument("--header-only", action="store_true", help="Docker demo headers only (IPv4 TCP 11434/18080, 60s rotations)")
    capture_mode.add_argument("--claude-https", action="store_true", help="Docker Claude lab TCP 443, sanitized in memory (60s rotations)")
    c.add_argument("--duration", type=float, default=None, help="stop after N seconds")
    c.set_defaults(fn=cmd_capture)

    for name, fn, helptext in (("extract", cmd_extract, "pcaps -> session feature CSV"), ("detect", cmd_detect, "pcaps -> predictions + alerts in SQLite")):
        c = sub.add_parser(name, help=helptext)
        c.add_argument("--pcap", action="append", help="pcap file (repeatable)")
        c.add_argument("--pcap-dir")
        if name == "extract":
            c.add_argument("--out", required=True, help="sessions CSV")
            c.add_argument("--flows-out", help="optional flows CSV")
            c.add_argument("--proclog", help="process log directory for process attribution")
            c.add_argument("--window", type=float, help="session window seconds (default ANCHORGATE_WINDOW_S or 60)")
        else:
            c.add_argument("--model", required=True)
            c.add_argument("--db", required=True)
            c.add_argument("--proclog")
            c.add_argument("--session-key", choices=["ip", "process"])
        c.set_defaults(fn=fn)

    c = sub.add_parser("label", help="join anchor logs to sessions (lab only)")
    c.add_argument("--sessions", required=True)
    c.add_argument("--anchors", required=True, help="directory of *.jsonl anchor logs")
    c.add_argument("--out", required=True)
    c.add_argument("--flows", help="optional flows CSV to label too")
    c.add_argument("--flows-out")
    c.add_argument("--proclog", help="process log directory")
    c.add_argument("--source", default="", help="data collection source")
    c.add_argument("--runs-log", default="data/runs.jsonl", help="scheduler run log for label-only fallback")
    c.set_defaults(fn=cmd_label)

    c = sub.add_parser("train", help="train baseline + conformal + open-set bundle")
    c.add_argument("--labeled", required=True)
    c.add_argument("--model-out", required=True)
    c.add_argument("--metrics-out")
    c.add_argument("--alpha", type=float, default=0.1)
    c.add_argument("--seed", type=int, default=0)
    c.set_defaults(fn=cmd_train)

    c = sub.add_parser("serve", help="REST API + background detection on new pcaps")
    c.add_argument("--db")
    c.add_argument("--model", default=os.environ.get("ANCHORGATE_DEMO_MODEL") or "data/models/stage-i-hosted-candidate.joblib", help="model bundle (default: ANCHORGATE_DEMO_MODEL or data/models/stage-i-hosted-candidate.joblib)")
    c.add_argument("--pcap-dir")
    c.add_argument("--replay", help="serve an existing database read-only")
    c.add_argument("--gateway-ip", help="demo interface IPv4 address for dashboard display")
    c.add_argument("--host", default="0.0.0.0")
    c.add_argument("--port", type=int, default=8080)
    c.add_argument("--no-watch", action="store_true")
    c.add_argument("--only-new", action="store_true", help="ignore pcaps present at server startup")
    c.add_argument('--demo', action='store_true', help='attribute remote device sessions by device and PID')
    c.add_argument("--proclog")
    c.add_argument("--session-key", choices=["ip", "process"], default="ip")
    c.add_argument("--runs-log", default="data/runs.jsonl")
    c.set_defaults(fn=cmd_serve)

    c = sub.add_parser("rebuild", help="score a recorded run under legacy and lifetime attribution")
    c.add_argument("--model", required=True)
    c.add_argument("--out", required=True, help="new output folder")
    c.add_argument("--proclog", required=True)
    c.add_argument("--recording", help="the gateway's stopped demo database")
    c.add_argument("--pcap", nargs="*", help="captures (default: the ones the recording processed)")
    c.add_argument("--anchors", nargs="*", help="anchor folders; they name roles and never affect sessions")
    c.add_argument("--device-log", nargs="*", help="device loggers' local copies (files or folders)")
    c.add_argument("--gateway-id", help="name of the gateway's own sessions (default: this machine)")
    c.add_argument("--allow-missing-streams", action="store_true",
                   help="score even if a sampler recorded nothing, and say so in the summary")
    c.set_defaults(fn=cmd_rebuild)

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
    c.add_argument("--role", required=True, choices=["benign", "A", "B", "C", "L"])
    c.add_argument("--profile", default="research", choices=["research", "coding"])
    c.add_argument("--gateway", help="set default route via this IP first (Docker lab)")
    c.add_argument("--run-seconds", type=float, help="stop after this many seconds")
    c.add_argument("--subtype", choices=["L1", "L2", "L3"])
    c.add_argument("--interval-s", type=float)
    c.add_argument("--turns", type=int)
    c.add_argument("--run-id")
    c.add_argument("--model")
    c.add_argument('--target-host', help='literal gateway IPv4 on the same local subnet; default 127.0.0.1')
    for flag in ("poll-s", "jitter", "result-probability", "cycle-s", "gap"):
        c.add_argument("--" + flag, type=float)
    for flag in ("result-size", "prompt-size", "upload-size", "calls", "chunk-size"):
        c.add_argument("--" + flag, type=int)
    c.add_argument("--streaming", action=argparse.BooleanOptionalAction, default=None)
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
