"""Apply Part 2 of PLAN.md to one solo run.

usage: python judge_solo.py <recording folder> <api.jsonl> <page.json> <output.md>   (PYTHONPATH = this checkout's src)
The recording folder holds demo-active/, pcap/, proclog/ and solo-anchors-*/ (the worktree's data folder, or its copy).
"""
import glob, json, re, socket, sqlite3, subprocess, sys
from collections import Counter, defaultdict
from pathlib import Path, PureWindowsPath
import pandas as pd
from anchorgate.config import Settings
from anchorgate.features.flows import build_flows, load_pcaps
from anchorgate.features.sessions import build_sessions
from anchorgate.host import attribute_device_packets, attribute_flows, load_proclog

rec, api, page, out = Path(sys.argv[1]), sys.argv[2], json.loads(Path(sys.argv[3]).read_text(encoding="utf-8")), Path(sys.argv[4])
state = json.loads((rec / "demo-active/last-solo.json").read_text(encoding="utf-8-sig"))
db = sqlite3.connect(f"file:{(rec / 'demo-active' / PureWindowsPath(state['database']).name).as_posix()}?mode=ro", uri=True); db.row_factory = sqlite3.Row
S = [dict(r) for r in db.execute("select * from sessions order by window_start")]
anchors = rec / PureWindowsPath(state["anchors"]).name
role = {}
for name, client in (("A", "A"), ("B", "B"), ("L", "L2")):
    for line in (anchors / f"lab-{name}.jsonl").read_text(encoding="utf-8").splitlines(): role[json.loads(line)["pid"]] = client
word = lambda v: "unknown" if "Unknown" in v else re.sub(r"expected$", "", v.replace("●", "").strip()).strip()
name_of = lambda program, pid: role.get(int(pid or 0)) or (program if int(pid or 0) else "unattributed")
shown, who = defaultdict(set), {}
for line in Path(api).read_text(encoding="utf-8").splitlines():
    r = json.loads(line); shown[r["id"]].add(r["decision"]); who[r["id"]] = name_of(r["program"], r["pid"])
for s in S: shown[s["session_id"]].add(s["decision"]); who[s["session_id"]] = name_of(s["process_name"], s["pid"])
for r in page["log"]:
    if r[1] != "gone": shown[r[2]].add(word(r[6]))
ATT = ("A", "B")
r1 = [k for k, v in shown.items() if who.get(k) in (*ATT, "unattributed") and "benign" in v]
r2 = [k for k, v in shown.items() if who.get(k) not in ATT and v & {"A", "B", "C"}]
r3 = {a: (sum(who[s["session_id"]] == a and s["decision"] == a for s in S), sum(who[s["session_id"]] == a for s in S)) for a in ATT}
logs = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in (rec / "demo-active").glob("*.log"))
trouble = dict(watcher_errors=logs.count("watcher error"), tracebacks=logs.count("Traceback"), page_not_live=page["bad"])
# offline rebuild from the files the live detector used, the same way it joins them
settings = Settings(); settings.session_key = "process"
files = sorted({rec / "pcap" / PureWindowsPath(r[0]).name for r in db.execute("select path from processed_files")})
packets = load_pcaps(files, settings.tls_ports)
flows = attribute_flows(build_flows(packets), pd.DataFrame(), load_proclog(rec / "proclog"))
packets = packets.merge(flows[["flow_key", "pid", "process_name"]], on="flow_key", validate="many_to_one")
devices = [dict(zip(("device_id", "os", "ip"), tuple(r)[:3])) for r in db.execute("select * from devices")]
packets = attribute_device_packets(packets, [], [], socket.gethostname())
rebuilt = set(build_sessions(packets, settings).session_id); stored = {s["session_id"] for s in S}
tl = lambda s: {(p["t"], p["size"], p["direction"]) for p in json.loads(s["packet_timeline"])}
shared = [(a["session_id"], b["session_id"]) for a in S for b in S if a["session_id"] < b["session_id"] and a["client_ip"] == b["client_ip"] and a["window_start"] == b["window_start"] and tl(a) & tl(b)]
payload = subprocess.run([sys.executable, "-m", "anchorgate.cli", "verify-no-payload", "--pcap-dir", str(rec / "pcap")], capture_output=True, text=True)
V = [("1. No attack called benign", not r1, r1 or "none"), ("2. No harmless client called an attack", not r2, r2 or "none"),
     ("3. Attacks recognised", all(2 * n > m for n, m in r3.values()), "; ".join(f"{a} {n} of {m}" for a, (n, m) in r3.items())),
     ("4. No crash", not any(trouble.values()), json.dumps(trouble)),
     ("5. No duplicate rows", rebuilt == stored and not shared, f"live only {sorted(stored - rebuilt) or 'none'}; rebuild only {sorted(rebuilt - stored) or 'none'}; rows sharing packets {shared or 'none'}; devices registered {len(devices)}"),
     ("7. Header-only", payload.returncode == 0, payload.stdout.splitlines()[0] if payload.stdout else payload.stderr[-200:])]
L = ["| Program | Sessions | benign | A | B | C | undecided | unknown |", "|---|---|---|---|---|---|---|---|"]
names = ["A", "B", "L2"] + sorted({who[s["session_id"]] for s in S} - {"A", "B", "L2"})
for n in names:
    c = Counter(s["decision"] for s in S if who[s["session_id"]] == n); L.append(f"| {n} | {sum(c.values())} | " + " | ".join(str(c[k]) for k in ("benign", "A", "B", "C", "undecided", "unknown")) + " |")
L += ["", "| Rule | Result | Detail |", "|---|---|---|"] + [f"| {a} | {'PASS' if b else 'FAIL'} | {c} |" for a, b, c in V]
first = {}
for r in page["log"]:
    if r[1] == "new": first.setdefault(r[2], r[0])
delay = sorted(first[s["session_id"]] - s["window_end"] for s in S if s["session_id"] in first and first[s["session_id"]] > s["window_end"])
changed = [(r[2], word(r[6])) for r in page["log"] if r[1] == "changed"]
L += ["", f"Model: {', '.join(sorted({s['model_version'] for s in S}))}. End of minute to row on the page: median {delay[len(delay) // 2]:.1f} s, longest {delay[-1]:.1f} s ({len(delay)} rows). Verdicts that changed on the page: {changed or 'none'}.",
      "", f"Overall: {'PASS' if all(v[1] for v in V) else 'FAIL'}"]
out.write_text("\n".join(L) + "\n", encoding="utf-8"); print("\n".join(L))
