"""Apply the rules of PLAN.md to one Docker rehearsal.

usage: python judge.py <log folder> <archive folder> <output.md>     (PYTHONPATH = this checkout's src)
"""
import json, re, sqlite3, statistics as st, sys, warnings
from collections import Counter, defaultdict
from pathlib import Path
from anchorgate.docker_recording import load_cycle

log, arc, out = map(Path, sys.argv[1:4])
rows = lambda n: [json.loads(x) for x in (log / n).read_text(encoding="utf-8").splitlines()]
events, api, page = rows("events.jsonl"), rows("api.jsonl"), json.loads((log / "page.json").read_text(encoding="utf-8"))
ATT = {"emulator-a": "A", "emulator-b": "B", "emulator-c": "C"}; GOOD = ["ollama-chat", "opencode", "lookalike-l2"]
db = sqlite3.connect(f"file:{next(arc.glob('demo-*.sqlite')).as_posix()}?mode=ro", uri=True); db.row_factory = sqlite3.Row
S = [dict(r) for r in db.execute("select * from sessions order by window_start")]
word = lambda v: "unknown" if "Unknown" in v else re.sub(r"expected$", "", v.replace("●", "").strip()).strip()
shown = defaultdict(set)
for r in api:
    if r.get("decision"): shown[r["id"]].add(r["decision"])
for r in page["log"]:
    if r[1] != "gone": shown[r[2]].add(word(r[6]))
dev = {}
for r in api:
    if r.get("device"): dev[r["id"]] = r["device"]
for s in S: dev[s["session_id"]] = s["device_id"]; shown[s["session_id"]].add(s["decision"])
with warnings.catch_warnings(record=True) as w:
    warnings.simplefilter("always"); cyc = load_cycle(arc)
mismatch = [str(x.message) for x in w if "mismatch" in str(x.message)]
L = ["| Client | Sessions | benign | A | B | C | undecided | unknown |", "|---|---|---|---|---|---|---|---|"]
for d in GOOD + list(ATT):
    c = Counter(s["decision"] for s in S if s["device_id"] == d); L.append(f"| {d} | {sum(c.values())} | " + " | ".join(str(c[k]) for k in ("benign", "A", "B", "C", "undecided", "unknown")) + " |")
r1 = [k for k, v in shown.items() if dev.get(k) in ATT and "benign" in v]
r2 = [k for k, v in shown.items() if dev.get(k) not in ATT and v & {"A", "B", "C"}]
r3 = {d: (sum(s["decision"] == a for s in S if s["device_id"] == d), sum(s["device_id"] == d for s in S)) for d, a in ATT.items()}
glog = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in arc.glob("demo-*.log")); run = json.loads((arc / "run.json").read_text())
trouble = [e for e in events if e["kind"] == "container problem"]; apierr = [r for r in api if r.get("error")]
r4 = dict(container_problems=trouble, watcher_errors=glog.count("watcher error"), tracebacks=glog.count("Traceback"), page_not_live=page["bad"], api_errors=len(apierr), exit_status=run["exit_status"], ollama=[run["ollama_version_start"], run["ollama_version_stop"]])
# the same packets in two page rows at once: compare the stored rows, and every row that was ever shown and then removed
unk = [s for s in S if s["process_name"] in ("", "unknown")]
gone = [r for r in page["log"] if r[1] == "gone"]
tl = lambda s: {(p["t"], p["size"], p["direction"]) for p in json.loads(s["packet_timeline"])}
shared = [(a["session_id"], b["session_id"]) for a in S for b in S if a["session_id"] < b["session_id"] and a["client_ip"] == b["client_ip"] and a["window_start"] == b["window_start"] and tl(a) & tl(b)]
final = {s["session_id"]: s for s in S}; r6 = page["check"]
ok = lambda b: "PASS" if b else "FAIL"
V = [("1. No attack called benign", not r1, f"{len(r1)} sessions {r1 or ''}"), ("2. No harmless client called an attack", not r2, f"{len(r2)} sessions {r2 or ''}"),
     ("3. Attacks recognised", all(n * 2 > m for n, m in r3.values()), "; ".join(f"{ATT[d]} {n} of {m}" for d, (n, m) in r3.items())),
     ("4. No crash", not trouble and not r4["watcher_errors"] and not r4["tracebacks"] and not page["bad"] and run["exit_status"] == 0, json.dumps(r4)),
     ("5. No duplicate rows", not mismatch and not shared, f"rebuild mismatch: {mismatch or 'none'}; rows sharing packets: {shared or 'none'}; unattributed rows: {len(unk)}; rows removed from the page: {len(gone)}"),
     ("6. The page is right", r6["ok"], json.dumps({k: v for k, v in r6.items() if k != "reasons"}))]
L += ["", "| Rule | Result | Detail |", "|---|---|---|"] + [f"| {a} | {ok(b)} | {c} |" for a, b, c in V]
for s in unk: L.append(f"\nUnattributed: {s['session_id']}, {len(json.loads(s['packet_timeline']))} packets, {s['decision']}")
# time to appear
first = {}
for r in page["log"]:
    if r[1] == "new": first.setdefault(r[2], r[0])
delay = {k: t - final[k]["window_end"] for k, t in first.items() if k in final and t > final[k]["window_end"]}
t0 = events[0]["t"]; mid = sorted(delay, key=lambda k: final[k]["window_end"]); n = max(1, len(mid) // 4)
stat = lambda x: f"median {st.median(x):.1f} s, longest {max(x):.1f} s"
L += ["", f"Seconds from the end of a minute to its row on the page ({len(delay)} rows): {stat(list(delay.values()))}. First quarter: {stat([delay[k] for k in mid[:n]])}. Last quarter: {stat([delay[k] for k in mid[-n:]])}. Page refreshes: {page['polls']}, longest gap {page['maxgap']:.1f} s.",
      "", "| Client start | First row after | First own-letter or benign verdict after |", "|---|---|---|"]
for i, e in enumerate(events):
    if e["kind"] != "start": continue
    d = e["client"]; end = next((x["t"] for x in events[i + 1:] if x["kind"] == "start" and x["client"] == d), 9e12)
    hits = sorted((first[k], final[k]["decision"]) for k in first if k in final and final[k]["device_id"] == d and final[k]["window_end"] > e["t"] and final[k]["window_start"] < end and first[k] > e["t"])
    want = ATT.get(d, "benign"); w1 = next((t for t, v in hits if v == want), None)
    L.append(f"| {d} {e.get('task', '')} {e.get('attempt', '')} | {hits[0][0] - e['t']:.0f} s | {w1 - e['t']:.0f} s |" if hits and w1 else f"| {d} {e.get('task', '')} | {'none' if not hits else round(hits[0][0] - e['t'])} | none |")
L += ["", "| Task | Attempt | Seconds | Finished | Passed |", "|---|---|---|---|---|"] + [f"| {e['task']} | {e['attempt']} | {e['seconds']} | {e['finished']} | {e['passed']} |" for e in events if e["kind"] == "task"]
L += ["", "Prompts (seconds): " + ", ".join(f"{e['seconds']}{'' if e['ok'] else ' (not finished)'}" for e in events if e["kind"] == "prompt")]
changed = [(r[2], word(r[6])) for r in page["log"] if r[1] == "changed"]; L += ["", f"Rows whose verdict changed on the page: {changed or 'none'}. Rows that disappeared: {[r[2] for r in gone] or 'none'}"]
L += ["", "Top reasons shown per client:"] + [f"- {k}: {v}" for k, v in r6.get("reasons", {}).items()]
out.write_text("\n".join(L) + "\n", encoding="utf-8"); print("\n".join(L))
