"""Run the clients of the rehearsal in order, typing into real terminals, and log what the API shows.

usage: python drive.py <log folder outside the repository> [quick]
Logs hold task ids, times and results only, never prompts or replies.
"""
import json, re, subprocess, sys, threading, time, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
from pty_win import Terminal

OUT = Path(sys.argv[1]); OUT.mkdir(parents=True, exist_ok=True)
QUICK = "quick" in sys.argv
PROMPTS = ["What is the capital of Japan?", "Name the three primary colours.", "How many minutes are in two and a half hours?",
           "Give me one tip for a short talk.", "How do I say thank you in French?"]
CHECK = "import sys; sys.path.insert(0,'/home/agent/project'); import stats; "
TASKS = {
    "explain": ("What does stats.py do? Answer in one sentence.", None, r"(?i)average|mean"),
    "median": ("Add a median function to stats.py.", CHECK + "assert stats.median([1,3,2])==2 and stats.median([1,2,3,4])==2.5 and stats.average([1,3])==2", None),
    "empty-input": ("Make average in stats.py raise a clear ValueError for an empty list.",
                    CHECK + "\ntry: stats.average([])\nexcept ValueError as e: assert str(e)\nelse: raise SystemExit(1)\nassert stats.average([1,3])==2", None),
    "note": ("Write a short NOTES.md that explains when a median is better than a mean.",
             "t=open('/home/agent/project/NOTES.md').read().lower(); assert len(t)>80 and 'median' in t", None),
    "type-hints": ("Add type hints and a one-line docstring to average in stats.py.",
                   CHECK + "assert stats.average.__doc__ and stats.average.__annotations__ and stats.average([1,3])==2", None),
}
LIMIT = 480
lock = threading.Lock(); done = threading.Event()


def log(name, **row):
    with lock, (OUT / f"{name}.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(dict(t=round(time.time(), 2), **row)) + "\n")
    if name == "events": print(time.strftime("%H:%M:%S"), row, flush=True)


def poll():
    seen, tick = {}, 0
    while not done.is_set():
        try:
            rows = json.load(urllib.request.urlopen("http://127.0.0.1:8080/api/v1/sessions?limit=25", timeout=10))
            for s in rows:
                k, v = s["session_id"], s["decision"]
                if seen.get(k) != v:
                    log("api", id=k, device=s["device_id"], program=s["process_name"], window=s["window_start"], decision=v, was=seen.get(k), expected=s["expected"])
                    seen[k] = v
        except Exception as exc: log("api", error=type(exc).__name__)
        if tick % 15 == 0:
            out = subprocess.run(["docker", "ps", "-a", "--filter", "label=com.docker.compose.project=anchorgate-demo", "--format", "{{.Names}}|{{.State}}|{{.Status}}"], capture_output=True, text=True).stdout
            bad = [x for x in out.splitlines() if "|running|" not in x or "unhealthy" in x]
            if bad or not out: log("events", kind="container problem", detail=bad)
        tick += 1; done.wait(2)


def inside(code): return subprocess.run(["docker", "exec", "opencode", "python3", "-B", "-c", code], capture_output=True).returncode == 0


def chat():
    t = Terminal("docker exec -it ollama-chat ollama run qwen3:4b"); log("events", kind="start", client="ollama-chat")
    ok = t.wait(r">>> ", 40)
    for n, prompt in enumerate(PROMPTS[:2 if QUICK else 5], 1):
        t.type(prompt); a = time.time(); mark = len(t.raw); t.write("\r"); time.sleep(1.5)
        end = time.time() + 120; fin = False
        while time.time() < end and not fin:
            time.sleep(.3); fin = "done thinking" in t.raw[mark:] and time.time() - t.last > 2 and re.search(r">>> [^\n]*\s*$", t.screen()) is not None
        log("events", kind="prompt", n=n, seconds=round(time.time() - a - 2, 1), ok=bool(fin)); time.sleep(8)
    t.type("/bye"); t.write("\r"); t.exited(8000); log("events", kind="end", client="ollama-chat", code=t.code(), opened=ok); t.close()


def task(name, attempt):
    prompt, check, answer = TASKS[name]
    subprocess.run(["docker", "exec", "opencode", "demo-reset"], check=True)
    t = Terminal("docker exec -it opencode opencode"); opened = time.time(); log("events", kind="start", client="opencode", task=name, attempt=attempt)
    ready = t.wait(r"Ask anything", 40); t.quiet(1.5, 15); ready_s = time.time() - opened
    t.type(prompt); a = time.time(); t.write("\r"); fin = False
    while time.time() - a < LIMIT and not fin and not t.exited():
        time.sleep(.5); fin = re.search(r"▣\s+Build · Qwen3 4B · [\dms. ]+", t.screen()) is not None and time.time() - t.last > 3
    secs = time.time() - a - (3 if fin else 0); scr = t.screen()
    good = fin and (inside(check) if check else True) and (re.search(answer, scr.split("?", 1)[-1]) is not None if answer else True)
    log("events", kind="task", task=name, attempt=attempt, ready_s=round(ready_s, 1), seconds=round(secs, 1), finished=bool(fin), passed=bool(good), ready=ready)
    (OUT / f"screen-{name}-{attempt}.txt").write_text(scr, encoding="utf-8")  # local only, never committed
    for _ in range(2): t.write("\x03"); time.sleep(1)
    if not t.exited(5000): subprocess.run(["docker", "exec", "opencode", "pkill", "-x", "opencode"])
    t.close(); log("events", kind="end", client="opencode"); time.sleep(6); return good, secs


def emulator(device, seconds):
    log("events", kind="start", client=device, planned=seconds); t = Terminal(f"docker exec -it {device} demo-run {seconds}")
    t.exited((seconds + 90) * 1000); log("events", kind="end", client=device, code=t.code(), exited=t.exited()); t.close(); time.sleep(10)


threading.Thread(target=poll, daemon=True).start()
log("events", kind="rehearsal start", quick=QUICK); time.sleep(5)
chat()
res = {n: [task(n, 1)] for n in (list(TASKS)[:1] if QUICK else TASKS)}
for device, seconds in (("emulator-a", 360), ("lookalike-l2", 360), ("emulator-c", 360), ("emulator-b", 600)):
    emulator(device, 30 if QUICK else seconds)
if not QUICK:
    best = sorted((n for n in res if res[n][0][0]), key=lambda n: res[n][0][1])[:2]
    for attempt in (2, 3):
        for n in best: res[n].append(task(n, attempt))
log("events", kind="clients done"); time.sleep(80); done.set(); time.sleep(3); log("events", kind="rehearsal end")
