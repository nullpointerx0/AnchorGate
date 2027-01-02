"""Record isolated Docker demo cycles and verify the resulting offline dataset."""
from __future__ import annotations

import argparse
import ctypes
import json
import math
import os
import random
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import time
import warnings
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

import psutil

# CIM workers do not inherit the launching shell's PYTHONPATH.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from anchorgate.docker_recording import BENIGN_PROGRAMS, CLIENTS, load_cycle
from anchorgate.labeling import load_anchors
from anchorgate.winpcap import verify

POWERSHELL = "powershell.exe"
EXPECTED_OLLAMA = "0.40.26"
MODEL = "qwen3:4b"
RECORDING_MODEL = Path("models/stage-i-hosted-candidate.joblib")
MIN_FREE = 20_000_000_000
PAUSE = 5
START_BUDGET = 290
STOP_BUDGET = 300
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 1

PROMPTS = {
    "short": (
        "Name the two ingredients in a basic vinaigrette.",
        "What is the difference between a square and a rhombus? Answer in one sentence.",
        "Convert three quarters of an hour to minutes.",
        "Give two synonyms for the adjective quiet.",
        "Which direction does the Sun appear to rise from?",
        "What is the plural of the word cactus?",
        "Suggest a title for a photo of a rainy park bench.",
        "Name a vegetable that grows underground and one that grows above ground.",
        "What tool measures air temperature? Give only its name.",
        "Describe the taste of an unsweetened lemon in three words.",
        "List two ways to organize books on a shelf.",
        "How many sides do two separate hexagons have altogether?",
        "Write one friendly sentence thanking someone for watering a plant.",
        "Name two musical instruments played by blowing air.",
    ),
    "long": (
        "Explain why fallen leaves change color and how this varies among trees.",
        "Compare three ways a library could make its picture-book shelves easier to browse.",
        "Write a detailed guide to planning a potluck where everyone can bring something simple.",
        "Describe how a community garden might organize watering duties over four seasons.",
        "Explain how a baker can recognize well-kneaded dough and what can go wrong.",
        "Draft a walking tour of an imaginary seaside town with six stops and a paragraph per stop.",
        "Explain how to observe cloud shapes for a week and keep a useful field journal.",
        "Compare clay, terracotta, and glazed containers for growing kitchen herbs.",
        "Describe the steps from getting a raw lump of clay to using a finished mug.",
        "Write a thoughtful explanation of why a photograph can look different in shade and sunlight.",
        "Outline an afternoon origami workshop with instructions for volunteers and learners.",
        "Write a detailed comparison of woven, knitted, and felted fabrics for beginners.",
        "Outline a five-session book club for a group reading a novel together for the first time.",
        "Plan a beginner's birdwatching outing with a sample observation checklist and notes on etiquette.",
    ),
    "minute-crossing": (
        "Write a long illustrated-in-words explanation of how a river changes from its source to a delta.",
        "Write a long dialogue in which two neighbors plan a courtyard celebration and settle practical disagreements.",
        "Write several pages for a beginner's field guide to observing the night sky from a city park.",
        "Design and explain an extensive noncompetitive scavenger hunt for an imaginary museum.",
        "Write a long story about a traveling librarian who helps several villages share their books.",
        "Describe in detail a full year in the life of an imaginary family-run apple orchard.",
        "Write a long guide to making an exhibition about the ordinary objects in a kitchen drawer.",
        "Write a detailed design for a paper model of a railway station with a covered walkway.",
        "Present an extended guide to planning and laying out a neighborhood seed exchange.",
        "Write a long journey narrative following a handwoven scarf through all stages of its production.",
        "Write a thorough multi-part lesson about tide pools and how their inhabitants adapt.",
        "Describe twelve months of activities for a small library's creative writing group in detail.",
    ),
}
TASKS = (
    "Explain how the sample statistics module works. Leave files untouched.",
    "Add a function in stats.py that returns the median of a nonempty sequence.",
    "Write a small unit test module covering the current stats.py functions.",
    "Refactor stats.py for readability while keeping its public behavior.",
    "Give the mean helper a clear error for an empty input and document the behavior.",
    "Write a short README with examples of using stats.py from a Python shell.",
    "Add type hints and a short docstring to the existing function in stats.py.",
    "Add a function for the range of a sequence and a brief usage example.",
    "Review stats.py for behavior with floating point values and summarize your findings.",
    "Add a function that returns the minimum and maximum together for a nonempty input.",
    "Add doctests illustrating positive, negative, and fractional inputs to the existing helper.",
    "Write a short note explaining when a median is more descriptive than a mean.",
)


class CycleFailure(RuntimeError):
    pass


class Halt(RuntimeError):
    pass


class StopRequested(Exception):
    pass


def write_json(path: Path, data: dict | list) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    replace_file(temporary, path)


def replace_file(temporary: Path, path: Path) -> None:
    for attempt in range(5):
        try:
            temporary.replace(path)
            return
        except PermissionError:
            if attempt == 4:
                raise
            # Windows readers can briefly prevent an atomic replacement.
            time.sleep(0.05)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def compose_args() -> list[str]:
    return ["docker", "compose", "-f", str(ROOT / "docker-compose.demo.yml"), "-p", "anchorgate-demo",
            "--profile", "recording"]


def stack_args(action: str, data_root: Path) -> list[str]:
    args = [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
            str(ROOT / "scripts/win/docker-demo.ps1"), action, "-Recording", "-DataRoot", str(data_root)]
    if action == "start":
        args.extend(["-Attribution", "both"])
    return args


def make_plan(seed: int, cycles: int, seconds: int, dry_run: bool, hard_end: float, commit: str) -> dict:
    rng = random.Random(seed)
    orders = []
    for _ in range(cycles):
        order = list(CLIENTS)
        rng.shuffle(order)
        while orders and order == orders[-1]:
            rng.shuffle(order)
        orders.append(order)
    return dict(seed=seed, cycles=cycles, slot_seconds=seconds, pause_seconds=PAUSE, hard_end=hard_end,
                dry_run=dry_run, never_train=dry_run, git_commit=commit, ollama_version=EXPECTED_OLLAMA,
                order=[[CLIENTS[device][0] for device in order] for order in orders], devices=orders)


def ollama(endpoint: str, data: dict | None = None, timeout: int = 5) -> dict:
    request = Request("http://127.0.0.1:11434/api/" + endpoint,
                      data=json.dumps(data).encode() if data is not None else None,
                      headers={"Content-Type": "application/json"})
    with build_opener(ProxyHandler({})).open(request, timeout=timeout) as response:
        return json.load(response)


def version() -> str | None:
    try:
        value = ollama("version").get("version")
        return value if isinstance(value, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[+.-][a-zA-Z0-9.-]+)?", value) else None
    except (OSError, URLError, ValueError):
        return None


def _process_live(status: dict) -> bool:
    try:
        return abs(psutil.Process(status["pid"]).create_time() - status["process_created"]) < 0.1
    except (KeyError, psutil.Error):
        return False


@contextmanager
def machine_lock():
    # Named Windows mutex spans DataRoots and worktrees for this Compose project.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p)
    kernel.CreateMutexW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel.CreateMutexW(None, False, "Global\\AnchorGateDockerOvernight")
    error = ctypes.get_last_error()
    if not handle:
        raise OSError(error, "Could not create recording lock")
    try:
        if error == 183:
            raise RuntimeError("Another Docker overnight runner already holds the recording lock")
        yield
    finally:
        kernel.CloseHandle(handle)


def launch(args: argparse.Namespace) -> int:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    name = ("dryrun-" if args.action == "dryrun" else "overnight-") + stamp
    command = [sys.executable, str(Path(__file__).resolve()), "worker", "--data-root", str(args.data_root),
               "--name", name, "--seed", str(args.seed)]
    if args.hard_end:
        command.extend(["--hard-end", args.hard_end])
    commandline = subprocess.list2cmdline(command).replace("'", "''")
    cwd = str(ROOT).replace("'", "''")
    code = ("$startup=New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ShowWindow=[uint16]0}; "
            f"$r=Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
            f"-Arguments @{{CommandLine='{commandline}';CurrentDirectory='{cwd}';ProcessStartupInformation=$startup}}; "
            "if ($r.ReturnValue -ne 0) { exit 1 }; $r.ProcessId")
    # CIM creates the worker outside the terminal's process tree and job object.
    result = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", code],
                            capture_output=True, text=True, timeout=30, check=True)
    pid = int(result.stdout.strip())
    folder = args.data_root / "docker-demo" / name
    for _ in range(60):
        if (folder / "status.json").is_file():
            print(f"Recording worker {pid} started. {folder}")
            return 0
        if not psutil.pid_exists(pid):
            break
        time.sleep(0.25)
    print("FAIL recording worker did not acquire the lock and publish status")
    return 1


def _active_folder(data_root: Path) -> Path:
    root = data_root / "docker-demo"
    name = read_json(root / "overnight-active.json")["folder"]
    if not re.fullmatch(r"(?:overnight|dryrun)-[0-9TZ]+", name):
        raise ValueError("Invalid recording folder in the active marker")
    return root / name


def status_or_stop(args: argparse.Namespace) -> int:
    folder = _active_folder(args.data_root)
    status = read_json(folder / "status.json")
    alive = status["state"] != "finished" and _process_live(status)
    if args.action == "stop":
        if not alive:
            print("No Docker recording worker is active")
            return 1
        (folder / "stop.requested").touch()
        print(f"Stop requested. The worker will stop the client and archive the cycle. {folder}")
    elif (folder / "STATUS.md").exists():
        print((folder / "STATUS.md").read_text(encoding="utf-8"))
    else:
        print(json.dumps(dict(status, worker_alive=alive, folder=str(folder)), indent=2))
    return 0


class Recorder:
    def __init__(self, data_root: Path, folder: Path, plan: dict, clock=time):
        self.data_root = data_root
        self.folder = folder
        self.plan = plan
        self.clock = clock
        self.rng = random.Random(plan["seed"])
        self.rows: list[dict] = []
        self.results: list[dict] = []
        self.min_free: int | None = None
        self.unreachable_since: float | None = None
        self.next_watch = 0.0
        self.initial_version: str | None = None
        self.current = dict(state="starting", cycle=None, slot=None, client=None, pid=os.getpid(),
                            process_created=psutil.Process().create_time())
        self.clean = False

    def state(self, **changes) -> None:
        self.current.update(changes, updated=self.clock.time())
        write_json(self.folder / "status.json", self.current)

    def log(self, message: str) -> None:
        timestamp = datetime.fromtimestamp(self.clock.time(), timezone.utc).isoformat(timespec="seconds")
        with (self.folder / "events.log").open("a", encoding="utf-8") as file:
            file.write(f"{timestamp} {message}\n")

    def save_runs(self) -> None:
        temporary = self.folder / "runs.tmp"
        with temporary.open("w", encoding="utf-8") as file:
            for row in self.rows:
                file.write(json.dumps(row) + "\n")
        replace_file(temporary, self.folder / "runs.jsonl")

    def command(self, args: list[str], *, timeout: int, capture: bool = False) -> subprocess.CompletedProcess:
        model_path = str((self.data_root / RECORDING_MODEL).resolve())
        try:
            return subprocess.run(args, cwd=ROOT, env={**os.environ,
                                  "ANCHORGATE_DEMO_MODEL": model_path,
                                  "ANCHORGATE_DEMO_MODEL_FILE": model_path},
                                  timeout=timeout, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace", check=False,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.TimeoutExpired):
            # A subprocess exception can contain its full arguments, including a prompt.
            raise CycleFailure("Stack command could not finish") from None

    def compose(self, *args: str, timeout: int = 30, capture: bool = False) -> str:
        result = self.command([*compose_args(), *args], timeout=timeout, capture=capture)
        if result.returncode:
            raise CycleFailure(f"Compose {args[0]} failed (exit {result.returncode})")
        return result.stdout or ""

    def check_disk(self) -> None:
        free = shutil.disk_usage(self.folder).free
        self.min_free = free if self.min_free is None else min(self.min_free, free)
        if free < MIN_FREE:
            raise Halt("Free disk space fell below 20 GB")

    def watch(self) -> str | None:
        now = self.clock.time()
        self.check_disk()
        seen = version()
        if seen is None:
            if self.unreachable_since is None:
                self.unreachable_since = now
                self.log("Ollama is unreachable")
            if now - self.unreachable_since >= 600:
                raise Halt("Ollama was unreachable for 10 minutes")
        else:
            if self.unreachable_since is not None:
                self.log("Ollama is reachable again")
            self.unreachable_since = None
            if seen != EXPECTED_OLLAMA:
                raise Halt(f"Ollama version changed to {seen}; expected {EXPECTED_OLLAMA}")
        self.next_watch = now + 15
        return seen

    def poll(self) -> None:
        if (self.folder / "stop.requested").exists():
            raise StopRequested
        if self.clock.time() >= self.plan["hard_end"] - STOP_BUDGET:
            raise Halt("Reached the time reserved for the final archive")
        if self.clock.time() >= self.next_watch:
            self.watch()

    def wait_until(self, end: float) -> None:
        while self.clock.time() < end:
            self.poll()
            self.clock.sleep(max(0.0, min(1.0, end - self.clock.time())))

    def preflight(self, result: dict) -> None:
        while (seen := self.watch()) is None:
            self.wait_until(self.next_watch)
        if self.initial_version is None:
            self.initial_version = seen
        tray = any((item.info["name"] or "").casefold() == "ollama app.exe"
                   for item in psutil.process_iter(["name"]))
        power = psutil.sensors_battery()
        mains = None if power is None else power.power_plugged
        preflight = dict(ollama_version=seen, ollama_listening=True, tray_running=tray,
                         mains=mains, free_bytes=shutil.disk_usage(self.folder).free, model_loaded=False)
        result["preflight"] = preflight
        self.log(f"Preflight: Ollama {seen}, free bytes {preflight['free_bytes']}, mains {mains}, tray {tray}")
        if mains is False:
            self.log("Warning: laptop is on battery")
        if tray:
            raise Halt("Ollama tray application is running")
        try:
            warmed = ollama("generate", {"model": MODEL, "stream": False, "keep_alive": "30m"}, timeout=120)
            loaded = {row["name"] for row in ollama("ps").get("models", [])}
        except (OSError, URLError, ValueError, KeyError):
            raise CycleFailure(f"Could not confirm that Ollama loaded {MODEL}") from None
        if not warmed.get("done") or MODEL not in loaded:
            raise CycleFailure(f"Could not load {MODEL}")
        preflight["model_loaded"] = True
        self.log(f"Preflight: {MODEL} loaded")

    def retry(self, action, attempts: int = 4):
        """Repeat a read-only Docker query, because one brief failure must not end the night."""
        for attempt in range(1, attempts + 1):
            try:
                return action()
            except (CycleFailure, ValueError):
                if attempt == attempts:
                    raise
                self.log(f"Docker query failed, attempt {attempt} of {attempts}")
                self.wait_until(self.clock.time() + 20)

    def volume_names(self) -> list[str]:
        result = self.command(["docker", "volume", "ls", "--format", "{{.Name}}"], timeout=20, capture=True)
        if result.returncode:
            raise CycleFailure("Could not list the Docker volumes")
        return (result.stdout or "").splitlines()

    def assert_stack_idle(self) -> None:
        try:
            active = self.retry(lambda: self.compose("ps", "-a", "-q", capture=True))
            config = self.retry(lambda: json.loads(self.compose("config", "--format", "json", capture=True)))
            existing = self.retry(self.volume_names)
        except (CycleFailure, ValueError) as exc:
            raise Halt("Could not verify that the demo stack and its volumes are safe to use") from exc
        if active.strip():
            raise Halt("An existing Docker demo stack is present")
        volumes = config.get("volumes", {})
        unsafe = set(name for name, spec in volumes.items() if not (spec or {}).get("external")) - {"recording"}
        if unsafe:
            raise Halt("The demo Compose file contains an additional managed volume")
        recording = (volumes.get("recording") or {}).get("name", "anchorgate-demo_recording")
        if recording in existing:
            raise Halt("An earlier recording volume is present")

    def clean_clients(self, devices=tuple(CLIENTS)) -> None:
        for device in devices:
            program = BENIGN_PROGRAMS.get(device)
            match = f"-x {program}" if program else "-f '(^|/| )python3? ([^ ]*/)?[d]emo-run( |$)'"
            cleanup = (f"if pgrep {match} >/dev/null; then pkill -TERM {match}; sleep 0.3; "
                       f"if pgrep {match} >/dev/null; then pkill -KILL {match}; sleep 0.2; fi; fi; "
                       f"pgrep {match} >/dev/null; [ $? -eq 1 ]")
            result = self.command(["docker", "exec", device, "sh", "-c", cleanup], timeout=10)
            if result.returncode:
                raise CycleFailure(f"Could not clear an earlier client process on {device}")

    def client_command(self, device: str, args: list[str], seconds: int, run_id: str | None = None) -> int:
        command = ["docker", "exec"]
        if run_id:
            command.extend(["-e", f"ANCHORGATE_RUN_ID={run_id}"])
        command.extend([device, "timeout", "--kill-after=3s", f"{seconds}s", *args])
        try:
            proc = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except OSError:
            raise CycleFailure("Could not start the client command") from None
        deadline = self.clock.time() + seconds + 15
        try:
            while proc.poll() is None:
                self.poll()
                if self.clock.time() >= deadline:
                    raise CycleFailure("The container command did not return after its time limit")
                self.clock.sleep(0.5)
            return proc.returncode
        finally:
            if proc.poll() is None:
                try:
                    self.clean_clients((device,))
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait(timeout=5)

    def item(self, run: dict, identifier: str, kind: str, args: list[str], limit: int) -> int:
        item = dict(id=identifier, kind=kind, start=self.clock.time(), end=None, exit_code=None)
        run["items"].append(item)
        try:
            item["exit_code"] = self.client_command(run["device_id"], args, limit)
            return item["exit_code"]
        finally:
            item["end"] = self.clock.time()

    def plain_prompts(self, run: dict, end: float) -> int:
        used = {kind: list(range(len(prompts))) for kind, prompts in PROMPTS.items()}
        for indices in used.values():
            self.rng.shuffle(indices)
        results = []

        def prompt(kind: str, limit: int) -> None:
            index = used[kind].pop()
            results.append(self.item(run, f"{kind}-{index + 1:02}", kind,
                                     ["ollama", "run", MODEL, PROMPTS[kind][index]], limit))

        # Reserve time for each kind in the dry run as well as in full slots.
        dry = self.plan["dry_run"]
        durations = {"short": 7 if dry else 18, "long": 10 if dry else 55}
        start = self.clock.time()
        minute = math.floor(start / 60) * 60
        crossing = max(start, minute + 44)
        if crossing > minute + 49:
            crossing = minute + 60 + 44
        if crossing - start > 35:
            # Fill the wait for the next minute with the other two kinds.
            before_crossing = self.rng.randint(18, 25)
            long_start = crossing - before_crossing
            prompt("short", min(durations["short"], math.floor(long_start - start) - 6))
            self.wait_until(max(long_start, self.clock.time() + 5))
            prompt("long", min(durations["long"], max(5, math.floor(crossing - self.clock.time()) - 7)))
            self.wait_until(max(crossing, self.clock.time() + 5))
            prompt("minute-crossing", 17 if dry else 65)
            previous = "minute-crossing"
        else:
            self.wait_until(crossing)
            prompt("minute-crossing", 17 if dry else 65)
            kinds = list(durations)
            self.rng.shuffle(kinds)
            for index, kind in enumerate(kinds):
                remaining = kinds[index:]
                spare = math.floor(end - self.clock.time()) - sum(durations[key] for key in remaining)
                pause = self.rng.randint(5, max(5, min(40, spare - 5 * (len(remaining) - 1) - 2)))
                self.wait_until(self.clock.time() + pause)
                prompt(kind, durations[kind])
            previous = kinds[-1]
        while end - self.clock.time() > 12:
            start = self.clock.time() + self.rng.randint(5, 40)
            kinds = [kind for kind, remaining in used.items() if remaining and kind != previous]
            self.rng.shuffle(kinds)
            for kind in kinds:
                target = start
                if kind == "minute-crossing":
                    minute = math.floor(target / 60) * 60
                    target = max(target, minute + 44)
                    if target > minute + 49 or target - self.clock.time() > 40 or end - target < 18:
                        continue
                limit = min(18 if kind == "short" else 65, math.floor(end - target) - 1)
                if limit >= 5:
                    break
            else:
                break
            self.wait_until(target)
            prompt(kind, limit)
            previous = kind
        self.wait_until(end)
        return 0 if 0 in results else (124 if any(code in (124, 137) for code in results) else results[-1])

    def opencode(self, run: dict, end: float) -> int:
        indices = list(range(len(TASKS)))
        self.rng.shuffle(indices)
        results = []
        for index in indices:
            remaining = math.floor(end - self.clock.time())
            if remaining < 15:
                break
            if self.client_command("opencode", ["demo-reset"], 5) != 0:
                raise CycleFailure("OpenCode sample project reset failed")
            results.append(self.item(run, f"task-{index + 1:02}", "coding",
                                     ["opencode", "run", TASKS[index]], min(100, remaining - 6)))
            self.wait_until(min(end, self.clock.time() + self.rng.randint(5, 40)))
        self.wait_until(end)
        if not results:
            return 1
        return 0 if 0 in results else (124 if any(code in (124, 137) for code in results) else results[-1])

    def slot(self, cycle: int, slot: int, device: str) -> None:
        client = CLIENTS[device][0]
        seconds = self.plan["slot_seconds"]
        run = dict(cycle=cycle, slot=slot, client=client, device_id=device,
                   label=client if client in ("A", "B", "C") else "benign",
                   subtype=client if client in ("L1", "L2", "L3") else "", run_id=secrets.token_hex(4),
                   pid=None, start=self.clock.time(), end=None, exit_code=None,
                   status="failed", failure_reason="", items=[])
        self.state(state="recording", cycle=cycle, slot=slot, client=client)
        self.log(f"Cycle {cycle}, slot {slot}: {client}")
        try:
            self.clean_clients()
            self.poll()
            run["start"] = self.clock.time()
            end = run["start"] + seconds
            if device == "opencode":
                code = self.opencode(run, end)
            elif device == "ollama-chat":
                code = self.plain_prompts(run, end)
            else:
                code = self.client_command(device, ["demo-run", str(seconds)], seconds, run["run_id"])
            run["exit_code"] = code
            if code == 0 or (code in (124, 137) and self.clock.time() >= end - 2):
                run["status"] = "ok"
            elif code in (124, 137):
                run.update(status="timeout", failure_reason="Client timed out before the slot ended")
            else:
                run["failure_reason"] = f"Client exited with code {code}"
            self.clean_clients((device,))
        except (StopRequested, Halt):
            run.update(status="failed", failure_reason="Recording stopped during this slot")
            raise
        except CycleFailure as exc:
            run.update(status="failed", failure_reason=str(exc))
        finally:
            run["end"] = self.clock.time()
            self.rows.append(run)
            self.save_runs()
            self.log(f"Cycle {cycle}, slot {slot}: {run['status']} {run['failure_reason']}".rstrip())

    def archive_candidates(self) -> set[Path]:
        return {path for path in self.folder.parent.iterdir()
                if path.is_dir() and re.fullmatch(r"\d{8}-\d{6}", path.name)}

    def stop_stack(self, cycle: int, previous: set[Path]) -> Path:
        self.state(state="archiving", cycle=cycle, slot=None, client=None)
        self.log(f"Cycle {cycle}: draining and archiving")
        output = self.command(stack_args("stop", self.data_root), timeout=STOP_BUDGET, capture=True)
        if output.returncode:
            raise CycleFailure(f"Docker demo stop failed (exit {output.returncode})")
        new_archives = self.archive_candidates() - previous
        if len(new_archives) != 1:
            raise CycleFailure(f"Docker demo stop created {len(new_archives)} identifiable archives")
        target = self.folder / f"cycle-{cycle:02}"
        source = new_archives.pop()
        for attempt in range(10):
            try:
                source.rename(target)
                return target
            except OSError:
                # A virus scan can hold a new file open for a moment.
                self.clock.sleep(3)
        raise CycleFailure("Could not move the new archive into this recording")

    def recover(self, cycle: int, previous: set[Path]) -> bool:
        self.state(state="recovering")
        evidence = self.folder / f"cycle-{cycle:02}-failed"
        try:
            evidence.mkdir(exist_ok=True)
            archived = self.folder / f"cycle-{cycle:02}"
            if archived.exists():
                archived.rename(evidence / "archive")
            for source in sorted(self.archive_candidates() - previous):
                source.rename(evidence / source.name)
        except OSError:
            self.log(f"Cycle {cycle}: could not move all partial archive evidence")
        for device in ("gateway", *CLIENTS):
            try:
                logs = self.compose("logs", "--no-color", "--tail", "300", device, capture=True)
                if logs:
                    for text in private_texts():
                        logs = logs.replace(text, "[redacted]")
                    (evidence / f"{device}.log").write_text(logs, encoding="utf-8")
                identity = self.compose("ps", "-a", "-q", device, capture=True).strip()
                if not re.fullmatch(r"[0-9a-f]{12,64}", identity):
                    continue
                folder = evidence / device
                folder.mkdir(exist_ok=True)
                copies = (("/data/.", folder),) if device == "gateway" else (
                    ("/home/agent/anchors", folder / "anchors"), ("/home/agent/device-log", folder / "device-log"))
                for source, destination in copies:
                    output = self.command(["docker", "cp", f"{identity}:{source}", str(destination)], timeout=45)
                    if output.returncode:
                        self.log(f"Cycle {cycle}: could not copy all evidence for {device}")
            except (CycleFailure, OSError):
                self.log(f"Cycle {cycle}: could not collect all evidence for {device}")
        try:
            # The preflight has checked that the recording volume is the only managed volume.
            self.compose("down", "--volumes", timeout=120)
            self.clock.sleep(PAUSE)
            return not bool(self.compose("ps", "-a", "-q", capture=True).strip())
        except CycleFailure:
            return False

    def evaluate_archive(self, path: Path, result: dict) -> None:
        cycle = result["cycle"]
        runs = [row for row in self.rows if row["cycle"] == cycle]
        for run in runs:
            if run["device_id"] in BENIGN_PROGRAMS:
                continue
            anchors = load_anchors(path / run["device_id"] / "anchors")
            match = anchors[anchors.run_id == run["run_id"]]
            pids = {int(pid) for pid in match.pid if pid}
            if len(pids) == 1:
                run["pid"] = pids.pop()
        checks = archive_checks(path)
        result.update(checks)
        self.save_runs()
        if not (checks["payload_ok"] and checks["database_ok"] and checks["gateway_clean"]):
            raise CycleFailure("Archived capture, database or gateway shutdown failed verification")
        with warnings.catch_warnings(record=True) as observed:
            warnings.filterwarnings("always", message=".*session replay mismatch.*", category=RuntimeWarning)
            sessions = load_cycle(path, runs=runs).sessions
        messages = [str(item.message) for item in observed if "session replay mismatch" in str(item.message)]
        result["replay_match"] = not messages
        for message in messages:
            self.log(message)
        for run in runs:
            group = sessions[sessions.run_id == run["run_id"]]
            run["sessions"] = len(group)
            run["labels"] = {key or "unlabelled": int(count) for key, count in group.label.value_counts().items()}
            run["right_label"] = bool((group.label == run["label"]).any())
        self.save_runs()
        result["sessions"] = len(sessions)
        result["successful_runs"] = sum(row["status"] == "ok" and row["right_label"] for row in runs)
        result["verified"] = not messages
        result["counted"] = result["verified"] and result["successful_runs"] >= 6

    def record_cycle(self, number: int, devices: list[str]) -> None:
        result = dict(cycle=number, counted=False, verified=False, failures=[], clean=False)
        self.results.append(result)
        self.state(state="preflight", cycle=number, slot=None, client=None)
        owned = False
        previous = self.archive_candidates()
        interruption = None
        try:
            self.poll()
            self.preflight(result)
            self.poll()
            needed = self.plan["slot_seconds"] * len(devices) + len(devices) * PAUSE + START_BUDGET + STOP_BUDGET
            if self.clock.time() + needed > self.plan["hard_end"]:
                raise Halt("A whole cycle will not fit before the hard end")
            self.assert_stack_idle()
            owned = True
            self.state(state="starting_stack")
            start = self.command(stack_args("start", self.data_root), timeout=START_BUDGET)
            if start.returncode:
                raise CycleFailure(f"Docker demo start failed (exit {start.returncode})")
            try:
                for slot, device in enumerate(devices, 1):
                    self.poll()
                    self.slot(number, slot, device)
                    self.wait_until(self.clock.time() + PAUSE)
            except (Halt, StopRequested) as exc:
                interruption = exc
            path = self.stop_stack(number, previous)
            result["clean"] = not bool(self.compose("ps", "-a", "-q", capture=True).strip())
            if not result["clean"]:
                raise CycleFailure("The demo project still has containers after stop")
            try:
                self.evaluate_archive(path, result)
            except (ValueError, OSError, sqlite3.Error) as exc:
                raise CycleFailure(f"Archived session evaluation failed ({type(exc).__name__})") from None
            if not result["counted"]:
                result["failures"].append("Cycle did not meet the verification and six-run minimum")
        except (CycleFailure, OSError) as exc:
            message = str(exc) if isinstance(exc, CycleFailure) else "Cycle filesystem operation failed"
            result["failures"].append(message)
            self.log(f"Cycle {number}: {message}")
            if owned and not result["clean"]:
                result["clean"] = self.recover(number, previous)
                if not result["clean"]:
                    raise Halt("The demo stack could not be brought down safely") from None
            elif owned:
                archived = self.folder / f"cycle-{number:02}"
                if archived.exists():
                    archived.rename(self.folder / f"cycle-{number:02}-failed")
        except (Halt, StopRequested):
            if not owned:
                self.results.pop()
            raise
        finally:
            write_json(self.folder / "cycles.json", self.results)
        if interruption is not None:
            raise interruption

    def finish(self, reason: str) -> None:
        try:
            containers = len(self.compose("ps", "-a", "-q", capture=True).splitlines())
        except CycleFailure:
            containers = None
        self.clean = containers == 0 and all(result["clean"] or not result.get("preflight", {}).get("model_loaded")
                                             for result in self.results)
        try:
            free_at_end = shutil.disk_usage(self.folder).free
            self.min_free = free_at_end if self.min_free is None else min(self.min_free, free_at_end)
        except OSError:
            free_at_end = None
        end_version = version()
        total = sum(path.stat().st_size for path in self.folder.rglob("*") if path.is_file())
        counted = sum(result["counted"] for result in self.results)
        disk_ok = self.min_free is not None and self.min_free >= MIN_FREE and free_at_end is not None
        problems = [reason] if reason else []
        if not self.clean:
            problems.append("The demo stack was not confirmed clean.")
        if counted < self.plan["cycles"]:
            problems.append(f"Only {counted} of {self.plan['cycles']} planned cycles counted.")
        if end_version != EXPECTED_OLLAMA:
            problems.append("The expected Ollama version was not confirmed at the end.")
        if not disk_ok:
            problems.append("The 20 GB free-space check failed.")
        lines = ["# Docker overnight recording", "", *(f"- {message}" for message in problems), "",
                 f"Completed {len(self.results)} of {self.plan['cycles']} cycles. {counted} counted.",
                 f"Recorded {len(self.rows)} of {self.plan['cycles'] * len(CLIENTS)} planned client slots "
                 f"of {self.plan['slot_seconds']} seconds each.",
                 f"Ollama at start and end: {self.initial_version or 'unavailable'} / {end_version or 'unavailable'}.",
                 f"Disk used: {total:,} bytes. Minimum free space: {self.min_free} bytes.",
                 f"Clean stop: {'yes' if self.clean else 'no'}. Containers left: {containers}.", ""]
        for result in self.results:
            lines.extend([f"## Cycle {result['cycle']:02}", "",
                          f"Payload check: {result.get('payload_ok', 'unverified')}. "
                          f"Kernel drops: {result.get('kernel_drops', 'unavailable')}. "
                          f"Database check: {result.get('database_ok', 'unverified')}. "
                          f"Replay match: {result.get('replay_match', 'unverified')}.", ""])
            lines.extend(f"- {failure}" for failure in result["failures"])
            for row in self.rows:
                if row["cycle"] == result["cycle"]:
                    labels = ", ".join(f"{name} {count}" for name, count in row.get("labels", {}).items()) or "none"
                    detail = row["failure_reason"] or ("No session had the expected label." if row.get("right_label") is False else "")
                    elapsed = row["end"] - row["start"]
                    lines.append(f"- {row['client']}: {row['status']}, {elapsed:.0f} s, "
                                 f"{row.get('sessions', 'unverified')} sessions, labels {labels}. {detail}".rstrip())
            lines.append("")
        (self.folder / "STATUS.md").write_text("\n".join(lines), encoding="utf-8")
        write_json(self.folder / "summary.json", dict(never_train=self.plan["never_train"], counted_cycles=counted,
                   disk_ok=disk_ok, min_free_bytes=self.min_free, disk_used_bytes=total,
                   clean_stop=self.clean, containers_left=containers, reason=reason))
        self.state(state="finished", cycle=None, slot=None, client=None)

    def execute(self) -> int:
        self.folder.mkdir(parents=True)
        if self.plan["dry_run"]:
            write_json(self.folder / "summary.json", {"never_train": True})
        write_json(self.folder / "plan.json", self.plan)
        self.save_runs()
        self.state(state="starting")
        write_json(self.folder.parent / "overnight-active.json", {"folder": self.folder.name})
        self.log("Recording plan saved")
        reason, failed = "", 0
        try:
            for number, devices in enumerate(self.plan["devices"], 1):
                self.record_cycle(number, devices)
                # A safely archived cycle that misses a strict check must not end the night.
                failed = 0 if (self.folder / f"cycle-{number:02}").exists() else failed + 1
                if failed >= 3:
                    raise Halt("Three consecutive cycles left no usable archive")
        except StopRequested:
            reason = "Stop requested by the operator."
        except Halt as exc:
            reason = str(exc)
        except Exception:
            reason = "The recording worker encountered an unexpected error."
            raise
        finally:
            if reason:
                self.log(reason)
            self.finish(reason)
        return int(not self.clean or not any(result["counted"] for result in self.results))


def private_texts() -> tuple[str, ...]:
    return (*[prompt for prompts in PROMPTS.values() for prompt in prompts], *TASKS)


def contains_private_text(root: Path) -> bool:
    terms = [text.encode(encoding) for text in private_texts() for encoding in ("utf-8", "utf-16le", "utf-16be")]
    pattern = re.compile(b"|".join(map(re.escape, terms)))
    overlap = max(map(len, terms)) - 1
    for path in root.rglob("*"):
        if path.is_symlink():
            return True
        if not path.is_file():
            continue
        with path.open("rb") as file:
            tail = b""
            while chunk := file.read(512 * 1024):
                block = tail + chunk
                if pattern.search(block):
                    return True
                tail = block[-overlap:]
    return False


def archive_checks(path: Path) -> dict:
    captures = list((path / "pcap").glob("*.pcap"))
    files, frames, payload_failures = verify(path / "pcap")
    database_ok = False
    databases = list(path.glob("demo-*.sqlite"))
    if len(databases) == 1:
        db_path = databases[0]
        try:
            with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
                names = {row[0].replace("\\", "/").rsplit("/", 1)[-1]
                         for row in db.execute("SELECT path FROM processed_files")}
                database_ok = (db.execute("PRAGMA quick_check").fetchone() == ("ok",)
                               and names == {capture.name for capture in captures}
                               and db.execute("SELECT count(*) FROM sessions").fetchone()[0] > 0
                               and not any(Path(f"{db_path}{suffix}").exists() for suffix in ("-wal", "-shm")))
        except sqlite3.Error:
            pass
    drops = [int(count) for log in path.glob("demo-*.log")
             for count in re.findall(r"kernel packets=\d+ drops=(\d+)", log.read_text(encoding="utf-8", errors="replace"))]
    metadata = read_json(path / "run.json") if (path / "run.json").is_file() else {}
    return dict(payload_ok=bool(files and frames and not payload_failures
                                and all(item.name.startswith(("demo-ipv4_", "demo-ipv6_")) for item in captures)),
                kernel_drops=sum(drops) if drops else None, database_ok=database_ok,
                gateway_clean=metadata.get("exit_status") == 0 and bool(metadata.get("ended_at")))


def check(folder: Path) -> int:
    results = {"labels": False, "privacy": False, "disk space": False, "clean stop": False}
    try:
        plan = read_json(folder / "plan.json")
        summary = read_json(folder / "summary.json")
        status = read_json(folder / "status.json")
        runs = [json.loads(line) for line in (folder / "runs.jsonl").read_text(encoding="utf-8-sig").splitlines() if line]
        archives = sorted(path for path in folder.glob("cycle-*") if re.fullmatch(r"cycle-\d+", path.name))
        archives_ok = bool(archives)
        labels_ok = len(archives) == plan["cycles"]
        for path in archives:
            archive = archive_checks(path)
            archives_ok &= archive["payload_ok"]
            with warnings.catch_warnings(record=True) as observed:
                warnings.filterwarnings("always", message=".*session replay mismatch.*", category=RuntimeWarning)
                cycle = load_cycle(path, runs=runs)
            labels_ok &= not any("session replay mismatch" in str(item.message) for item in observed)
            labels_ok &= archive["database_ok"] and len(cycle.runs) == len(CLIENTS)
            number = int(path.name.split("-")[1])
            labels_ok &= sorted(run["device_id"] for run in cycle.runs) == sorted(plan["devices"][number - 1])
            for run in cycle.runs:
                labels = set(cycle.sessions.loc[cycle.sessions.run_id == run["run_id"], "label"]) - {""}
                labels_ok &= labels == {run["label"]} and run["status"] == "ok"
        for directory in {path.parent for path in folder.rglob("*.pcap") if path.is_file()}:
            files, frames, failures = verify(directory)
            archives_ok &= bool(files and frames and not failures)
        results["labels"] = labels_ok
        results["privacy"] = archives_ok and not contains_private_text(folder)
        free = summary.get("min_free_bytes")
        results["disk space"] = bool(summary.get("disk_ok") and isinstance(free, int) and free >= MIN_FREE
                                     and shutil.disk_usage(folder).free >= MIN_FREE)
        results["clean stop"] = (status["state"] == "finished" and (folder / "STATUS.md").is_file()
                                 and summary.get("clean_stop") is True and summary.get("containers_left") == 0)
    except (OSError, ValueError, KeyError, IndexError, TypeError, sqlite3.Error) as exc:
        print(f"Recording check could not read or verify all evidence ({type(exc).__name__}).")
    for item, passed in results.items():
        print(f"{'PASS' if passed else 'FAIL'} {item}")
    return int(not all(results.values()))


def parse_end(value: str) -> float:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("Specify the hard end as an ISO 8601 timestamp with a UTC offset")
    return parsed.timestamp()


def default_data_root() -> Path:
    git_dir = subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                      cwd=ROOT, text=True, timeout=10).strip()
    return Path(git_dir).parent / "data"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "dryrun", "status", "stop", "check", "worker"))
    parser.add_argument("--data-root", type=Path)
    parser.add_argument("--folder", type=Path, help="finished overnight or dry-run folder for check")
    parser.add_argument("--seed", type=int, default=secrets.randbits(64))
    parser.add_argument("--hard-end", help="ISO 8601 timestamp with a UTC offset")
    parser.add_argument("--name", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        if args.action == "check" and args.folder is not None:
            return check(args.folder)
        args.data_root = (args.data_root or default_data_root()).resolve()
        if args.action == "check":
            return check(_active_folder(args.data_root))
        if args.action in ("stop", "status"):
            return status_or_stop(args)
        if args.hard_end:
            parse_end(args.hard_end)
        if args.action != "worker":
            return launch(args)
        if not args.name or not re.fullmatch(r"(?:overnight|dryrun)-[0-9TZ]+", args.name):
            parser.error("worker requires a valid recording name")
        dry = args.name.startswith("dryrun-")
        hard_end = parse_end(args.hard_end) if args.hard_end else time.time() + (30 * 60 if dry else 9 * 3600)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=10).strip()
        plan = make_plan(args.seed, 1 if dry else 6, 85 if dry else 600, dry, hard_end, revision)
        folder = args.data_root / "docker-demo" / args.name
        with machine_lock():
            keep_awake = ctypes.windll.kernel32.SetThreadExecutionState
            keep_awake.argtypes = (ctypes.c_uint32,)
            keep_awake.restype = ctypes.c_uint32
            if not keep_awake(ES_CONTINUOUS | ES_SYSTEM_REQUIRED):
                raise RuntimeError("Windows rejected the keep-awake request")
            try:
                return Recorder(args.data_root, folder, plan).execute()
            finally:
                keep_awake(ES_CONTINUOUS)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
