from __future__ import annotations

import json
import runpy
import shutil
import subprocess
from pathlib import Path

from anchorgate.collections import is_evaluation_only_path
from anchorgate.store import Store
from conftest import _frame, write_pcap


namespace = runpy.run_path(str(Path(__file__).parents[1] / "scripts/docker_overnight.py"))
Recorder = namespace["Recorder"]
CLIENTS = namespace["CLIENTS"]


def test_stack_commands_pin_the_recording_bundle(tmp_path, monkeypatch):
    monkeypatch.setenv("ANCHORGATE_DEMO_MODEL", "some-other-model.joblib")
    monkeypatch.setenv("ANCHORGATE_DEMO_MODEL_FILE", "some-other-mount.joblib")
    bundle = str(tmp_path / "models/stage-i-hosted-candidate.joblib")

    def run(args, *, env, **kwargs):
        assert env["ANCHORGATE_DEMO_MODEL"] == bundle
        assert env["ANCHORGATE_DEMO_MODEL_FILE"] == bundle
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(subprocess, "run", run)
    recorder = FakeRecorder(tmp_path)
    Recorder.command(recorder, namespace["stack_args"]("start", tmp_path), timeout=10)
    Recorder.command(recorder, [*namespace["compose_args"](), "config"], timeout=10)


class Clock:
    def __init__(self):
        self.now = 1800.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakeRecorder(Recorder):
    def __init__(self, tmp_path, cycles=1, fail_start=False, stop_during_slot=False):
        clock = Clock()
        plan = namespace["make_plan"](147, cycles, 85, True, 99999, "test")
        super().__init__(tmp_path, tmp_path / "docker-demo" / "dryrun-20270101T010000Z", plan, clock)
        self.stack_started = False
        self.fail_start = fail_start
        self.stop_during_slot = stop_during_slot
        self.stack_starts = 0
        self.commands = []

    def check_disk(self):
        self.min_free = 50_000_000_000

    def watch(self):
        self.check_disk()
        self.next_watch = self.clock.time() + 15
        return namespace["EXPECTED_OLLAMA"]

    def preflight(self, result):
        self.initial_version = self.watch()
        result["preflight"] = {"model_loaded": True}

    def command(self, args, *, timeout, capture=False):
        self.commands.append(args)
        code, output = 0, ""
        if args[0] == namespace["POWERSHELL"]:
            assert "-Recording" in args
            if "start" in args:
                assert args[-2:] == ["-Attribution", "both"]
                self.stack_started = True
                self.stack_starts += 1
                code = int(self.fail_start and self.stack_starts == 1)
            else:
                assert "stop" in args and self.stack_started
                self.archive()
                self.stack_started = False
        elif args[1] == "compose":
            action = args[args.index("recording") + 1]
            if action == "config":
                output = json.dumps({"volumes": {"recording": {}}})
            elif action == "ps" and self.stack_started:
                output = "a" * 64 + "\n"
            elif action == "logs":
                output = "Synthetic service log\n"
            elif action == "down":
                assert "--volumes" in args
                self.stack_started = False
        elif args[1] == "exec":
            assert "pgrep" in args[-1]
        return subprocess.CompletedProcess(args, code, output)

    def client_command(self, device, args, seconds, run_id=None):
        if self.stop_during_slot:
            (self.folder / "stop.requested").touch()
            self.poll()
        self.clock.sleep(seconds if run_id else 1)
        return 0

    def archive(self):
        path = self.folder.parent / f"20270101-0100{self.stack_starts:02}"
        (path / "pcap").mkdir(parents=True)
        db = Store(path / "demo-fake.sqlite")
        packets = []
        for run in self.rows:
            if run["cycle"] != self.current["cycle"]:
                continue
            device = run["device_id"]
            ip = CLIENTS[device][1]
            name = namespace["BENIGN_PROGRAMS"].get(device, "python3")
            ts = run["start"] + 0.125
            packets.append((ts, _frame(ip, "172.30.0.2", 42000, 11434, b"synthetic")[:54]))
            window = int(ts // 60) * 60
            with db.conn:
                db.conn.execute("INSERT INTO devices VALUES (?, ?, ?, ?, ?)", (device, "linux", ip, ts, 0))
                db.conn.execute("INSERT INTO device_connections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (device, ts, 17, name, ip, 42000, "172.30.0.2", 11434, None, "legacy"))
            db.upsert_session(dict(session_id=f"{device}:{name}:17@{window}", device_id=device,
                                   client_ip=ip, pid=17, process_name=name, window_start=window,
                                   window_end=window + 60, decision="benign", top_label="benign",
                                   probabilities={"benign": 1.0}, prediction_set=["benign"],
                                   outlier_score=-0.5, model_version="fake", packet_timeline=[
                                       {"t": ts - window, "size": len(b"synthetic"), "direction": "up"}]))
            if name == "python3":
                anchors = path / device / "anchors"
                anchors.mkdir(parents=True)
                anchor = dict(run_id=run["run_id"], pid=17, ts_start=ts, ts_end=ts + 0.125, src_ip=ip,
                              actor=device, label=run["label"], event="llm_call", dst_host="172.30.0.2",
                              subtype=run["subtype"])
                (anchors / "lab.jsonl").write_text(json.dumps(anchor) + "\n", encoding="utf-8")
        db.mark_processed("/data/pcap/demo-ipv4_fake.pcap", len(packets))
        db.conn.close()
        write_pcap(path / "pcap" / "demo-ipv4_fake.pcap", packets)
        namespace["write_json"](path / "run.json", {"exit_status": 0, "ended_at": "fake"})
        (path / "demo-fake.log").write_text("[capture] kernel packets=8 drops=0\n", encoding="utf-8")


def test_fake_archive_replay_and_dryrun_check(tmp_path, monkeypatch, capsys):
    runner = FakeRecorder(tmp_path)
    globals_ = Recorder.finish.__globals__
    monkeypatch.setitem(globals_, "version", lambda: namespace["EXPECTED_OLLAMA"])
    monkeypatch.setattr(shutil, "disk_usage", lambda _: shutil._ntuple_diskusage(100 * 10**9, 40 * 10**9, 60 * 10**9))
    assert runner.execute() == 0
    assert is_evaluation_only_path(runner.folder / "cycle-01")
    assert len(runner.rows) == 8
    assert all(row["right_label"] and row["status"] == "ok" for row in runner.rows)
    chat = next(row for row in runner.rows if row["client"] == "plain prompts")
    assert {item["kind"] for item in chat["items"]} == set(namespace["PROMPTS"])
    assert namespace["check"](runner.folder) == 0
    assert capsys.readouterr().out.splitlines() == ["PASS labels", "PASS privacy", "PASS disk space", "PASS clean stop"]
    (runner.folder / "unsafe.bin").write_bytes(b"x" * (512 * 1024 - 2) + namespace["TASKS"][0].encode())
    assert namespace["check"](runner.folder) == 1
    assert "FAIL privacy" in capsys.readouterr().out


def test_failed_start_preserves_logs_and_continues(tmp_path, monkeypatch):
    runner = FakeRecorder(tmp_path, cycles=2, fail_start=True)
    monkeypatch.setitem(Recorder.finish.__globals__, "version", lambda: namespace["EXPECTED_OLLAMA"])
    assert runner.execute() == 0
    assert runner.results[0]["failures"] == ["Docker demo start failed (exit 1)"]
    assert (runner.folder / "cycle-01-failed/gateway.log").exists()
    assert runner.results[1]["successful_runs"] == 8
    assert not runner.stack_started


def test_archived_cycles_that_miss_checks_do_not_end_the_night(tmp_path, monkeypatch):
    runner = FakeRecorder(tmp_path, cycles=4)
    monkeypatch.setitem(Recorder.finish.__globals__, "version", lambda: namespace["EXPECTED_OLLAMA"])
    evaluate = runner.evaluate_archive

    def uncounted(path, result):
        evaluate(path, result)
        result["counted"] = False

    runner.evaluate_archive = uncounted
    runner.execute()
    assert runner.stack_starts == 4


def test_brief_docker_and_file_errors_do_not_lose_a_cycle(tmp_path, monkeypatch):
    runner = FakeRecorder(tmp_path)
    monkeypatch.setitem(Recorder.finish.__globals__, "version", lambda: namespace["EXPECTED_OLLAMA"])
    command, failed, moves = runner.command, set(), []

    def flaky(args, **options):
        kind = next((name for name in ("ps", "config", "volume") if name in args), None)
        if kind and kind not in failed:
            failed.add(kind)
            return subprocess.CompletedProcess(args, 1, "")
        return command(args, **options)

    rename = Path.rename

    def locked(path, target):
        if Path(target).name == "cycle-01" and len(moves) < 2:
            moves.append(path)
            raise PermissionError("file in use")
        return rename(path, target)

    runner.command = flaky
    monkeypatch.setattr(Path, "rename", locked)
    assert runner.execute() == 0
    assert failed == {"ps", "config", "volume"} and len(moves) == 2
    assert runner.results[0]["counted"]


def test_existing_recording_volume_still_stops_the_recorder(tmp_path, monkeypatch):
    runner = FakeRecorder(tmp_path)
    monkeypatch.setitem(Recorder.finish.__globals__, "version", lambda: namespace["EXPECTED_OLLAMA"])
    runner.volume_names = lambda: ["anchorgate-demo_recording"]
    runner.execute()
    assert runner.stack_starts == 0
    assert "earlier recording volume" in (runner.folder / "STATUS.md").read_text(encoding="utf-8")


def test_stop_request_archives_current_cycle(tmp_path, monkeypatch):
    runner = FakeRecorder(tmp_path, stop_during_slot=True)
    monkeypatch.setitem(Recorder.finish.__globals__, "version", lambda: namespace["EXPECTED_OLLAMA"])
    assert runner.execute() == 1
    assert len(runner.rows) == 1
    assert runner.rows[0]["status"] == "failed"
    assert (runner.folder / "cycle-01/run.json").exists()
    assert "Stop requested by the operator" in (runner.folder / "STATUS.md").read_text(encoding="utf-8")
    assert not runner.stack_started


def test_hard_end_prevents_starting_an_incomplete_cycle(tmp_path, monkeypatch):
    runner = FakeRecorder(tmp_path)
    runner.plan["hard_end"] = runner.clock.time() + 1000
    monkeypatch.setitem(Recorder.finish.__globals__, "version", lambda: namespace["EXPECTED_OLLAMA"])
    assert runner.execute() == 1
    assert runner.stack_starts == 0
    assert "will not fit" in (runner.folder / "STATUS.md").read_text(encoding="utf-8")


def test_dryrun_prompt_mix_at_each_second_of_a_minute(tmp_path):
    runner = FakeRecorder(tmp_path)
    runner.folder.mkdir(parents=True)
    for fraction in (0, 1):
        def duration(_device, _args, limit):
            runner.clock.sleep(limit * fraction)
            return 0

        runner.client_command = duration
        for second in range(60):
            runner.clock.now = 1800 + second + 0.75
            end = runner.clock.time() + 85
            run = dict(device_id="ollama-chat", items=[])
            assert runner.plain_prompts(run, end) == 0
            items = run["items"]
            assert {item["kind"] for item in items} == set(namespace["PROMPTS"])
            assert all(35 <= item["start"] % 60 <= 50 for item in items if item["kind"] == "minute-crossing")
            assert all(5 <= second["start"] - first["end"] <= 40 for first, second in zip(items, items[1:]))
            assert runner.clock.time() <= end
