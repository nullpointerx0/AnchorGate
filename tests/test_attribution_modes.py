"""The attribution setting: the old behaviour, both samplers together, and rescoring a run."""
from __future__ import annotations

import importlib.util
import json
import socket
import sqlite3
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx
import pandas as pd
import pytest

from anchorgate import breakglass, device_logger, host, legacy_attribution, proclog
from anchorgate.config import Settings, join_mode
from anchorgate.rebuild import rebuild_both_attributions
from anchorgate.schemas import DeviceBatch
from anchorgate.store import Store
from conftest import _frame, write_pcap

ROOT = Path(__file__).resolve().parents[1]
OLD = "5b45eed"  # the commit that trained and demonstrated the model


def old_module(tmp_path: Path, name: str):
    shown = subprocess.run(["git", "show", f"{OLD}:src/anchorgate/{name}.py"], cwd=ROOT,
                           capture_output=True, text=True, encoding="utf-8")
    if shown.returncode:
        pytest.skip(f"commit {OLD} is not in this checkout")
    path = tmp_path / f"old_{name}.py"
    path.write_text(shown.stdout, encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"old_{name}", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(ts, pid, name, lport, rport=18080, laddr="127.0.0.1", raddr="127.0.0.1", **extra):
    return dict(ts=ts, pid=pid, process_name=name, laddr=laddr, lport=lport, raddr=raddr, rport=rport, **extra)


def connection(pid, lport, rport, status="ESTABLISHED", local="192.168.1.2", remote="192.168.1.1"):
    return SimpleNamespace(pid=pid, status=status, laddr=SimpleNamespace(ip=local, port=lport),
                           raddr=SimpleNamespace(ip=remote, port=rport))


def test_setting_defaults_to_legacy_and_rejects_other_values(monkeypatch):
    monkeypatch.delenv("ANCHORGATE_ATTRIBUTION", raising=False)
    assert Settings().attribution == "legacy"
    monkeypatch.setenv("ANCHORGATE_ATTRIBUTION", " Both ")
    assert Settings().attribution == "both" and join_mode("both") == "legacy"
    monkeypatch.setenv("ANCHORGATE_ATTRIBUTION", "new")
    with pytest.raises(ValueError, match="legacy, lifetime, both"):
        Settings()


def test_each_attribution_reads_only_its_records():
    old = record(1, 1, "a", 1)
    new = record(1, 2, "b", 1, seen_until=2)
    tagged_old = record(1, 3, "c", 1, observer="legacy")
    tagged_new = record(1, 4, "d", 1, observer="lifetime", seen_until=2)
    records = [old, new, tagged_old, tagged_new]
    assert [r["pid"] for r in host.records_for(records, "legacy")] == [1, 3]
    assert [r["pid"] for r in host.records_for(records, "both")] == [1, 3]
    assert [r["pid"] for r in host.records_for(records, "lifetime")] == [1, 2, 4]
    assert host.has_stream([old], "legacy") and not host.has_stream([old], "lifetime")
    assert host.has_stream([new], "lifetime") and not host.has_stream([new], "legacy")
    assert not host.has_stream([tagged_new], "legacy") and not host.has_stream([tagged_old], "lifetime")


def test_legacy_join_matches_the_old_commit(tmp_path):
    old = old_module(tmp_path, "host")
    records = [record(100, 10, "python.exe", 50000), record(101.5, 11, "python.exe", 50000),
               record(103, 0, "", 50001), record(99, 12, "node.exe", 50001),
               record(100, 13, "x", 11434), record(100 - 4000, 14, "x", 50002),
               record(100, 15, "x", 50003, raddr="10.0.0.9")]
    flows = pd.DataFrame([dict(client_ip="127.0.0.1", client_port=port, server_ip="127.0.0.1", server_port=18080,
                               start_ts=100.0, end_ts=101.0) for port in (50000, 50001, 50002, 50003, 11434)])
    pd.testing.assert_frame_equal(host.attribute_flows(flows, pd.DataFrame(), records),
                                  old.attribute_flows(flows, pd.DataFrame(), records))
    packets = pd.DataFrame([dict(client_ip=ip, client_port=port, server_ip="127.0.0.1", server_port=18080,
                                 ts=ts, pid=0, process_name="unknown", flow_key=f"{ip}:{port}")
                            for ip in ("127.0.0.1", "127.0.0.2") for port in (50000, 50001, 50002)
                            for ts in (97.0, 100.0, 102.0)])
    owned = [dict(r, device_id="laptop") for r in records]
    devices = [dict(ip="127.0.0.1", device_id="laptop")]
    pd.testing.assert_frame_equal(host.attribute_device_packets(packets, owned, devices, "gateway"),
                                  old.attribute_device_packets(packets, owned, devices, "gateway"))


def test_legacy_process_log_writes_what_the_old_commit_wrote(tmp_path, monkeypatch):
    old = old_module(tmp_path, "proclog")
    snapshots = [[connection(1, 50000, 11434), connection(2, 50001, 443), connection(3, 50002, 80)],
                 [connection(1, 50000, 11434), connection(None, 50003, 18080, "TIME_WAIT")],
                 [connection(1, 50000, 11434, "CLOSE_WAIT")]]
    monkeypatch.setattr(legacy_attribution.psutil, "Process",
                        lambda pid: SimpleNamespace(name=lambda: {1: "python.exe", 2: "node.exe"}.get(pid, "other")))
    monkeypatch.setattr(legacy_attribution.time, "time", lambda: 1_700_000_000.0)

    def run(poll, folder):
        remaining = iter(snapshots)
        monkeypatch.setattr(legacy_attribution.psutil, "net_connections", lambda kind: next(remaining))
        previous = set()
        for _ in snapshots:
            previous = poll(folder, previous)
        return "".join(f.read_text(encoding="utf-8") for f in sorted(folder.glob("*.jsonl")))

    written = run(legacy_attribution.poll, tmp_path / "now")
    assert written == run(old.poll, tmp_path / "before")
    assert written.count("\n") == 4 and "seen_until" not in written and "observer" not in written


def test_legacy_device_batches_match_the_old_commit(tmp_path):
    old = old_module(tmp_path, "device_logger")
    rows = [(connection(7, 50000, 11434), "python"), (connection(8, 50001, 18080), ""),
            (connection(0, 50002, 11434), "idle"), (connection(9, 50003, 443), "node")]
    assert (legacy_attribution.batches("192.168.1.1", 5.0, rows)
            == old.batches("192.168.1.1", 5.0, rows))


def lines(folder: Path) -> list[dict]:
    return [json.loads(line) for f in sorted(folder.glob("*.jsonl")) for line in f.read_text().splitlines()]


def test_both_process_log_has_two_tagged_streams_and_stops_if_one_dies(tmp_path, monkeypatch):
    class Snapshots:
        backend = "test"

        def __init__(self, system):
            pass

        def connections(self, ports):
            return [connection(1, 50000, 11434)]

    calls = []

    def poll(out, previous, tag=None, lock=None):
        calls.append(tag)
        if len(calls) > 1:
            raise OSError("table unavailable")
        proclog._append(out, 1_700_000_000.0, [record(1.0, 1, "python.exe", 50000, 11434)], tag)
        return previous

    monkeypatch.setattr(proclog, "TcpSnapshots", Snapshots)
    monkeypatch.setattr(proclog, "process_name", lambda pid: "python.exe")
    monkeypatch.setattr(legacy_attribution, "poll", poll)
    monkeypatch.setattr(proclog, "LEGACY_INTERVAL", 0.01)
    with pytest.raises(RuntimeError, match="legacy sampler stopped"):
        proclog.run(str(tmp_path), attribution="both")
    written = lines(tmp_path)
    assert {row["observer"] for row in written} == {"legacy", "lifetime"}
    assert all(("seen_until" in row) == (row["observer"] == "lifetime") for row in written)


def test_legacy_device_logger_posts_the_old_payload(monkeypatch):
    posted = []

    def handle(request):
        if request.method == "GET":
            return httpx.Response(200, json={"unix_time": device_logger.time.time()})
        posted.append(json.loads(request.content))
        raise KeyboardInterrupt

    client = httpx.Client(transport=httpx.MockTransport(handle))
    monkeypatch.setattr(device_logger.httpx, "Client", lambda **kwargs: client)
    monkeypatch.setattr(legacy_attribution, "_connections",
                        lambda system: [(connection(7, 50000, 11434), "python.exe")])
    with pytest.raises(KeyboardInterrupt):
        device_logger.run("192.168.1.1")
    assert set(posted[0]) == {"os", "device_ip", "clock_offset", "records", "runs"}
    assert set(posted[0]["records"][0]) == {"ts", "pid", "process_name", "laddr", "lport", "raddr", "rport"}


def test_both_device_logger_keeps_a_local_copy_when_posts_fail(tmp_path, monkeypatch):
    sampled = device_logger.threading.Event()

    class Observer:
        def __init__(self, gateway, system, poll_interval):
            self.history = SimpleNamespace(update=lambda rows: [])
            self.polls = 0

        def poll(self):
            self.polls += 1
            if sampled.wait(2) and self.polls > 1:
                raise KeyboardInterrupt
            return [record(10.0, 7, "python.exe", 50000, 11434, "192.168.1.2", "192.168.1.1", seen_until=10.0)]

    def legacy_sample(gateway, system):
        sampled.set()
        return [record(10.0, 7, "python.exe", 50000, 11434, "192.168.1.2", "192.168.1.1", observer="legacy")]

    kept = {}

    def send(self, client, pending):
        kept.update(pending.snapshot())
        raise httpx.ConnectError("gateway is away")

    monkeypatch.setattr(device_logger, "DeviceObserver", Observer)
    monkeypatch.setattr(device_logger, "legacy_sample", legacy_sample)
    monkeypatch.setattr(device_logger.DeviceReporter, "send", send)
    with pytest.raises(KeyboardInterrupt):
        device_logger.run("192.168.1.1", attribution="both", spool_dir=tmp_path, poll_interval=0.01)
    written = lines(tmp_path)
    assert written[0]["type"] == "device"
    assert {r["observer"] for r in written if r["type"] == "record"} == {"legacy", "lifetime"}
    assert {row["observer"] for _, row in kept["192.168.1.2"]} == {"legacy", "lifetime"}


def test_old_database_gains_the_observer_column_and_stays_readable(tmp_path):
    path = tmp_path / "old.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE device_connections (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, ts REAL, "
                   "pid INTEGER, process_name TEXT, laddr TEXT, lport INTEGER, raddr TEXT, rport INTEGER)")
        db.execute("INSERT INTO device_connections VALUES (1,'d',1,2,'p','a',3,'b',11434)")
    db.close()
    replay = Store(path, readonly=True)
    assert len(host.records_for(replay.device_records(), "legacy")) == 1
    replay.conn.close()
    store = Store(path)
    sample = record(5, 2, "p", 3, 11434)
    for observer in ("legacy", "lifetime", "lifetime"):
        store.add_device_batch("d", DeviceBatch(os="Windows", device_ip="127.0.0.1", clock_offset=0,
                                                records=[dict(sample, observer=observer)]))
    assert [r["observer"] for r in store.device_records()] == [None, "legacy", "lifetime"]
    store.conn.close()


def test_replay_of_a_package_without_the_setting_uses_legacy(monkeypatch):
    monkeypatch.setenv("ANCHORGATE_ATTRIBUTION", "lifetime")
    with breakglass.recorded_config({"ANCHORGATE_WINDOW_S": None}):
        assert Settings().attribution == "legacy"
    with breakglass.recorded_config({"ANCHORGATE_ATTRIBUTION": "lifetime"}):
        assert Settings().attribution == "lifetime"


@pytest.fixture
def recorded_run(tmp_path, monkeypatch):
    """Two programs' AI calls and one upload that only the lifetime sampler saw."""
    from anchorgate.models import baseline

    def predict(bundle, sessions):
        return pd.DataFrame([dict(session_id=row.session_id, decision="B" if row.bytes_up > 1000 else "benign",
                                  top_label="benign", probabilities={"benign": 1}, prediction_set=["benign"],
                                  outlier_score=0.0) for row in sessions.itertuples()])

    monkeypatch.setattr(baseline, "load", lambda path: {"version": "test", "window_s": 60})
    monkeypatch.setattr(baseline, "predict", predict)
    monkeypatch.delenv("ANCHORGATE_AI_ENDPOINTS", raising=False)
    start = 6000.0
    packets = [(start + 1, _frame("127.0.0.1", "127.0.0.1", 50000, 11434, b"q" * 100)),
               (start + 2, _frame("127.0.0.1", "127.0.0.1", 50001, 18080, b"u" * 5000))]
    write_pcap(tmp_path / "run.pcap", packets)
    logs = tmp_path / "proclog"
    logs.mkdir()
    llm = record(start + 1, 7, "python.exe", 50000, 11434)
    upload = record(start + 2, 7, "python.exe", 50001, 18080)
    rows = [dict(llm, observer="legacy"), dict(llm, observer="lifetime", seen_until=start + 1.5),
            dict(upload, observer="lifetime", seen_until=start + 2.1)]
    (logs / "a.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    anchors = tmp_path / "anchors"
    anchors.mkdir()
    (anchors / "lab-B.jsonl").write_text(json.dumps(dict(
        ts_start=start + 1, ts_end=start + 3, src_ip="127.0.0.1", actor="lab-B", label="B", event="upload",
        dst_host="127.0.0.1", pid=7, device_id=socket.gethostname())) + "\n")
    return dict(model="model.joblib", proclog=logs, pcaps=[tmp_path / "run.pcap"], anchors=[anchors])


def test_rebuild_scores_one_run_under_both_attributions(tmp_path, recorded_run):
    out = tmp_path / "out"
    tables = rebuild_both_attributions(out=out, **recorded_run)
    mine = {name: table[table.process_name == "python.exe"].iloc[0] for name, table in tables.items()}
    assert (mine["legacy"].decision, mine["lifetime"].decision) == ("benign", "B")
    assert mine["legacy"].role == mine["lifetime"].role == "B"
    comparison = pd.read_csv(out / "comparison.csv")
    assert {"decision_legacy", "decision_lifetime"} <= set(comparison.columns)
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert "legacy: 1 of 2 flows have a program" in summary and "lifetime: 2 of 2" in summary
    for name in tables:
        Store(out / f"{name}.sqlite", readonly=True).conn.close()
    with pytest.raises(FileExistsError):
        rebuild_both_attributions(out=out, **recorded_run)


def test_rebuild_refuses_a_run_that_lacks_a_stream(tmp_path, recorded_run):
    log = recorded_run["proclog"] / "a.jsonl"
    log.write_text("".join(line + "\n" for line in log.read_text().splitlines() if '"legacy"' not in line))
    with pytest.raises(ValueError, match="no legacy process-log records"):
        rebuild_both_attributions(out=tmp_path / "out", **recorded_run)
    rebuild_both_attributions(out=tmp_path / "allowed", allow_missing_streams=True, **recorded_run)
    assert "MISSING STREAM" in (tmp_path / "allowed" / "summary.md").read_text(encoding="utf-8")


def test_rebuild_marks_a_window_of_an_anchored_process_without_an_anchor(tmp_path, recorded_run):
    write_pcap(recorded_run["pcaps"][0], [
        (start, _frame("127.0.0.1", "127.0.0.1", 50000, 11434, b"q" * 100)) for start in (6001.0, 6061.0)])
    tables = rebuild_both_attributions(out=tmp_path / "out", **recorded_run)
    assert list(tables["legacy"].role) == ["B", "B (no anchor in window)"]


def test_rebuild_is_not_satisfied_by_an_earlier_runs_records(tmp_path, recorded_run):
    log = recorded_run["proclog"] / "a.jsonl"
    rows = [json.loads(line) for line in log.read_text().splitlines()]
    for row in rows:
        if row["observer"] == "lifetime":
            row["ts"] -= 600
            row["seen_until"] -= 600
    log.write_text("".join(json.dumps(r) + "\n" for r in rows))
    with pytest.raises(ValueError, match="no lifetime process-log records"):
        rebuild_both_attributions(out=tmp_path / "out", **recorded_run)


@pytest.mark.parametrize("registered", [True, False])
def test_rebuild_reports_a_client_without_device_records(tmp_path, recorded_run, registered):
    write_pcap(recorded_run["pcaps"][0], [
        (6001.0, _frame("127.0.0.1", "127.0.0.1", 50000, 11434, b"q" * 100)),
        (6002.0, _frame("192.168.1.2", "192.168.1.1", 51000, 11434, b"q" * 100))])
    recording = tmp_path / "live.sqlite"
    store = Store(recording)
    if registered:
        store.add_device_batch("nebula", DeviceBatch(os="Linux", device_ip="192.168.1.2", clock_offset=0,
                                                     records=[]))
    store.conn.close()
    expected = "device nebula" if registered else "client at 192.168.1.2"
    with pytest.raises(ValueError, match=f"no legacy records from (the )?{expected}"):
        rebuild_both_attributions(out=tmp_path / "out", recording=recording, **recorded_run)


def test_api_stores_each_samplers_record_with_its_tag(tmp_path):
    from fastapi.testclient import TestClient

    from anchorgate.api import create_app

    database = tmp_path / "live.sqlite"
    sample = record(5.0, 2, "python", 51000, 11434, "192.168.1.2", "192.168.1.1")
    rows = [dict(sample, observer="legacy"), dict(sample, observer="lifetime", seen_until=6.0)]
    app = create_app(str(database), "absent.joblib", str(tmp_path), watch=False)
    with TestClient(app, client=("192.168.1.2", 50000)) as client:
        response = client.post("/api/v1/devices/nebula/proclog",
                               json=dict(os="Linux", device_ip="192.168.1.2", clock_offset=1.0, records=rows))
        assert response.status_code == 200, response.text
    store = Store(database, readonly=True)
    assert [(r["observer"], r["ts"], r["seen_until"]) for r in store.device_records()] == [
        ("legacy", 6.0, None), ("lifetime", 6.0, 7.0)]
    store.conn.close()


def test_rebuild_adds_device_observations_that_never_reached_the_gateway(tmp_path, recorded_run):
    start = 6000.0
    write_pcap(recorded_run["pcaps"][0], [
        (start + 1, _frame("192.168.1.2", "192.168.1.1", 51000, 11434, b"q" * 100))])
    recording = tmp_path / "live.sqlite"
    store = Store(recording)
    seen = record(start + 1, 9, "python", 51000, 11434, "192.168.1.2", "192.168.1.1")
    store.add_device_batch("nebula", DeviceBatch(os="Linux", device_ip="192.168.1.2", clock_offset=0.5,
                                                 records=[dict(seen, observer="legacy")]))
    store.conn.close()
    copy = tmp_path / "nebula.jsonl"
    entries = [dict(type="device", device_id="nebula", os="Linux"), dict(type="clock", offset=0.5),
               dict(seen, observer="legacy", type="record"),
               dict(seen, observer="lifetime", seen_until=start + 1.2, type="record")]
    copy.write_text("".join(json.dumps(e) + "\n" for e in entries) + '{"type": "rec')
    before = recording.read_bytes()
    tables = rebuild_both_attributions(out=tmp_path / "out", recording=recording, device_logs=[copy],
                                       **recorded_run)
    assert recording.read_bytes() == before
    for table in tables.values():
        assert list(table.pid) == [9] and list(table.device_id) == ["nebula"]
    assert "1 observations came only from device logs (2 read)" in (tmp_path / "out" / "summary.md").read_text()
