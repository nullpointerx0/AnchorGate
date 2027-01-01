"""Offline checks for the Docker demo comparison commands."""
from __future__ import annotations

import json
from pathlib import Path
import runpy

import joblib
import pandas as pd
import pytest
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import IsolationForest

from anchorgate.store import Store
from conftest import _frame

main = runpy.run_path(str(Path(__file__).parents[1] / "scripts/docker_demo_compare.py"))["main"]


@pytest.mark.parametrize("role", ["L1", "L2", "L3"])
@pytest.mark.parametrize("reported", [None, "L", "benign"])
def test_expected_role_for_lookalike_devices(tmp_path, role, reported):
    expected_role = main.__globals__["expected_role"]
    device = f"lookalike-{role.lower()}"
    runs = [{"device_id": device, "role": reported}] if reported else []
    assert expected_role(tmp_path, device, runs) == role


@pytest.fixture
def model(tmp_path):
    x = pd.DataFrame({"n_packets": [1.0, 2.0, 3.0]})
    clf = DummyClassifier(strategy="prior").fit(x, ["A", "A", "benign"])
    path = tmp_path / "model.joblib"
    joblib.dump({
        "version": "test-model", "classes": list(clf.classes_), "features": list(x),
        "clf": clf, "qhat": 0.5, "iforest": IsolationForest(random_state=0).fit(x),
        "iforest_threshold": -1,
    }, path)
    return path


def command(*args):
    return main(list(map(str, args)))


def test_score_and_diff_round_trip(tmp_path, make_pcap, model, capsys):
    log = tmp_path / "proclog"
    log.mkdir()
    capture = make_pcap([(60.125, _frame("127.0.0.1", "127.0.0.1", 42000, 11434, b"x")[:54])],
                        "demo-ipv4_test.pcap")
    first, second = tmp_path / "first.csv", tmp_path / "second.csv"
    common = ("--proclog", log, "--model", model, "--gateway-id", "fixed")
    assert command("score", "--pcap", capture, *common, "--out", first) == 0
    assert command("score", "--pcap-dir", capture.parent, *common, "--out", second) == 0
    assert command("diff", first, second) == 0
    row = pd.read_csv(first).iloc[0]
    assert row.session_id.startswith("fixed:")
    assert json.loads(row.probabilities)["A"] == 2 / 3
    table = pd.read_csv(second)
    table["outlier_score"] += 2e-9
    table.to_csv(second, index=False)
    assert command("diff", first, second) == 1
    assert "Largest outlier-score difference" in capsys.readouterr().out
    table["outlier_score"] = row.outlier_score
    table["n_packets"] = 2
    table.to_csv(second, index=False)
    assert command("diff", first, second) == 1


def test_compare_partial_windows_and_lifetime(tmp_path, make_pcap, model):
    root = tmp_path / "recording"
    device, client, gateway = "test-device", "172.30.0.13", "172.30.0.2"
    capture = make_pcap([
        (60.125, _frame(client, gateway, 42000, 11434, b"x" * 1448)[:54]),
        (60.25, _frame(client, gateway, 42000, 11434, b"x" * 1449)[:54]),
        (60.5, _frame(client, gateway, 42000, 11434, b"x")[:54]),
        (60.625, _frame(gateway, client, 11434, 42000, b"x" * 101)[:54]),
        (120.5, _frame(client, gateway, 42001, 11434, b"x" * 50)[:54]),
    ], "demo-ipv4_test.pcap")
    (root / "pcap").mkdir(parents=True)
    capture.rename(root / "pcap" / capture.name)
    db = Store(root / "demo-test.sqlite")
    with db.conn:
        db.conn.execute("INSERT INTO devices VALUES (?, ?, ?, ?, ?)", (device, "linux", client, 121, 0))
        db.conn.execute("INSERT INTO device_runs VALUES (?, ?, ?, ?, ?, ?)", (device, "run", 10, "A", 60, 121))
        for observer, name, seen_until in (("legacy", "python", None), ("lifetime", "other", 61)):
            db.conn.execute(
                "INSERT INTO device_connections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (device, 60, 10, name, client, 42000, gateway, 11434, seen_until, observer))
        db.conn.execute(
            "INSERT INTO device_connections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (device, 120, 10, "python", client, 42001, gateway, 11434, None, "legacy"))
    for start in (60, 120):
        db.upsert_session(dict(session_id=f"{device}:python:10@{start}", device_id=device,
                               client_ip=client, pid=10, process_name="python", window_start=start,
                               window_end=start+60, decision="A", top_label="A",
                               probabilities={"A": 1.0}, prediction_set=["A"],
                               outlier_score=-0.5, model_version="test-model"))
    db.conn.close()
    solo = tmp_path / "solo.json"
    solo_counts = dict(sessions=1, named=1, unnamed=0, A=1)
    solo.write_text(json.dumps({
        "rescored_model": "test-model",
        "roles": {"A": {"stored": solo_counts, "rescored": solo_counts, "statistics": [],
                        "features": {"n_packets": {"median": 1.0, "iqr": 1.0}}}},
        "reference": {"name": "Three-laptop LAN", "unavailable": "test has no LAN recording"},
    }), encoding="utf-8")
    out = tmp_path / "out"
    assert command("compare", "--recording", root, "--solo", solo, "--model", model,
                   "--out", out, "--time-range", device, "60.1", "180") == 0
    counts = pd.read_csv(out / "verdicts.csv").set_index(["source", "scope"])
    assert counts.loc[("stored live", "total"), "sessions"] == 2
    assert counts.loc[("stored live", "partial"), "sessions"] == 1
    assert counts.loc[("lifetime", "total"), "named"] == 1
    assert counts.loc[("lifetime", "total"), "unnamed"] == 1
    stats = pd.read_csv(out / "statistics.csv").set_index(["source", "scope", "metric"])
    partial = stats.loc[("stored live", "partial")]
    assert partial.loc["payload_bytes_per_packet_up", "n"] == 3
    assert partial.loc["payload_bytes_per_packet_up", "share_above_1448"] == pytest.approx(1 / 3)
    assert partial.loc["burst_bytes_up", "mean"] == 1449
    assert partial.loc["bursts_per_session", "median"] == 3
    features = pd.read_csv(out / "feature_shifts.csv").set_index(["source", "scope"])
    assert features.loc[("stored live", "partial"), "shift_in_solo_iqr"] == 3


def test_empty_recording_group_and_missing_solo_role(tmp_path, make_pcap, model):
    root = tmp_path / "recording"
    (root / "pcap").mkdir(parents=True)
    capture = make_pcap([], "demo-ipv4_empty.pcap")
    capture.rename(root / "pcap" / capture.name)
    db = Store(root / "demo-test.sqlite")
    with db.conn:
        db.conn.execute("INSERT INTO devices VALUES ('emulator-c', 'linux', '172.30.0.15', 0, 0)")
    db.conn.close()
    solo = tmp_path / "solo.json"
    solo.write_text(json.dumps({"rescored_model": "test-model", "roles": {},
                                "reference": {"name": "Three-laptop LAN"}}), encoding="utf-8")
    out = tmp_path / "out"
    assert command("compare", "--recording", root, "--solo", solo, "--model", model,
                   "--out", out, "--both") == 0
    assert "no solo baseline" in (out / "summary.md").read_text(encoding="utf-8")
    table = pd.read_csv(out / "statistics.csv").set_index("metric")
    assert table["n"].eq(0).all()
    assert table["median"].isna().all()
