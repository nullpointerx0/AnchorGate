from __future__ import annotations

import json
import subprocess
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import joblib
import pandas as pd
import pytest
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest

from anchorgate.config import Settings
from anchorgate.features.sessions import FEATURE_COLUMNS, build_sessions
from scripts import docker_candidate as candidate


def git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def commit_results(repo: Path) -> None:
    git(repo, "add", "--", candidate.RESULTS.as_posix())
    git(repo, "commit", "-m", "Record the frozen step")


def sample(start: int, clients: tuple[str, ...], device: bool = True) -> pd.DataFrame:
    rows = []
    for number, client in enumerate(clients):
        for direction, size in ((1, 320 + number), (-1, 180 + 130 * number)):
            row = dict(ts=start + number * 60 + (1 if direction == 1 else 2),
                       dir=direction, size=size, flow_key=f"flow-{number}",
                       server_port=11434, client_port=11001 + number,
                       client_ip="127.0.0.1", server_ip="127.0.0.1",
                       pid=number + 1, process_name="synthetic", sni="", pcap_file="synthetic.pcap")
            if device:
                row["device_id"] = f"synthetic-{client}"
            rows.append(row)
    return pd.DataFrame(rows)


def session_rows(packets: pd.DataFrame, clients: tuple[str, ...]) -> pd.DataFrame:
    settings = Settings(session_key="process", ai_endpoints=["127.0.0.1:11434"])
    frame = build_sessions(packets, settings).sort_values("window_start").reset_index(drop=True)
    frame["client"] = list(clients)
    frame["label"] = frame.client.where(frame.client.isin(candidate.ATTACKS), "benign")
    return frame


@pytest.fixture
def workflow(tmp_path, monkeypatch):
    git(tmp_path, "init", "--quiet")
    git(tmp_path, "config", "user.name", "Synthetic test")
    git(tmp_path, "config", "user.email", "synthetic@example.test")
    data = tmp_path / "data"
    out = tmp_path / candidate.RESULTS
    out.mkdir(parents=True)
    (data / "models").mkdir(parents=True)
    root = data / "recording"
    root.mkdir()
    candidate.write_json(root / "plan.json", {"dry_run": False, "seed": 9})
    candidate.write_json(root / "status.json", {"state": "finished"})
    runs, verified = [], []
    for number in range(1, 7):
        folder = root / f"cycle-{number:02}"
        folder.mkdir()
        candidate.write_json(folder / "run.json", {"database": "demo-synthetic.sqlite"})
        (folder / "demo-synthetic.sqlite").write_bytes(b"synthetic")
        for client in candidate.CLIENTS:
            status = "failed" if number == 2 and client in ("A", "B", "C") else "ok"
            runs.append({"cycle": number, "client": client, "run_id": f"{number}-{client}",
                         "status": status, "label": client if client in candidate.ATTACKS else "benign"})
        verified.append({"cycle": number, "verified": number != 4,
                         "successful_runs": 5 if number == 2 else 8})
    candidate.write_json(root / "cycles.json", verified)
    (root / "runs.jsonl").write_text("".join(json.dumps(row) + "\n" for row in runs), encoding="utf-8")

    reads = []
    fake = types.ModuleType("anchorgate.docker_recording")

    def rebuild(cycle, packets, window_s=60.0):
        assert window_s == 60.0
        clients = tuple(row["client"] for row in cycle.runs)
        frame = session_rows(packets, clients)
        frame["cycle"] = [row["cycle"] for row in cycle.runs]
        frame["run_id"] = [row["run_id"] for row in cycle.runs]
        frame["full_window"] = False
        frame["label_source"] = "anchor"
        return frame

    def load(path, runs, attribution, window_s):
        assert attribution == "legacy"
        number = int(path.name[6:])
        reads.append(number)
        own = [row for row in runs if row["cycle"] == number]
        packets = sample(number * 600, tuple(row["client"] for row in own))
        cycle = SimpleNamespace(path=path, runs=own, packets=packets)
        cycle.sessions = rebuild(cycle, packets, window_s)
        return cycle

    fake.load_cycle, fake.sessions_from_packets = load, rebuild
    monkeypatch.setitem(sys.modules, fake.__name__, fake)

    local, captures = {}, {}
    for split, start in (("train", 6000), ("calibration", 6600), ("test", 7200)):
        packets = sample(start, candidate.CLASSES, device=False)
        captures[split] = packets
        local[split] = session_rows(packets, candidate.CLASSES).assign(
            source="synthetic", collection="synthetic", split=split, group="synthetic-group")
    hosted = local["train"].iloc[:0]
    p3 = session_rows(sample(7800, ("claude", "codex")), ("claude", "codex"))
    models = {"features": FEATURE_COLUMNS, "alpha": .1, "window_s": 60.0,
              "clf": HistGradientBoostingClassifier(max_iter=3, min_samples_leaf=1, random_state=7),
              "iforest": IsolationForest(n_estimators=6, random_state=7)}
    frozen = candidate.fit(models, local["train"], local["calibration"], "synthetic-demo")
    for path in candidate.model_paths(data).values():
        joblib.dump(frozen, path)
    monkeypatch.setattr(candidate, "history", lambda *_: (*local.values(), hosted, p3, []))
    monkeypatch.setattr(candidate, "solo_reference", lambda *_: (p3, {}))
    monkeypatch.setattr(candidate, "hosted_sets", lambda *_: {"P3": p3})
    monkeypatch.setattr(candidate, "reference_frames", lambda *_: (p3, {
        name: ([{"client": client} for client in local["test"].client],
               {offset: local["test"] for offset in candidate.SHIFTS})
        for name in ("solo", "feasibility")
    }))
    monkeypatch.setattr(candidate, "old_captures", lambda *_: [[data / "synthetic.pcap"]])
    monkeypatch.setattr(candidate, "load_pcaps", lambda *_: pd.concat(
        [captures["train"], captures["calibration"]], ignore_index=True
    ).drop(columns=["pid", "process_name"]))
    monkeypatch.setattr(candidate, "attribute_flows", lambda flows, *_: flows.merge(
        captures["train"][["flow_key", "pid", "process_name"]].drop_duplicates(), on="flow_key"))
    return tmp_path, data, root, out, reads


def test_end_to_end_with_commit_and_access_gates(workflow):
    repo, data, root, out, reads = workflow

    def cli(command, *arguments):
        return candidate.main(["--data-root", str(data), command, *arguments], repo=repo)

    with pytest.raises(SystemExit):
        cli("score-current")
    assert cli("manifest", "--recording", str(root)) == 0
    manifest = candidate.read_json(out / "manifest.json")
    assert [(entry["cycle"], entry["role"]) for entry in manifest["cycles"]] == [
        ("cycle-01", "train"), ("cycle-03", "calibration"), ("cycle-05", "test"), ("cycle-06", "test")]
    with pytest.raises(SystemExit):
        cli("score-current")
    commit_results(repo)
    reads.clear()
    cli("score-current")
    assert reads == [1, 3, 5, 6]
    counts = pd.read_csv(out / "current-models.csv")
    assert len(counts) == 4 * 8 * 2 * 2
    assert counts.runs.sum() == len(counts)
    with pytest.raises(SystemExit):
        cli("refit-check")
    commit_results(repo)
    reads.clear()
    cli("refit-check")
    assert reads == []
    assert candidate.read_json(out / "refit.json")["probability_max_abs_diff"] == 0
    commit_results(repo)
    cli("train")
    assert reads == [1, 3]
    with pytest.raises(SystemExit):
        cli("train")
    training = candidate.read_json(out / "train.json")
    assert set(training["old_run_shifts"]) == {"train:synthetic-group", "calibration:synthetic-group"}
    assert all(row["shift_rebuilt"] for row in training["old_rows_by_rebuild"])
    assert sum(row["rows"] for row in training["rows"]) == 24
    commit_results(repo)

    # A test capture can be unavailable throughout choosing.
    reads.clear()
    test_file = root / "cycle-05" / "demo-synthetic.sqlite"
    test_file.write_bytes(b"changed")
    cli("choose")
    assert reads == [3]
    with pytest.raises(SystemExit):
        cli("check")
    assert not (out / "test-opened.json").exists()
    commit_results(repo)
    test_file.write_bytes(b"synthetic")
    cli("check")
    assert reads == [3, 5, 6]
    verdicts = pd.read_csv(out / "verdicts.csv")
    assert set(verdicts["shift"]) == set(candidate.SHIFTS)
    assert set(verdicts["model"]) == {"evaluation", "demo", "candidate"}
    assert set(pd.read_csv(out / "checks.csv").result) <= {"PASS", "FAIL"}
    assert (out / "RESULTS.md").is_file()
    with pytest.raises(SystemExit):
        cli("check")
    assert reads == [3, 5, 6]


def test_packet_shift_boundaries():
    packets = pd.DataFrame({"dir": [-1, -1, -1, -1, 1, -1, -1],
                            "server_port": [11434] * 5 + [18080, 443],
                            "size": [49, 50, 1399, 1400, 100, 100, 100]})
    shifted = candidate.shift_packets(packets, -100)
    assert shifted["size"].tolist() == [49, 2, 1299, 1400, 100, 100, 100]
    assert candidate.shift_packets(packets, 48)["size"].tolist() == [49, 98, 1447, 1400, 100, 100, 100]
    assert packets["size"].tolist() == [49, 50, 1399, 1400, 100, 100, 100]


@pytest.mark.parametrize("flag", ["never_train", "dry_run"])
def test_manifest_refuses_marked_recording(workflow, flag):
    repo, _, root, out, reads = workflow
    (root / "plan.json").write_text(json.dumps({flag: True}), encoding="utf-8")
    with pytest.raises(ValueError, match=flag):
        candidate.make_manifest(repo, root)
    assert reads == []
    assert not (out / "manifest.json").exists()


def test_hash_mismatch_refuses_cycle_before_open(workflow):
    repo, _, root, out, reads = workflow
    candidate.make_manifest(repo, root)
    commit_results(repo)
    (root / "cycle-03" / "demo-synthetic.sqlite").write_bytes(b"changed")
    _, manifest, runs = candidate.load_manifest(repo)
    reads.clear()
    with pytest.raises(ValueError, match="Missing or changed"):
        list(candidate.selected(manifest, runs, {"calibration"}))
    assert reads == []


def test_manifest_refuses_recording_in_progress(workflow):
    repo, _, root, out, reads = workflow
    (root / "status.json").write_text('{"state": "recording"}', encoding="utf-8")
    with pytest.raises(ValueError, match="still running"):
        candidate.make_manifest(repo, root)
    assert reads == []
    assert not (out / "manifest.json").exists()
