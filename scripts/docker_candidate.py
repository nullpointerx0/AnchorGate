"""Score and evaluate a separate Docker demo candidate under the frozen plan."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

os.environ.setdefault("OMP_NUM_THREADS", "2")
REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import joblib
import numpy as np
import pandas as pd
from sklearn.base import clone

from anchorgate.collections import read_training_csv, reject_training_paths, reject_training_rows
from anchorgate.dashboard_data import group_packets
from anchorgate.features.flows import build_flows, load_pcaps
from anchorgate.features.sessions import FEATURE_COLUMNS, build_sessions
from anchorgate.host import attribute_flows, load_proclog
from anchorgate.models import baseline, conformal
from scripts import docker_demo_compare as comparison
from scripts.g_hosted_candidate import test1
from scripts.p6_capture_check import COLLECTION_NAMES, capture_paths, extraction_settings
from scripts.p6_stage_l import load_hosted
from scripts.stage_i_candidate import CLIENTS as HOSTED_CLIENTS

RESULTS = Path("results/docker-candidate")
EVALUATION = Path("models/p4-standard.joblib")
DEMO = comparison.DEMO_MODEL
POOL = Path("p4/stage2-pool.csv")
HOSTED_DB = Path("demo-active/demo-20261210-212403.sqlite")
FEASIBILITY = Path("docker-demo/20270101-200231")
SOLO_DB = Path(f"demo-active/demo-{comparison.SOLO_ID}.sqlite")
ATTACKS = ("A", "B", "C")
CLASSES = ("benign", *ATTACKS)
VERDICTS = (*CLASSES, "undecided", "unknown")
SHIFTS = (-40, -23, 0, 23, 40)
SEED = 42
WINDOW = 60.0
CLIENTS = (*ATTACKS, "L1", "L2", "L3", "OpenCode", "plain prompts")
CANDIDATES = {key: Path(f"models/docker-candidate-{key}.joblib") for key in ("a", "b")}


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def read_json(path: Path) -> dict | list:
    print(f"[docker-candidate] read {path}", flush=True)
    return json.loads(path.read_text(encoding="utf-8-sig"))


def read_runs(path: Path) -> list[dict]:
    print(f"[docker-candidate] read {path}", flush=True)
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]


def write_json(path: Path, data: dict) -> None:
    with path.open("x", encoding="utf-8", newline="\n") as file:
        json.dump(data, file, indent=2, allow_nan=False)
        file.write("\n")


def committed(repo: Path, path: Path) -> str:
    """Require the working copy to agree with the file at HEAD."""
    name = path.relative_to(repo).as_posix()
    git = lambda *args: subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8",
    )
    head = git("rev-parse", "--verify", f"HEAD:{name}")
    working = git("hash-object", "--path", name, str(path))
    if head.returncode or working.returncode or head.stdout != working.stdout:
        raise ValueError(f"Commit the exact {name} file before continuing")
    print(f"[docker-candidate] confirmed {name} is committed", flush=True)
    return head.stdout.strip()


def artifact(repo: Path, name: str, manifest_id: str) -> dict:
    path = repo / RESULTS / name
    committed(repo, path)
    data = read_json(path)
    if data.get("manifest") != manifest_id:
        raise ValueError(f"{name} is from a different manifest")
    return data


def redirected(path: Path) -> bool:
    return path.is_symlink() or getattr(path, "is_junction", lambda: False)()


def members(path: Path) -> list[Path]:
    if redirected(path):
        raise ValueError(f"Recording must contain ordinary archived files: {path}")
    found = []
    for child in sorted(path.iterdir()):
        if redirected(child) or child.name.endswith((".sqlite-wal", ".sqlite-shm")):
            raise ValueError(f"Recording must be closed and self-contained: {child}")
        if child.is_dir():
            found.extend(members(child))
        elif child.is_file():
            found.append(child)
    return found


def checked(path: Path, expected: str) -> None:
    if not path.is_file() or path.is_symlink() or digest(path) != expected:
        raise ValueError(f"Missing or changed since recording manifest: {path}")


def no_recording_flags(doc: dict, path: Path) -> None:
    if doc.get("never_train") or doc.get("dry_run"):
        raise ValueError(f"Refusing never_train or dry_run recording: {path}")


def reject_recording_paths(*paths: Path) -> None:
    reject_training_paths(*paths)
    for path in paths:
        if any(part.casefold() in {"20270101-200231", "20261210-220847"}
               or any(word in part.casefold() for word in ("rehearsal", "feasibility", "dry-run", "dry_run"))
               for part in path.parts):
            raise ValueError(f"Evaluation-only recording path: {path}")


def load_cycle(path: Path, runs: list[dict]):
    # T8 supplies this reader. Keep the import local so the help and audit are standalone.
    from anchorgate.docker_recording import load_cycle as load

    print(f"[docker-candidate] read archived cycle {path}", flush=True)
    return load(path, runs=runs, attribution="legacy", window_s=WINDOW)


def rebuilt_cycle(cycle, packets: pd.DataFrame) -> pd.DataFrame:
    from anchorgate.docker_recording import sessions_from_packets

    result = sessions_from_packets(cycle, packets, window_s=WINDOW)
    columns = ["session_id", "n_packets", "label", "client", "run_id", "full_window"]
    same_membership(cycle.sessions, result, columns)
    return result


def same_membership(before: pd.DataFrame, after: pd.DataFrame, columns: list[str]) -> None:
    a, b = (frame[columns].sort_values("session_id").reset_index(drop=True) for frame in (before, after))
    if a.session_id.duplicated().any() or not a.equals(b):
        raise ValueError("Packet shift changed session membership or label provenance")


def cycle_roles(size: int) -> list[str]:
    return ["test" if i >= size - 2 else "calibration" if i == size - 3 else "train"
            for i in range(size)]


def make_manifest(repo: Path, root: Path) -> None:
    root = root.resolve()
    reject_recording_paths(root)
    plan_path, runs_path, verification, status_path = (
        root / name for name in ("plan.json", "runs.jsonl", "cycles.json", "status.json")
    )
    root_files = [plan_path, runs_path]
    no_recording_flags(read_json(plan_path), root)
    if status_path.is_file():
        root_files.append(status_path)
        status = read_json(status_path)
        no_recording_flags(status, status_path)
        if status.get("state") != "finished":
            raise ValueError(f"The overnight recorder is still running: {root}")
    runs = read_runs(runs_path)
    for run in runs:
        no_recording_flags(run, runs_path)
    verified = {}
    if verification.is_file():
        root_files.append(verification)
        verified = {row["cycle"]: row for row in read_json(verification)}
    reject_recording_paths(*root_files)
    cycles = []
    folders = sorted((p for p in root.iterdir() if p.is_dir() and re.fullmatch(r"cycle-\d+", p.name)),
                     key=lambda path: int(path.name[6:]))
    for folder in folders:
        reject_recording_paths(folder)
        metadata = read_json(folder / "run.json")
        no_recording_flags(metadata, folder)
        number = int(folder.name[6:])
        result = verified.get(number, metadata)
        no_recording_flags(result, verification)
        if result.get("verified") is not True:
            continue
        own = [run for run in runs if run["cycle"] == number]
        clients = {run["client"] for run in own}
        if not clients.issubset(CLIENTS) or len(clients) != len(own):
            raise ValueError(f"Unexpected or repeated client in {folder}")
        files = members(folder)
        reject_recording_paths(*files)
        replay = load_cycle(folder, own)
        correct = set(replay.sessions.loc[replay.sessions.label.eq(replay.sessions.client.where(
            replay.sessions.client.isin(ATTACKS), "benign")), "run_id"])
        successes = sum(run["status"] == "ok" and run["run_id"] in correct for run in own)
        if result.get("successful_runs", successes) != successes:
            raise ValueError(f"Run success count disagrees with verification for {folder}")
        print(f"[docker-candidate] {folder.name}: {successes}/8 successful runs", flush=True)
        if successes >= 6:
            cycles.append({"cycle": folder.name, "successes": successes,
                           "files": {p.relative_to(root).as_posix(): digest(p) for p in files}})
    if not cycles:
        raise ValueError("No verified cycles with six successful runs")
    for cycle, role in zip(cycles, cycle_roles(len(cycles))):
        cycle["role"] = role
    manifest = {"recording": str(root), "attribution": "legacy", "window_s": WINDOW,
                "files": {p.name: digest(p) for p in root_files}, "cycles": cycles}
    write_json(repo / RESULTS / "manifest.json", manifest)


def load_manifest(repo: Path) -> tuple[str, dict, list[dict]]:
    path = repo / RESULTS / "manifest.json"
    manifest_id = committed(repo, path)
    manifest = read_json(path)
    root = Path(manifest["recording"])
    reject_recording_paths(root)
    for name, expected in manifest["files"].items():
        checked(root / name, expected)
    cycles = manifest["cycles"]
    numbers = [int(entry["cycle"][6:]) for entry in cycles]
    if numbers != sorted(set(numbers)) or [entry["role"] for entry in cycles] != cycle_roles(len(cycles)):
        raise ValueError("Manifest cycle roles disagree with the frozen split")
    no_recording_flags(read_json(root / "plan.json"), root)
    return manifest_id, manifest, read_runs(root / "runs.jsonl")


def selected(manifest: dict, runs: list[dict], roles: set[str]):
    root = Path(manifest["recording"])
    for entry in manifest["cycles"]:
        if entry["role"] not in roles:
            continue
        path = root / entry["cycle"]
        files = members(path)
        if {p.relative_to(root).as_posix() for p in files} != set(entry["files"]):
            raise ValueError(f"Recording inventory changed in {path}")
        for file in files:
            checked(file, entry["files"][file.relative_to(root).as_posix()])
        reject_recording_paths(path, *files)
        yield entry, load_cycle(path, runs)


def shift_packets(packets: pd.DataFrame, shift: int | pd.Series) -> pd.DataFrame:
    eligible = packets.dir.eq(-1) & packets.server_port.eq(11434) & packets["size"].between(50, 1399)
    delta = shift.loc[eligible] if isinstance(shift, pd.Series) else shift
    out = packets.copy()
    out.loc[eligible, "size"] = (packets.loc[eligible, "size"] + delta).clip(lower=2)
    return out


def apply_group_shifts(packets: pd.DataFrame, shifts: dict[str, int]) -> pd.DataFrame:
    if packets.empty:
        return packets
    delta = pd.Series(0, index=packets.index, dtype=int)
    for key, group in group_packets(packets, WINDOW).items():
        if key in shifts:
            delta.loc[group.index] = shifts[key]
    return shift_packets(packets, delta)


def load_bundle(path: Path) -> dict:
    print(f"[docker-candidate] read {path}", flush=True)
    bundle = baseline.load(str(path))
    if list(bundle["features"]) != FEATURE_COLUMNS or bundle["window_s"] != WINDOW or bundle["alpha"] != .1:
        raise ValueError(f"Unexpected feature, window or alpha contract in {path}")
    return bundle


def model_paths(data: Path) -> dict[str, Path]:
    return {"evaluation": data / EVALUATION, "demo": data / DEMO}


def fingerprint_models(data: Path) -> dict:
    return {key: digest(path) for key, path in model_paths(data).items()}


def decisions(bundle: dict, frame: pd.DataFrame) -> pd.DataFrame:
    result = frame.copy()
    result["decision"] = baseline.predict(bundle, frame).decision.to_numpy()
    return result


def count(rows: pd.DataFrame, truth: pd.Series) -> dict:
    d = rows.decision
    return {"sessions": len(rows), **{v: int(d.eq(v).sum()) for v in VERDICTS},
            "attack_as_benign": int((truth.isin(ATTACKS) & d.eq("benign")).sum()),
            "benign_as_attack": int((truth.eq("benign") & d.isin(ATTACKS)).sum()),
            "right": int(d.eq(truth).sum())}


def client_counts(frame: pd.DataFrame, runs: list[dict], cohort: str, cycle: str,
                  model: str, shift: int) -> list[dict]:
    result = []
    for client in sorted({r["client"] for r in runs} | set(frame.client)):
        part = frame[frame.client.eq(client)]
        expected = client if client in ATTACKS else "benign"
        labelled = part[part.label.isin(CLASSES)]
        for scope, rows, truth in (("all", part, pd.Series(expected, index=part.index)),
                                   ("labelled", labelled, labelled.label)):
            result.append({"cohort": cohort, "cycle": cycle, "model": model, "shift": shift,
                           "client": client, "scope": scope, "runs": sum(r["client"] == client for r in runs),
                           **count(rows, truth)})
    return result


def table(path: Path, title: str, rows: pd.DataFrame, suffix: str = "") -> None:
    text = [f"# {title}", "", *comparison.markdown_table(list(rows), rows.values.tolist()), suffix]
    with path.open("x", encoding="utf-8") as file:
        file.write("\n".join(text))


def score_current(repo: Path, data: Path) -> None:
    key, manifest, runs = load_manifest(repo)
    bundles = {name: load_bundle(path) for name, path in model_paths(data).items()}
    rows = []
    out = repo / RESULTS
    for entry, cycle in selected(manifest, runs, {"train", "calibration", "test"}):
        for name, bundle in bundles.items():
            rows.extend(client_counts(decisions(bundle, cycle.sessions), cycle.runs, entry["role"],
                                      entry["cycle"], name, 0))
    counts = pd.DataFrame(rows)
    counts.to_csv(out / "current-models.csv", index=False, mode="x")
    table(out / "CURRENT_MODELS.md", "Frozen models on the overnight recording", counts,
          "Counts include partial windows. Sessions from a common run are related.\n")
    write_json(out / "current-models.json", {"manifest": key, "models": fingerprint_models(data),
                                            "counts_sha256": digest(out / "current-models.csv")})

def stage_i_hosted(data: Path, demo: dict, records: list[dict]) -> tuple[pd.DataFrame, pd.DataFrame]:
    paths = sorted(p for p in (data / "pcap").glob("net_*_2026121021*.pcap")
                   if "202612102124" <= p.stem.rsplit("_", 1)[-1][:12] <= "202612102154")
    if len(paths) != 31:
        raise ValueError("Stage I requires exactly 31 original capture files")
    database, old_path = data / HOSTED_DB, data / comparison.OLD_MODEL
    reject_recording_paths(database, old_path, *paths)
    old = load_bundle(old_path)
    print(f"[docker-candidate] read {database} and {len(paths)} Stage I captures", flush=True)
    stored, _, _, _, _ = comparison.recording(database)
    eligible = stored.loc[stored.pid.isin(HOSTED_CLIENTS),
                          ["session_id", "pid", "window_start", "window_end", "outlier_score"]]
    gateway = stored.device_id.unique().item()
    packets = load_pcaps(paths, extraction_settings().tls_ports)
    rebuilt, _ = comparison.rebuild(packets, records, demo, gateway)
    eligible = eligible.merge(rebuilt[["session_id", *FEATURE_COLUMNS]], on="session_id",
                              validate="one_to_one")
    scores = old["iforest"].score_samples(eligible[FEATURE_COLUMNS])
    eligible = eligible[np.isclose(scores, eligible.outlier_score, rtol=0, atol=1e-10)].copy()
    train_end, cal_end = (dt.datetime.fromisoformat(f"2026-12-10T{t}+05:30").timestamp()
                          for t in ("21:42:00", "21:46:30"))
    eligible["split"] = np.select(
        [eligible.window_end.le(train_end),
         eligible.window_start.ge(train_end) & eligible.window_end.le(cal_end),
         eligible.window_start.ge(cal_end)],
        ["train", "calibration", "test"], default="boundary",
    )
    eligible["label"] = "benign"
    eligible["client"] = eligible.pid.map(HOSTED_CLIENTS)
    eligible["source"] = "stage-i-hosted-20261210-212403"
    counts = eligible.split.value_counts().to_dict()
    if counts != {"train": 44, "calibration": 9, "test": 15, "boundary": 2}:
        raise ValueError(f"Stage I eligibility differs from the committed extraction: {counts}")
    return eligible[eligible.split.isin(["train", "calibration"])], eligible[eligible.split.eq("test")]


def read_pool(data: Path) -> pd.DataFrame:
    path = data / POOL
    print(f"[docker-candidate] read {path}", flush=True)
    return read_training_csv(path)


def old_splits(pool: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    ordinary = pool[pool.label.isin(CLASSES)]
    train = ordinary[ordinary.split.eq("train")]
    look = pool[pool.label.isin(("L1", "L2", "L3"))].assign(label="benign", split="train")
    cal = ordinary[ordinary.split.eq("calibration")]
    test = ordinary[ordinary.split.eq("test")]
    train = pd.concat([train, look], ignore_index=True)
    return train.assign(source=train.collection), cal.assign(source=cal.collection), test


def old_captures(data: Path, name: str, rows: pd.DataFrame):
    if name in COLLECTION_NAMES:
        path = data / "collection" / name / "summary.json"
        reject_recording_paths(path)
        print(f"[docker-candidate] read {path}", flush=True)
        yield capture_paths(data, name, rows)
    elif name == "extra":
        # The review extracted the two parts separately. Match by the names it saved.
        search = {p.name: p for root in (data / "pcap", data / "archive", data / "pcap-resanitized")
                  for p in sorted(root.rglob("*.pcap"))}
        for part in ("earlier", "today"):
            source = data / f"review-resanitized-separated/{part}-sessions.csv"
            print(f"[docker-candidate] read {source}", flush=True)
            review = read_training_csv(source)
            names = {name for files in review.pcap_files for name in files.split(";") if name}
            yield sorted(search[name] for name in names if name in search)
    else:
        raise ValueError(f"Unapproved old collection: {name}")


def old_shifted(data: Path, local: pd.DataFrame, shifts: dict[str, int], records: list[dict]) -> pd.DataFrame:
    output = local.copy().set_index("session_id", drop=False)
    if not output.index.is_unique:
        raise ValueError("Duplicate old training/calibration session IDs")
    matched = set()
    settings = extraction_settings()
    for name, rows in local.groupby("collection"):
        for paths in old_captures(data, name, rows):
            reject_recording_paths(*paths)
            print(f"[docker-candidate] read {len(paths)} capture files for {name}", flush=True)
            packets = load_pcaps(paths, settings.tls_ports)
            if packets.empty:
                continue
            flows = attribute_flows(build_flows(packets), pd.DataFrame(), records, "legacy")
            packets = packets.merge(flows[["flow_key", "pid", "process_name"]], on="flow_key",
                                    validate="many_to_one")
            windows = packets.ts.floordiv(WINDOW).mul(WINDOW).isin(rows.window_start)
            packets = packets[windows]
            rebuilt = build_sessions(packets, settings).set_index("session_id")
            if not rebuilt.index.is_unique:
                raise ValueError(f"Duplicate rebuilt session IDs for {name}")
            candidates = rebuilt.index.intersection(rows.session_id).difference(list(matched))
            exact = np.isclose(rebuilt.loc[candidates, FEATURE_COLUMNS], output.loc[candidates, FEATURE_COLUMNS],
                               rtol=0, atol=1e-9).all(axis=1)
            ids = candidates[exact]
            keys = output.loc[ids, "split"] + ":" + output.loc[ids, "group"]
            offsets = keys.map(shifts).to_dict()
            shifted = build_sessions(apply_group_shifts(packets, offsets), settings)
            same_membership(rebuilt.reset_index(), shifted, ["session_id", "n_packets"])
            output.loc[ids, FEATURE_COLUMNS] = shifted.set_index("session_id").loc[ids, FEATURE_COLUMNS]
            matched.update(ids)
    output["shift_rebuilt"] = output.index.isin(matched)
    return output.reset_index(drop=True)


def fit(demo: dict, train: pd.DataFrame, cal: pd.DataFrame, version: str) -> dict:
    reject_training_rows(train, cal)
    if set(train.label) != set(CLASSES) or set(cal.label) != set(CLASSES):
        raise ValueError("Training and calibration must each contain all four classes")
    features = demo["features"]
    classifier = clone(demo["clf"]).fit(train[features], train.label)
    forest = clone(demo["iforest"]).fit(train[features])
    scores = forest.score_samples(cal[features])
    benign, attack = cal.label.eq("benign").to_numpy(), cal.label.isin(ATTACKS).to_numpy()
    sweep = []
    for percentile in (.5, 1, 2, 5, 10):
        threshold = float(np.percentile(scores, percentile))
        flagged = scores < threshold
        sweep.append({"percentile": percentile, "threshold": threshold,
                      "benign_unknown": float(flagged[benign].mean()), "attack_unknown": float(flagged[attack].mean())})
    viable = [entry for entry in sweep if entry["benign_unknown"] <= .01]
    chosen = max(viable, key=lambda row: (row["attack_unknown"], -row["percentile"])) if viable else sweep[0]
    classes = list(classifier.classes_)
    y = cal.label.map({label: i for i, label in enumerate(classes)}).to_numpy()
    qhat = conformal.calibrate(classifier.predict_proba(cal[features]), y, demo["alpha"])
    return {**demo, "clf": classifier, "iforest": forest, "classes": classes,
            "qhat": float(qhat), "iforest_threshold": chosen["threshold"],
            "version": version, "trained_at": dt.datetime.now(dt.timezone.utc).timestamp(),
            "docker_threshold_sweep": sweep, "docker_threshold_selection": chosen}


def hosted_sets(data: Path, holdout: pd.DataFrame, solo: pd.DataFrame) -> dict[str, pd.DataFrame]:
    earlier_path = data / "g-diagnosis/tonight-verified.csv"
    print(f"[docker-candidate] read {earlier_path} and the P3 hosted cohorts", flush=True)
    earlier = pd.read_csv(earlier_path, keep_default_na=False)
    earlier["client"] = earlier.pid.map(HOSTED_CLIENTS)
    earlier = earlier[earlier.client.notna()].assign(label="benign")
    if len(earlier) != 10:
        raise ValueError("Expected ten inventory-confirmed sessions in the 20:22 recording")
    names = solo.process_name.str.casefold().map({"codex.exe": "Codex", "claude.exe": "Claude"})
    solo = solo[names.notna()].assign(client=names, label="benign")
    p3 = load_hosted(data)
    return {"Stage I holdout": holdout, "20:22": earlier, "solo hosted": solo, "P3": p3.assign(client=p3.tool)}


def overlap_report(cohorts: dict[str, pd.DataFrame], train_ids: set[str]) -> dict:
    overlaps = {name: sorted(train_ids.intersection(rows.session_id)) for name, rows in cohorts.items()}
    print(f"[docker-candidate] hosted overlap with demo training/calibration: {overlaps}", flush=True)
    if any(overlaps.values()):
        raise ValueError("Held-out hosted sessions overlap demo training/calibration")
    return overlaps


def history(data: Path, demo: dict):
    records_path = data / "proclog"
    reject_recording_paths(records_path)
    print(f"[docker-candidate] read {records_path}", flush=True)
    records = load_proclog(records_path)
    local_train, local_cal, test = old_splits(read_pool(data))
    if (len(local_train), len(local_cal), len(test)) != (1306, 279, 450):
        raise ValueError("The local row counts do not match Stage I and P4")
    hosted, holdout = stage_i_hosted(data, demo, records)
    return local_train, local_cal, test, hosted, holdout, records


def combine(local: pd.DataFrame, hosted: pd.DataFrame, split: str, extra: list[pd.DataFrame] = ()) -> pd.DataFrame:
    return pd.concat([local, hosted[hosted.split.eq(split)], *extra], ignore_index=True)


def no_leakage(train: pd.DataFrame, cal: pd.DataFrame, test: pd.DataFrame) -> None:
    reject_training_rows(train, cal)
    train_ids, cal_ids = set(train.session_id), set(cal.session_id)
    if len(train_ids) != len(train) or len(cal_ids) != len(cal) or train_ids & cal_ids:
        raise ValueError("Duplicate session IDs within or across training and calibration")
    if (train_ids | cal_ids).intersection(test.session_id):
        raise ValueError("Test 1 sessions overlap training/calibration")
    for rows, split in ((train, "train"), (cal, "calibration")):
        if not rows.split.eq(split).all():
            raise ValueError(f"Unexpected {split} row provenance")


def current_receipt(repo: Path, data: Path, key: str) -> None:
    out = repo / RESULTS
    committed(repo, out / "CURRENT_MODELS.md")
    committed(repo, out / "current-models.csv")
    receipt = artifact(repo, "current-models.json", key)
    checked(out / "current-models.csv", receipt["counts_sha256"])
    if receipt["models"] != fingerprint_models(data):
        raise ValueError("Frozen models changed since score-current")


def refit_check(repo: Path, data: Path) -> None:
    key, manifest, _ = load_manifest(repo)
    current_receipt(repo, data, key)
    if len(manifest["cycles"]) < 4:
        raise ValueError("Fewer than four counted cycles. Only score-current applies")
    out = repo / RESULTS / "refit.json"
    if out.exists():
        raise FileExistsError(out)
    demo = load_bundle(data / DEMO)
    local_train, local_cal, test, hosted, _, _ = history(data, demo)
    train, cal = combine(local_train, hosted, "train"), combine(local_cal, hosted, "calibration")
    no_leakage(train, cal, test)
    refit = fit(demo, train, cal, "docker-candidate-refit-check")
    old = baseline.predict(demo, test)
    new = baseline.predict(refit, test)
    differing = test.loc[old.decision.ne(new.decision).to_numpy(), "session_id"].tolist()
    original_p, refit_p = [m["clf"].predict_proba(test[FEATURE_COLUMNS]) for m in (demo, refit)]
    report = {"manifest": key, "models": fingerprint_models(data), "test_n": len(test),
              "differing_decisions": differing, "probability_max_abs_diff": float(np.abs(original_p - refit_p).max()),
              "probability_rows_differing": int(np.any(original_p != refit_p, axis=1).sum())}
    print(f"[docker-candidate] refit comparison {report}", flush=True)
    if differing:
        raise ValueError("Refit changed a Test 1 decision. Training gate did not pass")
    write_json(out, report)


def draw_shifts(keys, rng: np.random.Generator) -> dict[str, int]:
    return {key: int(rng.integers(-48, 49)) for key in sorted(set(keys))}


def labelled_cycle(frame: pd.DataFrame, entry: dict) -> pd.DataFrame:
    role = entry["role"]
    if role not in {"train", "calibration"}:
        raise ValueError("Test cycle reached the training path")
    if "split" in frame and not frame.split.eq(role).all():
        raise ValueError("Cycle split disagrees with the frozen manifest")
    reject_training_rows(frame)
    keep = frame.label.isin(CLASSES)
    return frame[keep].assign(split=role, source=entry["cycle"])


def report_row_counts(frame: pd.DataFrame) -> list[dict]:
    return frame.groupby(["split", "source", "label"]).size().rename("rows").reset_index().to_dict("records")


def train_candidates(repo: Path, data: Path) -> None:
    key, manifest, runs = load_manifest(repo)
    refit = artifact(repo, "refit.json", key)
    if refit["differing_decisions"] or refit["models"] != fingerprint_models(data):
        raise ValueError("Refit gate failed or frozen models changed")
    if len(manifest["cycles"]) < 4:
        raise ValueError("Fewer than four counted cycles. Only score-current applies")
    paths = {name: data / path for name, path in CANDIDATES.items()}
    receipt = repo / RESULTS / "train.json"
    for path in (*paths.values(), receipt):
        if path.exists():
            raise FileExistsError(path)
    demo = load_bundle(data / DEMO)
    local_train, local_cal, test, hosted, holdout, records = history(data, demo)
    solo, _ = solo_reference(data, records)
    historical_ids = set(local_train.session_id) | set(local_cal.session_id) | set(hosted.session_id)
    cohorts = hosted_sets(data, holdout, solo)
    overlaps = overlap_report(cohorts, historical_ids)
    held_ids = set().union(*(set(rows.session_id) for rows in cohorts.values()))
    rng = np.random.default_rng(SEED)
    local = pd.concat([local_train, local_cal], ignore_index=True)
    old_offsets = draw_shifts(local.split + ":" + local.group, rng)
    shifted_local = old_shifted(data, local, old_offsets, records)
    counts = (shifted_local.groupby(["split", "source", "label", "shift_rebuilt"]).size()
              .rename("rows").reset_index().to_dict("records"))
    plain, shifted, new_offsets = ({role: [] for role in ("train", "calibration")} for _ in range(3))
    for entry, cycle in selected(manifest, runs, {"train", "calibration"}):
        role = entry["role"]
        by_run = draw_shifts((r["run_id"] for r in cycle.runs), rng)
        new_offsets[role].append({"cycle": entry["cycle"], "runs": by_run})
        before = labelled_cycle(cycle.sessions, entry)
        offsets = cycle.sessions.set_index("session_id").run_id.map(by_run)
        if offsets.isna().any():
            raise ValueError("A cycle session has no recorded run")
        packets = apply_group_shifts(cycle.packets, offsets.astype(int).to_dict())
        after = labelled_cycle(rebuilt_cycle(cycle, packets), entry)
        plain[role].append(before)
        shifted[role].append(after)

    summaries = {}
    candidates = {}
    for name, additions, old in (("a", plain, local), ("b", shifted, shifted_local)):
        train, cal = (combine(old[old.split.eq(role)], hosted, role, additions[role])
                      for role in ("train", "calibration"))
        no_leakage(train, cal, test)
        if held_ids.intersection(train.session_id) or held_ids.intersection(cal.session_id):
            raise ValueError("A held-out hosted session reached fitting")
        version = f"docker-candidate-{name}-{key[:12]}"
        summaries[name] = report_row_counts(pd.concat([train, cal], ignore_index=True))
        candidates[name] = fit(demo, train, cal, version)
    if summaries["a"] != summaries["b"]:
        raise ValueError("Candidate variants used different row counts or labels")
    for name, path in paths.items():
        with path.open("xb") as file:
            joblib.dump(candidates[name], file)
    write_json(receipt, {"manifest": key, "seed": SEED, "rows": summaries["a"],
                         "old_rows_by_rebuild": counts, "old_run_shifts": old_offsets,
                         "new_run_shifts": new_offsets, "hosted_shift": 0,
                         "hosted_overlap": overlaps, "models": {k: digest(p) for k, p in paths.items()}})

def candidate_bundles(repo: Path, data: Path, key: str) -> dict:
    trained = artifact(repo, "train.json", key)
    models = {}
    for name, path in CANDIDATES.items():
        checked(data / path, trained["models"][name])
        models[name] = load_bundle(data / path)
    return models


def choose(repo: Path, data: Path) -> None:
    key, manifest, runs = load_manifest(repo)
    out = repo / RESULTS / "choice.json"
    if out.exists():
        raise FileExistsError(out)
    bundles = candidate_bundles(repo, data, key)
    [(entry, cycle)] = list(selected(manifest, runs, {"calibration"}))
    if cycle.sessions.empty:
        raise ValueError("No calibration sessions available for choosing")
    trials = {name: [] for name in bundles}
    for offset in SHIFTS:
        frames = rebuilt_cycle(cycle, shift_packets(cycle.packets, offset))
        for name, bundle in bundles.items():
            scored = decisions(bundle, frames)
            truth = scored.client.where(scored.client.isin(ATTACKS), "benign")
            counts = count(scored, truth)
            wrong = counts["attack_as_benign"] + counts["benign_as_attack"]
            missed = scored.decision.ne(truth).groupby(scored.client).mean()
            trials[name].append({"shift": offset, "wrong_way": wrong,
                                 "mean_client_error": float(missed.mean()), "clients": len(missed)})
    criteria = {name: [sum(row["wrong_way"] for row in rows),
                       sum(row["mean_client_error"] for row in rows) / len(SHIFTS)]
                for name, rows in trials.items()}
    winner = min(criteria, key=lambda name: (criteria[name], name))
    write_json(out, {"manifest": key, "calibration_cycle": entry["cycle"],
                     "choice": winner, "trials": trials, "criteria": criteria})


def solo_reference(data: Path, records: list[dict]) -> tuple[pd.DataFrame, dict]:
    path = data / SOLO_DB
    old = load_bundle(data / comparison.OLD_MODEL)
    print(f"[docker-candidate] read {path} and its processed captures", flush=True)
    _, solo, groups, _, _, _ = comparison.replay_reference(path, records, old)
    return solo, groups


def reference_frames(data: Path, demo: dict, records: list[dict]):
    solo, groups = solo_reference(data, records)
    anchor_path = data / f"solo-anchors-{comparison.SOLO_ID}"
    print(f"[docker-candidate] read {anchor_path}", flush=True)
    anchors = comparison.load_anchors(anchor_path)
    roles = anchors.subtype.where(anchors.subtype.ne(""), anchors.label)
    keys = anchors.assign(client=roles)
    keys = keys[keys.client.isin(("A", "B", "L2"))][["pid", "client"]].drop_duplicates()
    if len(keys) != 3:
        raise ValueError("Expected one solo run each for A, B and L2")
    local = solo[solo.process_name.str.casefold().eq("python.exe")].merge(keys, on="pid")
    local["label"] = local.client.where(local.client.isin(ATTACKS), "benign")

    folder = data / FEASIBILITY
    [path] = sorted(folder.glob("demo-*.sqlite"))
    print(f"[docker-candidate] read {path}, {folder / 'pcap'} and {folder / 'proclog'}", flush=True)
    _, devices, connections, _, _ = comparison.recording(path)
    captures = sorted((folder / "pcap").glob("demo-ipv4_*.pcap"))
    packets = load_pcaps(captures, extraction_settings().tls_ports)
    processes = load_proclog(folder / "proclog")

    def feasibility(offset: int) -> pd.DataFrame:
        rebuilt, _ = comparison.rebuild(
            shift_packets(packets, offset), processes, demo, "gateway", devices, connections, docker=True)
        clients = rebuilt.device_id.map(comparison.CLIENT_ROLES)
        rebuilt = rebuilt[clients.notna()].assign(client=clients)
        return rebuilt.assign(label=rebuilt.client.where(rebuilt.client.isin(ATTACKS), "benign"))

    def solos(offset: int) -> pd.DataFrame:
        selected_packets = pd.concat([groups[key] for key in local.session_id], ignore_index=True)
        rebuilt = build_sessions(shift_packets(selected_packets, offset), extraction_settings())
        return rebuilt.merge(local[["session_id", "client", "label"]], on="session_id", validate="one_to_one")

    frozen = feasibility(0)
    refs = (("feasibility", frozen, feasibility), ("solo", local, solos))
    results = {}
    for name, frames, replay in refs:
        runs = [{"client": client} for client in sorted(frames.client.unique())]
        results[name] = (runs, {})
        for offset in SHIFTS:
            shifted = replay(offset) if offset else frames
            same_membership(frames, shifted, ["session_id", "n_packets", "client", "label"])
            results[name][1][offset] = shifted
    return solo, results


def conditions(verdicts: pd.DataFrame, regression: pd.DataFrame, hosted: pd.DataFrame) -> pd.DataFrame:
    result = []

    def add(name, candidate, demo, relation, ok):
        result.append({"condition": name, "candidate": candidate, "demo": demo,
                       "rule": relation, "result": "PASS" if ok else "FAIL"})

    def compare_pair(a, b, name):
        for metric in ("attack_as_benign", "benign_as_attack"):
            add(f"{name} {metric}", int(a[metric]), int(b[metric]), "<=", a[metric] <= b[metric])

    for cohort, offsets in (("test", SHIFTS), ("feasibility", (0,)), ("solo", (0,))):
        for offset in offsets:
            rows = verdicts[(verdicts.cohort == cohort) & (verdicts["shift"] == offset) & (verdicts.scope == "all")]
            totals = rows.groupby("model")[["right", "attack_as_benign", "benign_as_attack"]].sum()
            a, b = totals.loc["candidate"], totals.loc["demo"]
            compare_pair(a, b, f"{cohort} {offset:+d}")
            if cohort == "test" and offset == 0:
                add("Test cycles right decisions", int(a.right), int(b.right), ">", a.right > b.right)
                role_a = rows[(rows.model == "candidate") & (rows.client == "A")]
                n, right = int(role_a.sessions.sum()), int(role_a.A.sum())
                add("Test cycles A sessions called A", right, n, ">= half", bool(n and 2 * right >= n))
    a, b = (regression.set_index("model").loc[name] for name in ("candidate", "demo"))
    add("Test 1 macro-F1", a.macro_f1, b.macro_f1, ">= demo - .01", a.macro_f1 >= b.macro_f1 - .01)
    for metric in ("attack_as_benign", "benign_as_attack"):
        add(f"Test 1 {metric}", int(a[metric]), int(b[metric]), "<=", a[metric] <= b[metric])
    alarms = hosted.groupby("model").benign_as_attack.sum()
    add("Hosted false alarms", int(alarms.candidate), int(alarms.demo), "<=", alarms.candidate <= alarms.demo)
    p3 = hosted[hosted.cohort.eq("P3")].set_index(["client", "model"])
    for client in ("claude", "codex"):
        a, b = (p3.loc[(client, model)] for model in ("candidate", "demo"))
        sa, sb = a.benign / a.sessions, b.benign / b.sessions
        add(f"P3 {client} benign share", sa, sb, ">= demo - .05", sa >= sb - .05)
    return pd.DataFrame(result)


def check(repo: Path, data: Path) -> None:
    key, manifest, runs = load_manifest(repo)
    choice = artifact(repo, "choice.json", key)
    selected_model = choice["choice"]
    trained = artifact(repo, "train.json", key)
    path = data / CANDIDATES[selected_model]
    checked(path, trained["models"][selected_model])
    current_receipt(repo, data, key)
    bundles = {name: load_bundle(path) for name, path in {**model_paths(data), "candidate": path}.items()}
    out = repo / RESULTS
    marker = out / "test-opened.json"
    if marker.exists():
        raise ValueError(f"Test cycles were already opened. See {marker}")
    local_train, local_cal, test, hosted, holdout, records = history(data, bundles["demo"])
    solo, references = reference_frames(data, bundles["demo"], records)
    cohorts = hosted_sets(data, holdout, solo)
    ids = set(local_train.session_id) | set(local_cal.session_id) | set(hosted.session_id)
    overlap_report(cohorts, ids)

    # Claim the single opening before listing, hashing or reading any test cycle.
    write_json(marker, {"manifest": key, "choice": selected_model,
                        "opened_at": dt.datetime.now(dt.timezone.utc).isoformat()})
    rows = []
    for entry, cycle in selected(manifest, runs, {"test"}):
        for offset in SHIFTS:
            frame = rebuilt_cycle(cycle, shift_packets(cycle.packets, offset))
            for name, bundle in bundles.items():
                rows.extend(client_counts(decisions(bundle, frame), cycle.runs, "test", entry["cycle"], name, offset))
    for cohort, (cohort_runs, frames) in references.items():
        for offset, frame in frames.items():
            for name, bundle in bundles.items():
                rows.extend(client_counts(decisions(bundle, frame), cohort_runs, cohort, cohort, name, offset))
    counts = pd.DataFrame(rows)

    historical, hosts = [], []
    for name, bundle in bundles.items():
        scores = test1(bundle, test)
        historical.append({"model": name, "macro_f1": scores["macro_f1"],
                           **count(decisions(bundle, test), test.label)})
        for cohort, frame in cohorts.items():
            for client, part in decisions(bundle, frame).groupby("client"):
                hosts.append({"model": name, "cohort": cohort, "client": client, **count(part, part.label)})
    regression, host_counts = pd.DataFrame(historical), pd.DataFrame(hosts)
    gates = conditions(counts, regression, host_counts)
    recommendation = "Recommend candidate " + selected_model if gates.result.eq("PASS").all() else "Keep the demo model"
    report = [f"# Docker candidate {selected_model}", "", f"**{recommendation}.** The user decides.", "",
              "Counts include partial windows. Sessions from the same run are related.", "",
              "Hosted overlap with the demo training and calibration rows was zero in each cohort.", ""]
    for name, title, frame in (("checks", "Recommendation conditions", gates),
                               ("test1", "Test 1", regression), ("hosted", "Held-out hosted sessions", host_counts),
                               ("verdicts", "Docker test cycles and reference recordings", counts)):
        frame.to_csv(out / f"{name}.csv", index=False, mode="x")
        report.extend([f"## {title}", "", *comparison.markdown_table(list(frame), frame.values.tolist())])
    with (out / "RESULTS.md").open("x", encoding="utf-8") as file:
        file.write("\n".join(report))


def main(argv: list[str] | None = None, *, repo: Path = REPO) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, default=repo / "data")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("manifest").add_argument("--recording", type=Path, required=True)
    actions = {"score-current": score_current, "refit-check": refit_check,
               "train": train_candidates, "choose": choose, "check": check}
    for name in actions:
        commands.add_parser(name)
    args = parser.parse_args(argv)
    try:
        if args.command == "manifest":
            make_manifest(repo, args.recording)
        else:
            actions[args.command](repo, args.data_root.resolve())
    except (ValueError, OSError, KeyError) as exc:
        parser.exit(1, f"[docker-candidate] {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
