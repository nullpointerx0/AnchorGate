"""Audit old split membership and score frozen Test 1 models on a filtered cohort."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from threadpoolctl import threadpool_limits

from anchorgate.config import Settings
from anchorgate.features.flows import load_pcaps
from anchorgate.host import load_proclog
from anchorgate.models.baseline import predict
from scripts.docker_candidate import DEMO, EVALUATION, stage_i_hosted
from scripts.g_hosted_candidate import ATTACK, CLASSES, test1
from scripts.p6_stage_l import top_label_report

ROOT = Path(__file__).resolve().parents[1]
FIT_SPLITS = ("train", "calibration")
PACKET_TUPLE = ["client_ip", "client_port", "server_ip", "server_port"]
LOG_TUPLE = ["laddr", "lport", "raddr", "rport"]


def overlapping_groups(pool: pd.DataFrame) -> pd.DataFrame:
    counts = pd.crosstab(pool.group, pool.split)
    return counts[counts.gt(0).sum(axis=1).gt(1)]


def removal_candidates(pool: pd.DataFrame, linked_groups: dict[str, str]) -> pd.DataFrame:
    """Return one row per benign regression-test session sharing a fit group."""
    key = pool.group.replace(linked_groups)
    removed = pool.loc[pool.label.eq("benign") & pool.split.eq("test"),
                       ["session_id", "group"]].copy()
    for split in FIT_SPLITS:
        removed[split] = key.loc[removed.index].isin(key[pool.split.eq(split)])
    return removed.loc[removed[list(FIT_SPLITS)].any(axis=1)]


def window_bounds(rows: pd.DataFrame) -> dict:
    return {
        "first_window_utc": pd.to_datetime(rows.window_start.min(), unit="s", utc=True).isoformat(),
        "last_window_utc": pd.to_datetime(rows.window_start.max(), unit="s", utc=True).isoformat(),
    }


def describe_groups(pool: pd.DataFrame, counts: pd.DataFrame, log: pd.DataFrame) -> pd.DataFrame:
    descriptions = []
    for group, rows in pool[pool.group.isin(counts.index)].groupby("group"):
        seen = log[log.pid.eq(rows.pid.iloc[0])
                   & log.ts.between(rows.window_start.min(), rows.window_end.max(), inclusive="left")]
        names = set(rows.process_name.str.casefold())
        other_names = set(seen.process_name.str.casefold()) - names
        last_gap = rows.sort_values("window_start").window_start.diff().max()
        descriptions.append({
            "group": group, **counts.loc[group].to_dict(), **window_bounds(rows),
            "log_observations": len(seen), "other_logged_names": "|".join(sorted(other_names)),
            "largest_window_start_gap_minutes": last_gap / 60,
        })
    return pd.DataFrame(descriptions).set_index("group")


def adjacent_connections(data: Path, before, after, files: pd.Series, log: pd.DataFrame) -> int:
    """Count observed-owner TCP tuples with packets on both sides of a shared boundary."""
    names = set(files.loc[before.session_id].split(";") + files.loc[after.session_id].split(";"))
    packets = load_pcaps([data / "pcap" / name for name in names], Settings().tls_ports)
    packets = packets[packets.ts.between(before.window_start, after.window_end, inclusive="left")]
    before_rows = packets[packets.ts.lt(after.window_start)]
    after_rows = packets[packets.ts.ge(after.window_start)]
    left = set(before_rows[PACKET_TUPLE].itertuples(index=False, name=None))
    right = set(after_rows[PACKET_TUPLE].itertuples(index=False, name=None))
    owner = log[log.pid.eq(before.pid) & log.process_name.eq(before.process_name)
                & log.ts.between(before.window_start, after.window_end, inclusive="left")]
    return len(left & right & set(owner[LOG_TUPLE].itertuples(index=False, name=None)))


def cross_collection(data: Path, pool: pd.DataFrame, log: pd.DataFrame) -> dict[str, str]:
    labeled = pd.read_csv(data / "review-resanitized-separated/labeled.csv",
                          usecols=["session_id", "pcap_files"]).set_index("session_id")
    files = labeled.pcap_files
    links = {}
    process_rows = pool[pool.group.str.contains(":process:", regex=False)]
    for _, rows in process_rows.groupby(["process_name", "pid"]):
        if rows.collection.nunique() < 2 or rows.split.nunique() < 2:
            continue
        ordered = list(rows.sort_values("window_start").itertuples())
        for before, after in zip(ordered, ordered[1:]):
            if before.group == after.group:
                continue
            matches = (adjacent_connections(data, before, after, files, log)
                       if before.window_end == after.window_start else 0)
            print(f"Cross-collection candidate {before.group} -> {after.group}: "
                  f"{(after.window_start - before.window_end) / 60:g} min between windows, "
                  f"{matches} matching observed-owner tuples across adjacent windows")
            if matches:
                links[before.group] = after.group
    return links


def score(bundle: dict, rows: pd.DataFrame) -> dict:
    result = test1(bundle, rows)
    pred = predict(bundle, rows)
    truth = rows.label.reset_index(drop=True)
    decision = pred.decision.reset_index(drop=True)
    top = pred.top_label.reset_index(drop=True)
    result["top"] = top_label_report(truth, top)
    result["final"] = top_label_report(truth, decision)
    result["confusion"] = pd.crosstab(truth, decision).to_dict(orient="index")
    result["benign_n"] = int(truth.eq("benign").sum())
    result["attack_n"] = int(truth.isin(ATTACK).sum())
    result["undecided_n"] = int(decision.eq("undecided").sum())
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="Write the two audit CSVs to a new directory")
    args = parser.parse_args()
    data = args.data_root.resolve()
    pool = pd.read_csv(data / "p4/stage2-pool.csv")
    records = load_proclog(data / "proclog")
    log = pd.DataFrame(records)
    counts = overlapping_groups(pool)
    groups = describe_groups(pool, counts, log)
    print(f"{len(groups)}/{pool.group.nunique()} stored groups cross splits")
    print(groups.to_string())
    print(pool[pool.label.isin(["L1", "L2", "L3"])].groupby(["label", "split"]).group.nunique())
    links = cross_collection(data, pool, log)
    stored_removals = removal_candidates(pool, {})
    removed = removal_candidates(pool, links)
    removed["stored_group_overlap"] = removed.session_id.isin(stored_removals.session_id)
    print(removed.groupby(["stored_group_overlap", *FIT_SPLITS]).size().to_string())
    test = pool[pool.label.isin(CLASSES) & pool.split.eq("test")]
    with threadpool_limits(limits=1):
        for model in (EVALUATION, DEMO):
            bundle = joblib.load(data / model)
            for name, ids in (("before", []), ("stored_group_only", stored_removals.session_id),
                              ("after", removed.session_id)):
                print(json.dumps({"model": model.name, "cohort": name,
                                  **score(bundle, test[~test.session_id.isin(ids)])}))
        hosted_fit, hosted_test = stage_i_hosted(data, joblib.load(data / DEMO), records)
    hosted = pd.concat([hosted_fit, hosted_test], ignore_index=True)
    print(hosted.groupby(["client", "pid", "split"]).size().to_string())
    print("Hosted fit session IDs in old pool:", len(set(hosted_fit.session_id) & set(pool.session_id)))
    reused = set(hosted_fit.pid) & set(pool.pid)
    inventory = pd.read_csv(data / "demo-active/process-inventory-20261210-2215.csv",
                            usecols=["ProcessId", "Name", "CreationDate"])
    print(inventory[inventory.ProcessId.isin(hosted_fit.pid)].to_string(index=False))
    print(pool[pool.pid.isin(reused)].groupby(["pid", "process_name"]).window_end.max())
    if args.out:
        out = args.out.resolve()
        if out.is_relative_to(data):
            parser.error("--out must be outside the data root")
        out.mkdir(parents=True)
        groups.to_csv(out / "overlapping-groups.csv")
        removed.to_csv(out / "removed-sessions.csv", index=False)


if __name__ == "__main__":
    main()
