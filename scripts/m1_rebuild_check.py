"""Rebuild stored demo recordings and compare the legacy rebuild with the live verdicts.

Reads the data directory only; writes under --out. The 10 and 11 December
recordings hold no lifetime records, so their lifetime tables are the lifetime
join applied to legacy samples.

--paired takes a copy of the Stage M1 AFTER capture instead, where the old and
the new logger ran side by side, and rebuilds it from both loggers' real records.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd

from anchorgate.rebuild import rebuild_both_attributions
from anchorgate.store import Store

RECORDINGS = {"demo-20261210-220847": "solo-anchors-20261210-220847",
              "demo-20261211-110633": None, "demo-20261211-140702": None}


def paired(capture: Path, data: Path, out: Path) -> None:
    """Tag the two loggers' records as one "both" recording and rebuild it."""
    logs = out / "proclog"
    logs.mkdir(parents=True)
    for folder, observer in (("old", "legacy"), ("new", "lifetime")):
        rows = [dict(json.loads(line), observer=observer) for file in sorted((capture / folder).glob("*.jsonl"))
                for line in file.read_text(encoding="utf-8").splitlines() if line.strip()]
        (logs / f"{observer}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        print(f"{observer}: {len(rows)} records")
    rebuild_both_attributions(data / "models" / "stage-i-hosted-candidate.joblib", out / "tables", proclog=logs,
                              pcaps=[capture / "ip.pcap", capture / "ip6.pcap"], anchors=[capture / "anchors"])
    print((out / "tables" / "summary.md").read_text(encoding="utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-root", default=r"C:\My_projects_1\AIML_Proj\data")
    parser.add_argument("--out", required=True)
    parser.add_argument("--paired", help="a copy of the Stage M1 AFTER capture folder")
    args = parser.parse_args()
    data, out = Path(args.data_root), Path(args.out)
    if args.paired:
        return paired(Path(args.paired), data, out)
    models = {joblib.load(path)["version"]: path for path in sorted((data / "models").glob("*.joblib"))}
    for name, anchors in RECORDINGS.items():
        source = data / "demo-active" / f"{name}.sqlite"
        live = Store(source, readonly=True)
        stored = pd.DataFrame([dict(r) for r in live.conn.execute("SELECT * FROM sessions")])
        live.conn.close()
        versions = sorted(stored.model_version.unique())
        if len(versions) != 1 or versions[0] not in models:
            raise SystemExit(f"{name}: no single stored model for {versions}")
        tables = rebuild_both_attributions(
            models[versions[0]], out / name, proclog=data / "proclog",
            recording=source, anchors=[data / anchors] if anchors else (), allow_missing_streams=True)
        both = stored.merge(tables["legacy"], on="session_id", how="outer", suffixes=("_live", "_rebuilt"),
                            indicator="found")
        shared = both[both.found == "both"]
        print(json.dumps({
            "recording": name, "model": versions[0], "live_sessions": len(stored), "legacy_sessions": len(tables["legacy"]),
            "only_live": int((both.found == "left_only").sum()),
            "only_rebuilt": int((both.found == "right_only").sum()),
            "shared": len(shared),
            "decision_differences": int((shared.decision_live != shared.decision_rebuilt).sum()),
            "score_differences": int(((shared.outlier_score_live - shared.outlier_score_rebuilt).abs() > 1e-9).sum()),
        }), flush=True)
        for row in both[(both.found != "both") | (both.decision_live != both.decision_rebuilt)
                        | ((both.outlier_score_live - both.outlier_score_rebuilt).abs() > 1e-9)].itertuples():
            print("   ", row.found, row.session_id, row.decision_live, row.decision_rebuilt,
                  row.outlier_score_live, row.outlier_score_rebuilt)
        print((out / name / "summary.md").read_text(encoding="utf-8"), flush=True)


if __name__ == "__main__":
    main()
