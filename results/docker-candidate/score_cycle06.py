"""Score cycle 6, which is not counted, with the two frozen models only. See PLAN.md, "Changes", 2 January."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "src")]

import pandas as pd

from scripts import docker_candidate as dc

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--data-root", type=Path, required=True)
data = parser.parse_args().data_root
_, manifest, runs = dc.load_manifest(REPO)
assert "cycle-06" not in {entry["cycle"] for entry in manifest["cycles"]}
cycle = dc.load_cycle(Path(manifest["recording"]) / "cycle-06", [run for run in runs if run["cycle"] == 6])
rows = []
for name, path in dc.model_paths(data).items():
    rows += dc.client_counts(dc.decisions(dc.load_bundle(path), cycle.sessions), cycle.runs,
                             "not counted", "cycle-06", name, 0)
counts = pd.DataFrame(rows)
counts.to_csv(REPO / dc.RESULTS / "cycle-06-current-models.csv", index=False, mode="x")
dc.table(REPO / dc.RESULTS / "CYCLE_06.md", "Frozen models on cycle 6, which is not counted", counts,
         "Kept out of training, calibration, choosing and the candidate's test.\n")
