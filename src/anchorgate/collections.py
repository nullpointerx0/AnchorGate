"""Keep evaluation-only collections out of model fitting and calibration."""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pandas as pd

NETBIRD_COLLECTION = "test2-netbird"


def _is_evaluation_only(marker: dict) -> bool:
    return marker.get("never_train") is True or any(
        str(marker.get(key, "")).casefold() == NETBIRD_COLLECTION
        for key in ("collection", "name", "source")
    )


def is_evaluation_only_path(value: str | Path) -> bool:
    path = Path(value).absolute()
    resolved = path.resolve()
    for candidate in {path, resolved}:
        if any(NETBIRD_COLLECTION in part.casefold() for part in candidate.parts):
            return True
        directories = candidate.parents
        if candidate.is_dir():
            directories = (candidate, *directories)
        for directory in directories:
            marker = directory / "summary.json"
            if marker.is_file():
                data = json.loads(marker.read_text(encoding="utf-8-sig"))
                if isinstance(data, dict) and _is_evaluation_only(data):
                    return True
    return False


def reject_training_paths(*paths: str | Path) -> None:
    from anchorgate.winpcap import is_netbird_capture

    for path in paths:
        if is_netbird_capture(path) or is_evaluation_only_path(path):
            raise ValueError(f"Refusing training input {path}: {NETBIRD_COLLECTION} / never_train is evaluation-only")


def has_evaluation_rows(rows: pd.DataFrame) -> bool:
    """Recognize evaluation provenance in feature CSVs that have been moved."""
    for field in ("source", "collection", "never_train", "pcap_file", "pcap_files"):
        if field not in rows:
            continue
        values = rows[field].astype(str).str.strip().str.casefold()
        if field == "never_train":
            if values.isin(("true", "1")).any():
                return True
        elif values.str.contains(NETBIRD_COLLECTION, regex=False).any():
            return True
        elif field in ("pcap_file", "pcap_files") and values.str.contains("demo-netbird-ipv", regex=False).any():
            return True
    return False


def reject_training_rows(*frames: pd.DataFrame) -> None:
    if any(has_evaluation_rows(rows) for rows in frames):
        raise ValueError(f"Refusing training rows: {NETBIRD_COLLECTION} / never_train is evaluation-only")


def read_training_csv(path: str | Path) -> pd.DataFrame:
    import pandas as pd

    reject_training_paths(path)
    rows = pd.read_csv(path, keep_default_na=False)
    reject_training_rows(rows)
    return rows
