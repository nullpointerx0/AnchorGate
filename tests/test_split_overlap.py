import pandas as pd

from scripts.split_overlap import overlapping_groups, removal_candidates


def test_stored_groups_and_process_links_count_each_test_session_once():
    op = "collection:process:opencode.exe:1"
    other = "collection:process:opencode.exe:2"
    extra = "extra:process:opencode.exe:2"
    run = "emulator:lookalike"
    pool = pd.DataFrame([
        ("fit", op, "train", "benign"),
        ("cal", op, "calibration", "benign"),
        ("test", op, "test", "benign"),
        ("other-fit", other, "train", "benign"),
        ("linked-test", extra, "test", "benign"),
        ("lookalike", run, "test", "L1"),
    ], columns=["session_id", "group", "split", "label"])

    assert overlapping_groups(pool).to_dict(orient="index") == {
        op: {"calibration": 1, "test": 1, "train": 1},
    }
    assert removal_candidates(pool, {}).session_id.tolist() == ["test"]
    removed = removal_candidates(pool, {extra: other}).set_index("session_id")
    assert removed[["train", "calibration"]].to_dict(orient="index") == {
        "test": {"train": True, "calibration": True},
        "linked-test": {"train": True, "calibration": False},
    }
