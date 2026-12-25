"""Checks for the shipped metadata and the loopback-only static site."""

from __future__ import annotations

import json
import math
import re
import sys
from threading import Thread
from urllib.error import HTTPError
from urllib.request import urlopen

import pandas as pd
import pytest

from anchorgate.features.sessions import FEATURE_COLUMNS, _bursts
from scripts.export_explainer import DISPLAY_FEATURES
from scripts.serve_explainer import ASSETS, HOST, SITE, main, make_server


def number(value: int | float) -> bool:
    return type(value) in (int, float) and math.isfinite(value)


@pytest.fixture(scope="module")
def document() -> dict:
    return json.loads((SITE / "data.json").read_text(encoding="utf-8"))


def test_export_allowlists_all_fields_and_preserves_decision_rule(document):
    assert set(document) == {
        "schema_version", "recorded_date", "window_seconds", "burst_gap_seconds",
        "conformal_min_score", "sessions",
    }
    assert document["schema_version"] == 1
    assert document["recorded_date"] == "2026-12-10"
    assert document["window_seconds"] == 60
    assert document["burst_gap_seconds"] == 0.25
    cutoff = document["conformal_min_score"]
    assert number(cutoff) and 0 < cutoff < 1
    labels = {"A", "B", "C", "benign"}
    expected_verdicts = {"opencode": "benign", "class-c": "C", "l2": "benign"}
    assert [session["id"] for session in document["sessions"]] == list(expected_verdicts)

    for session in document["sessions"]:
        assert set(session) == {"id", "features", "packets", "isolation", "tree", "conformal_set", "verdict"}
        features = session["features"]
        assert set(features) == set(DISPLAY_FEATURES)
        assert all(number(value) and value >= 0 for value in features.values())
        assert 0 <= features["active_frac"] <= 1
        assert 1 <= features["n_flows"] <= features["n_packets"]
        assert int(features["n_flows"]) == features["n_flows"]

        isolation = session["isolation"]
        assert set(isolation) == {"score", "threshold"}
        assert all(number(x) and -1 <= x <= 0 for x in isolation.values())
        tree = session["tree"]
        assert set(tree) == {"scores", "top_label", "reasons"}
        scores = tree["scores"]
        assert set(scores) == labels
        assert all(number(value) and 0 <= value <= 1 for value in scores.values())
        assert math.isclose(sum(scores.values()), 1, abs_tol=0.0002)
        assert max(scores.values()) == scores[tree["top_label"]]
        reasons = tree["reasons"]
        assert len({reason["feature"] for reason in reasons}) == len(reasons) == 3
        for reason in reasons:
            assert set(reason) == {"feature", "value", "contribution"}
            assert reason["feature"] in FEATURE_COLUMNS
            assert number(reason["value"]) and number(reason["contribution"])
            if reason["feature"] in features:
                assert reason["value"] == pytest.approx(features[reason["feature"]], abs=1e-12)
        magnitudes = [abs(reason["contribution"]) for reason in reasons]
        assert magnitudes == sorted(magnitudes, reverse=True)

        conformal = session["conformal_set"]
        assert set(conformal) <= labels and len(set(conformal)) == len(conformal)
        for label, score in scores.items():
            if abs(score - cutoff) > 0.00005:
                assert (label in conformal) == (score >= cutoff)
        if isolation["score"] < isolation["threshold"]:
            verdict = "unknown"
        elif len(conformal) == 1:
            verdict = conformal[0]
        else:
            verdict = "undecided"
        assert session["verdict"] == verdict == expected_verdicts[session["id"]]


def test_packet_timeline_reproduces_shown_features(document):
    seconds = document["window_seconds"]
    for session in document["sessions"]:
        features = session["features"]
        packets = session["packets"]
        assert len(packets) == features["n_packets"]
        assert [p[0] for p in packets] == sorted(p[0] for p in packets)
        for timestamp, direction, size in packets:
            assert number(timestamp) and 0 <= timestamp < seconds
            assert direction in {"up", "down"}
            assert type(size) is int and size > 0
        frame = pd.DataFrame(packets, columns=["ts", "dir", "size"])
        frame["dir"] = frame["dir"].map({"up": 1, "down": -1})
        bursts = _bursts(frame, document["burst_gap_seconds"])
        for direction, sign in (("up", 1), ("down", -1)):
            assert frame.loc[frame.dir == sign, "size"].sum() == features[f"bytes_{direction}"]
            assert (bursts.dir == sign).sum() == features[f"n_bursts_{direction}"]
        assert bursts.loc[bursts.dir == -1, "size"].max() == features["burst_down_max"]
        assert bursts.loc[bursts.dir == 1, "start"].diff().mean() == pytest.approx(features["req_gap_mean"])
        assert (bursts.end - bursts.start).sum() / seconds == pytest.approx(features["active_frac"])


def test_runtime_assets_use_only_local_resources_and_exclude_identifying_data(document):
    text_assets = ASSETS - {"/fonts/Geist.ttf", "/fonts/GeistMono.ttf"}
    combined = "\n".join((SITE / path[1:]).read_text(encoding="utf-8") for path in text_assets)
    # The SVG namespace is an XML identifier and does not trigger a request.
    combined = combined.replace('xmlns="http://www.w3.org/2000/svg"', "")
    assert not re.search(r"(?i)https?://|(?:src|href)\s*=\s*['\"]//|url\(['\"]?//", combined)
    assert not re.search(r"(?i)dashboard|/api/v\d+/", combined)
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b", combined)
    static_json = json.dumps(document)
    assert not re.search(
        r"(?i)session_id|(?:host|user|process)_?name|client_ip|server_ip|device_id|\bpid\b|command_line|prompt|"
        r"pcap|[a-z]:\\\\|[a-z0-9_-]+\.(?:com|test|exe|local)\b",
        static_json,
    )
    html = (SITE / "index.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html and "connect-src 'self'" in html
    assert "unsafe-inline" not in html and "unsafe-eval" not in html
    assert "prefers-reduced-motion" in (SITE / "styles.css").read_text(encoding="utf-8")


def test_server_serves_only_explainer_files_and_reports_busy_port(monkeypatch, capsys):
    with make_server(0) as server:
        assert server.server_address[0] == HOST == "127.0.0.1"
        port = server.server_address[1]
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for path in {"/", *ASSETS}:
                with urlopen(f"http://{HOST}:{port}{path}", timeout=3) as response:
                    assert response.status == 200
                    assert response.read() == (SITE / (path[1:] or "index.html")).read_bytes()
            for path in ("/fonts/", "/README.md", "/../README.md", "/%2e%2e/README.md",
                         "/../src/anchorgate/static/dashboard.html", "/data/sessions.sqlite"):
                with pytest.raises(HTTPError) as blocked:
                    urlopen(f"http://{HOST}:{port}{path}", timeout=3)
                assert blocked.value.code == 404
            monkeypatch.setattr(sys, "argv", ["serve_explainer.py", "--port", str(port)])
            with pytest.raises(SystemExit) as busy:
                main()
            assert busy.value.code == 1
            assert f"Port {port} is already in use" in capsys.readouterr().err
        finally:
            server.shutdown()
            thread.join(timeout=5)
