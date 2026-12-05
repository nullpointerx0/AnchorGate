from anchorgate.config import Settings, domain_is_ai
from anchorgate.features.flows import build_flows, load_pcaps
from anchorgate.features.sessions import FEATURE_COLUMNS, build_sessions
from anchorgate.features.tls import parse_sni

from conftest import client_hello, synthetic_session


def test_parse_sni_from_real_client_hello():
    assert parse_sni(client_hello("api.mockllm.test")) == "api.mockllm.test"


def test_parse_sni_rejects_garbage():
    assert parse_sni(b"\x17\x03\x03\x00\x10" + b"x" * 60) is None
    assert parse_sni(b"") is None


def test_domain_matching():
    pats = ["*.mockllm.test", "api.openai.com"]
    assert domain_is_ai("api.mockllm.test", pats)
    assert domain_is_ai("api.openai.com", pats)
    assert not domain_is_ai("evil-openai.com", pats)
    assert not domain_is_ai("", pats)


def test_flows_directions_and_sni(make_pcap):
    path = make_pcap(synthetic_session("172.28.0.11", 1000.0, n_req=4, gap=2.0, req=500, resp=3000))
    packets = load_pcaps([path], [443])
    flows = build_flows(packets)
    assert len(flows) == 1
    f = flows.iloc[0]
    assert f["sni"] == "api.mockllm.test"
    assert f["client_ip"] == "172.28.0.11"
    assert f["pkts_up"] == 5  # ClientHello + 4 requests
    assert f["pkts_down"] == 12
    assert f["bytes_up"] > 2000


def test_sessions_windowing_and_features(make_pcap):
    pk = synthetic_session("172.28.0.11", 1200.0, n_req=6, gap=5.0, req=400, resp=1500)
    pk += synthetic_session("172.28.0.12", 1200.0, n_req=3, gap=1.0, req=300, resp=900, sport=40001)
    pk += synthetic_session("172.28.0.13", 1200.0, n_req=3, gap=1.0, req=300, resp=900, sni="example.com", sport=40002)
    path = make_pcap(sorted(pk))
    s = Settings()
    s.window_s = 60
    sessions = build_sessions(load_pcaps([path], [443]), s)
    assert set(sessions["client_ip"]) == {"172.28.0.11", "172.28.0.12"}  # non-AI client dropped
    assert all(c in sessions.columns for c in FEATURE_COLUMNS)
    row = sessions[sessions["client_ip"] == "172.28.0.11"].iloc[0]
    # ClientHello and the first request are <0.25 s apart, so they merge into one burst.
    assert row["n_bursts_up"] == 6
    assert abs(row["req_gap_mean"] - 5.0) < 0.1
    assert row["req_gap_cv"] < 0.05  # perfectly regular synthetic timing
    assert sessions[FEATURE_COLUMNS].isna().sum().sum() == 0


def test_pcap_rotation_is_epoch_aligned(tmp_path):
    from anchorgate.capture import RotatingPcapWriter

    w = RotatingPcapWriter(tmp_path, rotate_s=60)
    frame = b"\x00" * 60
    for ts in (1000.0, 1019.0, 1020.5, 1079.9, 1080.0):  # slots: 16, 16, 17, 17, 18
        w.write(ts, frame, len(frame))
    w.close()
    assert len(list(tmp_path.glob("*.pcap"))) == 3
    assert not list(tmp_path.glob("*.part"))
