from pathlib import Path

import pandas as pd

from anchorgate.docker_recording import Cycle, sessions_from_packets


def packet(device, ip, process, timestamp, size=200):
    return dict(device_id=device, client_ip=ip, process_name=process, pid=17, ts=timestamp,
                flow_key=device, dir=-1, size=size, server_ip="172.30.0.2", server_port=11434,
                sni="", pcap_file="test.pcap")


def run(device, client, start, end, cycle=1):
    return dict(cycle=cycle, device_id=device, client=client, label=client, run_id=device,
                pid=17, start=start, end=end)


def test_repeated_pids_and_unlabelled_sessions(tmp_path: Path):
    rows = pd.DataFrame([
        packet("emulator-a", "172.30.0.13", "python3", 65),
        packet("emulator-b", "172.30.0.14", "python3", 65),
        packet("emulator-a", "172.30.0.13", "unknown", 66),
        packet("emulator-c", "172.30.0.15", "python3", 65),
    ])
    cycle = Cycle(tmp_path / "cycle-01", [run("emulator-a", "A", 60, 115),
                                          run("emulator-b", "B", 65, 170),
                                          run("emulator-b", "B", 60, 170, cycle=2)], rows, pd.DataFrame())
    sessions = sessions_from_packets(cycle, rows).set_index(["device_id", "process_name"])
    assert len(sessions) == 3
    a = sessions.loc[("emulator-a", "python3")]
    b = sessions.loc[("emulator-b", "python3")]
    assert (a.label, a.label_source, bool(a.full_window)) == ("A", "run_window", True)
    assert (b.label, b.label_source, bool(b.full_window)) == ("", "", False)
    assert sessions.loc[("emulator-a", "unknown"), "label"] == ""
    shifted = sessions_from_packets(cycle, rows.assign(size=210))
    assert (shifted.bytes_down == 210).all()
    assert set(shifted.label) == {"A", ""}
