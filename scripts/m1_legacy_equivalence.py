"""Check on recorded data that "legacy" attribution is the attribution of commit 5b45eed.

Loads host.py from that commit and compares the owner of every flow (host
process log) and of every packet (device observations) with the current
``attribution="legacy"`` path. Reads data/ only; exits non-zero on any difference.

    python scripts/m1_legacy_equivalence.py [--data-root DIR]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / 'src'), str(REPO / 'scripts')]

import pandas as pd  # noqa: E402

import anchorgate  # noqa: E402
import p6_capture_check as capture_check  # noqa: E402
from anchorgate import host  # noqa: E402
from anchorgate.features.flows import build_flows, load_pcaps  # noqa: E402
from anchorgate.store import Store  # noqa: E402

DEFAULT_DATA = Path(r'C:\My_projects_1\AIML_Proj\data')
LEGACY_COMMIT = '5b45eed'
DEVICE_RECORDINGS = ['demo-20261211-110633.sqlite', 'demo-20261211-140702.sqlite']


def old_host(folder: Path):
    path = folder / 'old_host.py'
    path.write_bytes(subprocess.run(['git', 'show', f'{LEGACY_COMMIT}:src/anchorgate/host.py'], cwd=REPO,
                                    capture_output=True, check=True).stdout)
    spec = importlib.util.spec_from_file_location('legacy_check_host', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def differences(a: pd.DataFrame, b: pd.DataFrame, columns: list[str]) -> int:
    assert len(a) == len(b)
    return int((a[columns].astype(str).to_numpy() != b[columns].astype(str).to_numpy()).any(axis=1).sum())


def recorded_paths(database: Path, data: Path) -> list[Path]:
    store = Store(database, readonly=True)
    names = [r[0] for r in store.conn.execute('SELECT path FROM processed_files')]
    store.conn.close()
    paths = [data / 'pcap' / Path(name.replace('\\', '/')).name for name in names]
    missing = [p.name for p in paths if not p.exists()]
    if missing:
        print(f'[legacy] {database.name}: {len(missing)} processed captures no longer exist; skipped')
    return sorted(p for p in paths if p.exists())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--data-root', type=Path, default=DEFAULT_DATA)
    data = parser.parse_args().data_root.resolve()
    if not Path(anchorgate.__file__).resolve().is_relative_to(REPO / 'src'):
        raise SystemExit('anchorgate is not imported from this worktree')
    records = host.load_proclog(data / 'proclog')
    print(f"[legacy] host process-log records={len(records)}, read by legacy={len(host.records_for(records, 'legacy'))}")
    settings = capture_check.extraction_settings()
    pool = pd.read_csv(data / 'p4' / 'stage2-pool.csv', keep_default_na=False)
    total = 0
    with tempfile.TemporaryDirectory() as folder:
        old = old_host(Path(folder))
        sources = [(name, capture_check.capture_paths(data, name, pool[pool.collection == name]), None)
                   for name in capture_check.COLLECTION_NAMES + ['extra']]
        sources.append(('10 Dec recording', sorted(
            p for p in (data / 'pcap').glob('net_*_2026121021*.pcap')
            if '202612102124' <= p.name.rsplit('_', 1)[-1][:12] <= '202612102154'), None))
        sources += [(name, recorded_paths(data / 'demo-active' / name, data), data / 'demo-active' / name)
                    for name in DEVICE_RECORDINGS]
        for name, paths, database in sources:
            packets = load_pcaps(paths, settings.tls_ports)
            flows = build_flows(packets)
            before = old.attribute_flows(flows, pd.DataFrame(), records)
            after = host.attribute_flows(flows, pd.DataFrame(), records, 'legacy')
            row = {'source': name, 'captures': len(paths), 'flows': len(flows), 'packets': len(packets),
                   'named_flows': int((before.process_name != 'unknown').sum()),
                   'flow_differences': differences(before, after, ['pid', 'process_name'])}
            total += row['flow_differences']
            if database is not None:
                store = Store(database, readonly=True)
                connections, devices = store.device_records(), store.devices()
                store.conn.close()
                owned = packets.merge(before[['flow_key', 'pid', 'process_name']], on='flow_key', validate='many_to_one')
                gateway = socket.gethostname()
                a = old.attribute_device_packets(owned, connections, devices, gateway)
                b = host.attribute_device_packets(owned, connections, devices, gateway, 'legacy')
                row.update(device_records=len(connections),
                           device_packets=int(a.device_id.ne(gateway).sum()),
                           device_packets_named=int((a.device_id.ne(gateway) & a.process_name.ne('unknown')).sum()),
                           packet_differences=differences(a, b, ['device_id', 'pid', 'process_name']))
                total += row['packet_differences']
            print('[legacy] ' + json.dumps(row), flush=True)
    print(f'[legacy] total differences={total}')
    raise SystemExit(1 if total else 0)


if __name__ == '__main__':
    main()
