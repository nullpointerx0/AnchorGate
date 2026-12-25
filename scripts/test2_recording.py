"""Check a closed Test 2 recording and build its sessions database.

Nothing here changes the raw material. The original pcaps, process log, device
records and live database stay in the run directory, so a result can be rebuilt.
"""
from __future__ import annotations

from contextlib import closing
import csv
from pathlib import Path
import os
import sqlite3
import struct
import subprocess
import sys

from test2_common import atomic_write, timestamp, write_json


NO_PROGRAM_NAMES = ('', 'unknown', 'unattributed')
NO_PROGRAM = "LOWER(TRIM(COALESCE(process_name, ''))) IN ('', 'unknown', 'unattributed')"
# Record header plus the 40-byte snap length. A larger unreadable tail is corruption.
MAX_PARTIAL_RECORD = 16 + 40
DEVICE_TABLES = ('devices', 'device_connections', 'device_runs')
ROLES = ('A', 'B', 'C', 'L1', 'L2', 'L3', 'OpenCode')


def verify_capture(directory: Path, log: Path, env: dict) -> dict:
    """Run verify-no-payload for the log, then separate payload from unreadable files."""
    from anchorgate.winpcap import verify_details

    result = subprocess.run([sys.executable, '-m', 'anchorgate.cli', 'verify-no-payload',
                            '--pcap-dir', str(directory)], capture_output=True, text=True,
                            env=env, timeout=1800, stdin=subprocess.DEVNULL)
    atomic_write(log, result.stdout + result.stderr)
    counts = verify_details(directory)
    frames = counts['loopback_frames'] + counts['network_frames']
    files = counts['loopback_files'] + counts['network_files']
    ok = bool(files and frames and not counts['failures'])
    if result.returncode != (0 if ok else 1) or not result.stdout.startswith('PASS ' if ok else 'FAIL '):
        raise RuntimeError(f'verify-no-payload did not complete as expected. See {log}.')
    payload = {name: n for name, n in counts['failure_types'].items() if name != 'unreadable_pcap'}
    unreadable = counts['failure_types'].get('unreadable_pcap', 0)
    return {'frames': frames, 'unreadable': unreadable, 'payload_reasons': payload,
            'result': 'FAIL' if payload else 'NO FRAMES' if not frames else 'PASS'}


def complete_length(path: Path) -> tuple[int, int]:
    """Bytes that hold whole records, and the bytes left over after them."""
    size = path.stat().st_size
    with path.open('rb') as fh:
        header = fh.read(24)
        if len(header) != 24 or header[:4] not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4',
                                                   b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
            return 0, size
        endian = '<' if header[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        good = 24
        while len(record := fh.read(16)) == 16:
            caplen = struct.unpack(endian + 'IIII', record)[2]
            if caplen > 65535 or len(fh.read(caplen)) != caplen:
                break
            good += 16 + caplen
    return good, size - good


def sanitize_capture(source: Path, target: Path, salvage: Path) -> dict:
    """Publish header-only copies of every rotation, keeping the originals untouched.

    Stopping or losing dumpcap can leave an empty file or a half-written last
    record. Those keep their whole records instead of failing the night.
    """
    from anchorgate.winpcap import is_netbird_capture, sanitize_file

    report: dict = {'files': 0, 'empty': [], 'partial': [], 'corrupt': []}
    target.mkdir()
    for pcap in sorted(source.glob('*.pcap')):
        if not is_netbird_capture(pcap):
            raise ValueError(f'Unexpected pcap filename in the Test 2 run: {pcap.name}')
        good, tail = complete_length(pcap)
        if not good:
            report['empty' if tail < 24 else 'corrupt'].append(pcap.name)
            continue
        origin = pcap
        if tail:
            report['partial' if tail <= MAX_PARTIAL_RECORD else 'corrupt'].append(pcap.name)
            salvage.mkdir(exist_ok=True)
            origin = salvage / pcap.name
            with pcap.open('rb') as fh:
                origin.write_bytes(fh.read(good))
        sanitize_file(origin, target / pcap.name, remove_source=False)
        report['files'] += 1
    return report


def integrity(db: sqlite3.Connection, path: Path) -> None:
    result = db.execute('PRAGMA integrity_check').fetchall()
    if [tuple(row) for row in result] != [('ok',)]:
        raise RuntimeError(f'SQLite integrity check failed for {path}: {result[:5]}')


def sidecars(path: Path) -> list[Path]:
    return [p for suffix in ('-wal', '-shm', '-journal') if (p := Path(f'{path}{suffix}')).exists()]


def fold_wal(path: Path) -> None:
    """Fold the WAL after every writer has exited, as demo-stop.ps1 does.

    A database can be in WAL mode with no sidecar files. Reading it would create them again,
    so the mode is changed either way.
    """
    if not path.is_file():
        return
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=rw', uri=True, timeout=10)) as db:
        db.execute('SELECT COUNT(*) FROM sqlite_master').fetchone()  # replays a leftover journal
        if db.execute('PRAGMA journal_mode').fetchone() == ('wal',):
            db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
            db.execute('PRAGMA journal_mode=DELETE').fetchone()


def live_database(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise FileNotFoundError(f'Live sessions database is missing: {path}')
    if sidecars(path):
        raise RuntimeError(f'Live database still has SQLite sidecars: {path}. Keep them together.')
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    try:
        integrity(db, path)
    except (RuntimeError, sqlite3.Error):
        db.close()
        raise
    return db


def copy_table(source: sqlite3.Connection, target: sqlite3.Connection, table: str) -> None:
    """Copy by column name, so added or reordered columns do not break the rebuild."""
    have = [row[1] for row in source.execute(f'PRAGMA table_info({table})')]
    want = {row[1] for row in target.execute(f'PRAGMA table_info({table})')}
    names = ','.join(f'"{name}"' for name in have if name in want)
    if names:
        marks = ','.join('?' for name in have if name in want)
        target.executemany(f'INSERT INTO {table} ({names}) VALUES ({marks})',
                           source.execute(f'SELECT {names} FROM {table}'))


def session_counts(db: sqlite3.Connection) -> dict:
    grouped = {}
    for key, column in [('device', 'device_id'), ('process', 'process_name'), ('verdict', 'decision')]:
        grouped[f'by_{key}'] = dict(db.execute(f'''SELECT COALESCE(NULLIF(TRIM({column}), ''), '(missing)') AS label,
                                                COUNT(*) FROM sessions GROUP BY label ORDER BY label'''))
    return {**grouped, 'sessions': db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0],
            'without_program': db.execute(f'SELECT COUNT(*) FROM sessions WHERE {NO_PROGRAM}').fetchone()[0]}


def role_of(run: dict) -> str:
    """The nebula runner puts the role (L1, L2, L3) at the front of each run id."""
    prefix = str(run['run_id']).split('-', 1)[0]
    return prefix if prefix in ROLES else run['role']


def role_counts(db: sqlite3.Connection, runs: list[dict]) -> dict:
    result: dict = {}
    for run in runs:
        entry = result.setdefault(role_of(run), {'runs': 0, 'sessions': 0, 'full_windows': 0})
        entry['runs'] += 1
        for start, end in db.execute('SELECT window_start, window_end FROM sessions WHERE device_id=? AND pid=?',
                                     (run['device_id'], run['pid'])):
            if start < run['end'] and end > run['start']:
                entry['sessions'] += 1
                entry['full_windows'] += start >= run['start'] and end <= run['end']
    return result


def attributed_packets(sanitized: Path, settings, store, proclog: Path):
    """Packets with program ownership, joined the same way the Detector joins them."""
    import pandas as pd
    from anchorgate.features.flows import build_flows, load_pcaps
    from anchorgate.host import attribute_device_packets, attribute_flows, load_proclog

    packets = load_pcaps(sorted(sanitized.glob('*.pcap')), settings.tls_ports)
    if packets.empty:
        return packets, packets
    flows = attribute_flows(build_flows(packets), pd.DataFrame(), load_proclog(proclog))
    packets = packets.merge(flows[['flow_key', 'pid', 'process_name']], on='flow_key', validate='many_to_one')
    packets = attribute_device_packets(packets, store.device_records(), store.devices(), '')
    return packets, flows


def write_flows(path: Path, packets) -> None:
    columns = ['flow_key', 'client_ip', 'client_port', 'server_ip', 'server_port', 'device_id', 'pid',
               'process_name']
    with path.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.writer(fh)
        writer.writerow(columns + ['first_ts', 'last_ts', 'packets'])
        if packets.empty:
            return
        have = [c for c in columns if c in packets]
        for _, group in packets.groupby(['flow_key'] + [c for c in ('device_id', 'pid') if c in packets]):
            first = group.iloc[0]
            writer.writerow([first[c] if c in have else '' for c in columns]
                            + [group['ts'].min(), group['ts'].max(), len(group)])


def upload_flows(packets, runs: list[dict], peer: str) -> dict:
    """Count upload connections from the peer. B and L3 both use this port."""
    result = {'upload_flows': 0, 'upload_flows_with_program': 0, 'b_upload_flows_attributed': 0}
    if packets.empty:
        return result
    upload = packets[(packets['client_ip'] == peer) & (packets['server_port'] == 18080)]
    named = upload[~upload['process_name'].fillna('').str.strip().str.lower().isin(NO_PROGRAM_NAMES)]
    result['upload_flows'] = int(upload['flow_key'].nunique())
    result['upload_flows_with_program'] = int(named['flow_key'].nunique())
    flows = set()
    for run in runs:
        if run['role'] == 'B':
            matched = named[(named['pid'] == run['pid']) & (named['device_id'] == run['device_id'])
                            & named['ts'].between(run['start'], run['end'])]
            flows.update(matched['flow_key'])
    result['b_upload_flows_attributed'] = len(flows)
    return result


def configure_default(settings) -> None:
    """Today's attribution and scoring: no change."""


# PLUG-IN POINT for a second way of scoring or attributing the same recording.
# Add one entry, e.g. REBUILD_VARIANTS['old-rule'] = configure_old_rule, where the
# function changes `settings` before the Detector runs. Each entry writes its own
# sessions-<name>.sqlite and attributed-flows-<name>.csv; variants.json lists all.
REBUILD_VARIANTS = {'default': configure_default}


def build_variant(name: str, configure, run: Path, live_path: Path, sanitized: Path, model: Path,
                  gateway: str, peer: str) -> dict:
    from anchorgate.config import Settings
    from anchorgate.detect import Detector
    from anchorgate.store import Store

    suffix = '' if name == 'default' else f'-{name}'
    output = run / f'sessions{suffix}.sqlite'
    pending = run / f'sessions{suffix}-building.sqlite'
    pending.unlink(missing_ok=True)
    with closing(live_database(live_path)) as live:
        store = Store(pending)
        with closing(store.conn) as db:
            for table in DEVICE_TABLES:
                copy_table(live, db, table)
            db.commit()
            settings = Settings()
            settings.session_key = 'process'
            settings.ai_endpoints = [f'{gateway}:11434']
            configure(settings)
            if any(sanitized.glob('*.pcap')):
                detector = Detector(model, store, settings, str(run / 'proclog'), demo_mode=True)
                configure(detector.settings)
                detector.process_new(sanitized)
            integrity(db, pending)
            summary = session_counts(db)
            devices = [device for device in store.devices() if device['ip'] == peer]
            ids = {device['device_id'] for device in devices}
            runs = [row for row in store.device_runs() if row['device_id'] in ids]
            packets, _ = attributed_packets(sanitized, settings, store, run / 'proclog')
            write_flows(run / f'attributed-flows{suffix}.csv', packets)
            last_seen = max((device['last_seen'] for device in devices), default=None)
            summary.update(database=str(output), by_role=role_counts(db, runs),
                           run_ids=sorted(row['run_id'] for row in runs),
                           peer_last_seen=timestamp(last_seen) if last_seen is not None else None,
                           **upload_flows(packets, runs, peer))
    os.replace(pending, output)
    return summary


def rebuild(run: Path, live_path: Path, sanitized: Path, model: Path, gateway: str, peer: str,
            variants: dict | None = None) -> dict:
    """Build every variant from one recording and write one summary of them."""
    results = {name: build_variant(name, configure, run, live_path, sanitized, model, gateway, peer)
               for name, configure in (variants or REBUILD_VARIANTS).items()}
    write_json(run / 'variants.json', results)
    return dict(next(iter(results.values())), variants=list(results), final_db='PASS')
