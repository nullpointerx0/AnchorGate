"""Verify a closed Test 2 recording and build the finalized sessions DB."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import os
import sqlite3
import subprocess
import sys

from test2_common import atomic_write, timestamp


NO_PROGRAM = "LOWER(TRIM(COALESCE(process_name, ''))) IN ('', 'unknown', 'unattributed')"


def verify_capture(directory: Path, log: Path, env: dict) -> dict:
    from anchorgate.winpcap import verify_details

    result = subprocess.run([sys.executable, '-m', 'anchorgate.cli', 'verify-no-payload',
                            '--pcap-dir', str(directory)], capture_output=True, text=True,
                            env=env, timeout=300)
    atomic_write(log, result.stdout + result.stderr)
    counts = verify_details(directory)
    frames = counts['loopback_frames'] + counts['network_frames']
    expected = 1 if counts['failures'] or not frames else 0
    if result.returncode != expected or not result.stdout.startswith('PASS ' if not expected else 'FAIL '):
        raise RuntimeError(f'verify-no-payload did not complete as expected. See {log}.')
    return {**counts, 'frames': frames, 'result': 'FAIL' if counts['failures'] else
            'PASS' if frames else 'NO FRAMES'}


def sanitize_capture(source: Path, target: Path) -> None:
    from anchorgate.winpcap import is_netbird_capture, sanitize_file

    target.mkdir()
    for pcap in sorted(source.glob('*.pcap')):
        if not is_netbird_capture(pcap):
            raise ValueError(f'Unexpected pcap filename in the Test 2 run: {pcap.name}')
        sanitize_file(pcap, target / pcap.name, remove_source=False)


def integrity(db: sqlite3.Connection, path: Path) -> None:
    result = db.execute('PRAGMA integrity_check').fetchall()
    if [tuple(row) for row in result] != [('ok',)]:
        raise RuntimeError(f'SQLite integrity check failed for {path}: {result[:5]}')


def live_database(path: Path) -> sqlite3.Connection:
    if not path.is_file():
        raise FileNotFoundError(f'Live sessions database is missing: {path}')
    if any(Path(f'{path}{suffix}').exists() for suffix in ('-wal', '-shm', '-journal')):
        raise RuntimeError(f'Live database still has SQLite sidecars: {path}. Keep them together.')
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    try:
        integrity(db, path)
    except (RuntimeError, sqlite3.Error):
        db.close()
        raise
    return db


def session_counts(db: sqlite3.Connection) -> dict:
    grouped = {}
    for key, column in [('device', 'device_id'), ('process', 'process_name'), ('verdict', 'decision')]:
        grouped[f'by_{key}'] = dict(db.execute(f'''SELECT COALESCE(NULLIF(TRIM({column}), ''), '(missing)') AS label,
                                                COUNT(*) FROM sessions GROUP BY label ORDER BY label'''))
    return {**grouped, 'sessions': db.execute('SELECT COUNT(*) FROM sessions').fetchone()[0],
            'without_program': db.execute(f'SELECT COUNT(*) FROM sessions WHERE {NO_PROGRAM}').fetchone()[0]}


def b_upload_count(sanitized: Path, settings, store, peer: str) -> int:
    from anchorgate.features.flows import load_pcaps
    from anchorgate.host import attribute_device_packets

    devices = store.devices()
    ids = {device['device_id'] for device in devices if device['ip'] == peer}
    runs = [row for row in store.device_runs() if row['role'] == 'B' and row['device_id'] in ids]
    if not runs:
        return 0
    packets = load_pcaps(sorted(sanitized.glob('*.pcap')), settings.tls_ports)
    if packets.empty:
        return 0
    upload = packets[(packets['client_ip'] == peer) & (packets['server_port'] == 18080)].assign(
        pid=0, process_name='unknown')
    attributed = attribute_device_packets(upload, store.device_records(), devices, '')
    flows = set()
    for run in runs:
        matched = attributed[(attributed['pid'] == run['pid']) & (attributed['device_id'] == run['device_id'])
                             & attributed['ts'].between(run['start'], run['end'])
                             & ~attributed['process_name'].fillna('').str.strip().str.lower().isin(
                                 {'', 'unknown', 'unattributed'})]
        flows.update((key, run['run_id']) for key in matched['flow_key'])
    return len(flows)


def rebuild(run: Path, live_path: Path, sanitized: Path, model: Path, gateway: str, peer: str) -> dict:
    from anchorgate.config import Settings
    from anchorgate.detect import Detector
    from anchorgate.store import Store

    output = run / 'sessions.sqlite'
    pending = run / 'sessions-building.sqlite'
    with closing(live_database(live_path)) as live:
        live_count = live.execute('SELECT COUNT(*) FROM sessions').fetchone()[0]
        store = Store(pending)
        with closing(store.conn) as db:
            for table, placeholders in [('devices', '?,?,?,?,?'), ('device_connections', '?,?,?,?,?,?,?,?'),
                                        ('device_runs', '?,?,?,?,?,?')]:
                db.executemany(f'INSERT INTO {table} VALUES ({placeholders})', live.execute(f'SELECT * FROM {table}'))
            db.commit()
            settings = Settings()
            settings.session_key = 'process'
            settings.ai_endpoints = [f'{gateway}:11434']
            if any(sanitized.glob('*.pcap')):
                detector = Detector(model, store, settings, str(run / 'proclog'), demo_mode=True)
                detector.process_new(sanitized)
            integrity(db, pending)
            summary = session_counts(db)
            devices = [device for device in store.devices() if device['ip'] == peer]
            last_seen = max((device['last_seen'] for device in devices), default=None)
            summary.update(live_db='PASS', live_sessions=live_count, final_db='PASS', database=str(output),
                           peer_last_seen=timestamp(last_seen) if last_seen is not None else None,
                           b_upload_flows_attributed=b_upload_count(sanitized, settings, store, peer))
    os.replace(pending, output)
    return summary
