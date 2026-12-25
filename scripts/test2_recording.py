"""Check a closed Test 2 recording and build its results under both attributions.

Nothing here changes the raw material. The original pcaps, process log, device
records and live database stay in the run directory, so a result can be rebuilt.
"""
from __future__ import annotations

from contextlib import closing
import csv
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import sys

from test2_common import atomic_write, timestamp, write_json


NO_PROGRAM_NAMES = ('', 'unknown', 'unattributed')
NO_PROGRAM = "LOWER(TRIM(COALESCE(process_name, ''))) IN ('', 'unknown', 'unattributed')"
# Record header plus the 40-byte snap length. A larger unreadable tail is corruption.
MAX_PARTIAL_RECORD = 16 + 40
# Test 2 records "both", and is always scored under each of these.
ATTRIBUTIONS = ('legacy', 'lifetime')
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


def attributed_packets(packets, proclog: Path, records: list[dict], devices: list[dict], attribution: str):
    """Give each packet its program as the Detector does under one attribution."""
    import pandas as pd
    from anchorgate.features.flows import build_flows
    from anchorgate.host import attribute_device_packets, attribute_flows, load_proclog

    if packets.empty:
        return packets
    flows = attribute_flows(build_flows(packets), pd.DataFrame(), load_proclog(proclog), attribution)
    owned = packets.merge(flows[['flow_key', 'pid', 'process_name']], on='flow_key', validate='many_to_one')
    return attribute_device_packets(owned, records, devices, socket.gethostname(), attribution)


def write_flows(path: Path, packets) -> None:
    columns = ['flow_key', 'client_ip', 'client_port', 'server_ip', 'server_port', 'device_id', 'pid',
               'process_name']
    with path.open('w', encoding='utf-8', newline='') as fh:
        writer = csv.writer(fh)
        writer.writerow(columns + ['first_ts', 'last_ts', 'packets', 'source'])
        if packets.empty:
            return
        have = [c for c in columns if c in packets]
        for _, group in packets.groupby(['flow_key'] + [c for c in ('device_id', 'pid') if c in packets]):
            first = group.iloc[0]
            writer.writerow([first[c] if c in have else '' for c in columns]
                            + [group['ts'].min(), group['ts'].max(), len(group), 'test2-netbird'])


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


def mark_source(path: Path) -> None:
    """Tag a CSV as Test 2 material, so that a copy moved elsewhere is still refused by training."""
    with path.open(encoding='utf-8', newline='') as fh:
        rows = list(csv.reader(fh))
    if rows and 'source' not in rows[0]:
        with path.open('w', encoding='utf-8', newline='') as fh:
            csv.writer(fh).writerows([rows[0] + ['source']] + [row + ['test2-netbird'] for row in rows[1:]])


def sampler_records(proclog: Path, records: list[dict], packets) -> tuple[dict, list[str]]:
    """How many records each sampler made while the captures ran, and which made none.

    Few records in the laptop's process log are normal, since the traffic comes from
    the device. A sampler with none at all did not run, or did not see this night.
    """
    from anchorgate.host import has_stream, load_proclog
    from anchorgate.rebuild import RUNNING_MARGIN_S

    start, end = packets['ts'].min() - RUNNING_MARGIN_S, packets['ts'].max() + RUNNING_MARGIN_S

    def count(rows: list[dict], attribution: str) -> int:
        return sum(has_stream([row], attribution) for row in rows
                   if row.get('ts', 0) <= end and (row.get('seen_until') or row.get('ts', 0)) >= start)

    sources = {'laptop process log': load_proclog(proclog), 'nebula device records': records}
    counts = {name: {a: count(rows, a) for a in ATTRIBUTIONS} for name, rows in sources.items()}
    missing = [f'no {attribution} records in the {name}' for name, found in counts.items()
               for attribution, number in found.items() if not number]
    return counts, missing


def rebuild(run: Path, live_path: Path, sanitized: Path, model: Path, gateway: str, peer: str) -> dict:
    """Score one "both" recording under legacy and lifetime, and summarise each.

    anchorgate.rebuild does the scoring and writes <run>/rebuild/; this adds the
    counts STATUS.md shows and one flow table per attribution.
    """
    from anchorgate.config import Settings
    from anchorgate.features.flows import load_pcaps
    from anchorgate.rebuild import rebuild_both_attributions
    from anchorgate.store import Store

    with closing(live_database(live_path)):
        pass
    source = Store(live_path, readonly=True)
    try:
        devices, records, runs = source.devices(), source.device_records(), source.device_runs()
    finally:
        source.conn.close()
    peers = [device for device in devices if device['ip'] == peer]
    ids = {device['device_id'] for device in peers}
    runs = [row for row in runs if row['device_id'] in ids]
    last_seen = max((device['last_seen'] for device in peers), default=None)

    settings = Settings()
    settings.ai_endpoints = [f'{gateway}:11434']
    paths = sorted(sanitized.glob('*.pcap'))
    packets = load_pcaps(paths, settings.tls_ports)
    out = run / 'rebuild'
    report = {'run_ids': sorted(row['run_id'] for row in runs), 'rebuild_directory': str(out),
              'peer_last_seen': timestamp(last_seen) if last_seen is not None else None,
              'records': {}, 'missing_streams': [], 'attributions': {}}
    if packets.empty:
        out.mkdir(exist_ok=True)
    else:
        rebuild_both_attributions(model, out, proclog=run / 'proclog', recording=live_path, pcaps=paths,
                                  settings=settings, attributions=ATTRIBUTIONS, allow_missing_streams=True)
        report['records'], report['missing_streams'] = sampler_records(
            run / 'proclog', [r for r in records if r['device_id'] in ids], packets)
        mark_source(out / 'comparison.csv')

    for attribution in ATTRIBUTIONS:
        owned = attributed_packets(packets, run / 'proclog', records, devices, attribution)
        write_flows(out / f'attributed-flows-{attribution}.csv', owned)
        summary = {'sessions': 0, 'without_program': 0, 'by_device': {}, 'by_process': {}, 'by_verdict': {},
                   'by_role': {}, **upload_flows(owned, runs, peer)}
        if not packets.empty:
            database = out / f'{attribution}.sqlite'
            with closing(sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True)) as db:
                integrity(db, database)
                summary.update(session_counts(db), by_role=role_counts(db, runs), database=str(database))
            mark_source(out / f'{attribution}.csv')
        report['attributions'][attribution] = summary
    write_json(out / 'variants.json', report['attributions'])
    return dict(report, final_db='PASS')
