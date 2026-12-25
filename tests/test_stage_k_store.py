"""Set ANCHORGATE_SOAK_SECONDS=180 for the longer dashboard soak."""

from __future__ import annotations

import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import Mock

from fastapi.testclient import TestClient

from anchorgate import api
from anchorgate.store import Store


def add_record(store, i):
    rec = dict(session_id=str(i), client_ip='127.0.0.1', device_id='demo', pid=12,
               window_start=i, window_end=i+60, decision='A', top_label='A',
               probabilities={'A': 1}, prediction_set=['A'], outlier_score=0,
               model_version='test', process_name='unknown')
    store.upsert_session(rec)
    store.add_alert(rec, 'high', 'test')
    store.mark_processed(str(i), 1)
    assert store.is_processed(str(i))


def test_parallel_dashboard(tmp_path, monkeypatch):
    # Use the watcher's actual Store, including its writer connection.
    stores = []

    def open_store(*args, **kwargs):
        stores.append(Store(*args, **kwargs))
        return stores[-1]

    monkeypatch.setattr(api, 'Store', open_store)
    app = api.create_app(str(tmp_path/'live.db'), None, str(tmp_path), watch=False,
                         runs_log=str(tmp_path/'runs.jsonl'))
    store = stores[0]
    add_record(store, 0)
    seconds = float(os.getenv('ANCHORGATE_SOAK_SECONDS', '2'))
    readers = 6
    start = Barrier(readers + 1, timeout=15)

    def write():
        start.wait()
        end = time.monotonic() + seconds
        n = 0
        while time.monotonic() < end:
            add_record(store, 1 + n % 100)
            n += 1
            time.sleep(.02)
        return n

    def read(offset):
        routes = ['devices', 'sessions', 'alerts', 'status', 'metrics',
                  'alerts/1', 'alerts/export.jsonl', 'status']
        with TestClient(app) as client:
            start.wait()
            end = time.monotonic() + seconds
            n = 0
            while time.monotonic() < end:
                route = routes[(offset+n) % len(routes)]
                response = client.get('/api/v1/' + route)
                assert response.status_code == 200, response.text
                if route == 'status':
                    counts = response.json()
                    assert 1 <= counts['pcaps_processed'] <= counts['alerts_total'] <= counts['sessions_total']
                elif route == 'sessions':
                    assert response.json()[0]['process_name'] == 'unknown'
                elif route == 'metrics':
                    assert response.json()['decisions']['A'] >= 1
                else:
                    assert response.text.strip() if route.endswith('.jsonl') else response.json()
                n += 1
            return n

    try:
        with ThreadPoolExecutor(max_workers=readers+1) as pool:
            writer = pool.submit(write)
            requests = list(pool.map(read, range(readers)))
            batches = writer.result()
        print(f'{seconds:g}s, {readers} clients, {sum(requests)} requests, {batches} write batches')
        assert min(requests) >= 8 and batches > 0
    finally:
        store.conn.close()


def test_counts_missing_row_and_recovery(tmp_path, monkeypatch, capsys):
    store = Store(tmp_path/'counts.db')
    app_store = lambda *args, **kwargs: store
    monkeypatch.setattr(api, 'Store', app_store)
    app = api.create_app(str(tmp_path/'counts.db'), None, str(tmp_path), watch=False)
    missing = Mock()
    missing.execute.return_value.fetchone.return_value = None
    with TestClient(app) as client:
        with monkeypatch.context() as patch:
            patch.setattr(store, 'conn', missing)
            assert client.get('/api/v1/status').status_code == 503
        add_record(store, 1)
        assert client.get('/api/v1/status').json()['alerts_total'] == 1
        with monkeypatch.context() as patch:
            patch.setattr(store, 'conn', missing)
            assert client.get('/api/v1/status').json()['alerts_total'] == 1
            missing.execute.side_effect = sqlite3.OperationalError("busy")
            assert store.counts()['sessions_total'] == 1
        add_record(store, 2)
        assert client.get('/api/v1/status').json()['alerts_total'] == 2
    assert capsys.readouterr().out.count('[store] counts failed') == 3
    store.conn.close()


def test_wal_is_live_only_and_replay_creates_no_sidecars(tmp_path, monkeypatch):
    db = tmp_path/'snapshot.sqlite'
    store = Store(db)
    assert store.conn.execute('PRAGMA journal_mode').fetchone()[0] == 'delete'
    add_record(store, 0)
    store.conn.close()
    connections = []
    connect = sqlite3.connect

    def track(*args, **kwargs):
        connections.append(connect(*args, **kwargs))
        return connections[-1]

    monkeypatch.setattr(sqlite3, 'connect', track)
    api.create_app(str(db), None, str(tmp_path), watch=False)
    assert connections[-1].execute('PRAGMA journal_mode').fetchone()[0] == 'wal'
    connections[-1].close()
    before = db.read_bytes()
    with TestClient(api.create_app(str(db), None, str(tmp_path), replay=True)) as client:
        assert client.get('/api/v1/status').json()['sessions_total'] == 1
        assert list(tmp_path.iterdir()) == [db]
        assert db.read_bytes() == before
    connections[-1].close()


def test_alerts_reads_run_log_once(tmp_path, monkeypatch):
    db = tmp_path/'alerts.db'
    store = Store(db)
    for i in range(5):
        add_record(store, i)
    store.conn.close()
    log = tmp_path/'runs.jsonl'
    log.write_text('{"type":"redteam","run_id":"one","start":0,"end":10}\n')
    app = api.create_app(str(db), None, str(tmp_path), watch=False, runs_log=str(log))
    calls = []
    path_open = type(log).open

    def track(path, *args, **kwargs):
        if path == log:
            calls.append(path)
        return path_open(path, *args, **kwargs)

    monkeypatch.setattr(type(log), 'open', track)
    with TestClient(app) as client:
        alerts = client.get('/api/v1/alerts').json()
        assert len(alerts) == 5 and all(a['expected'] for a in alerts)
        assert calls == [log]
