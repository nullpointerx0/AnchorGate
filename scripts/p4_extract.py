"""Rebuild each P4 collection separately; never merge packets across runs.

Run from the repository root with the project venv: python scripts/p4_extract.py
Outputs are written only under ignored data/p4-inputs/.
"""
from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
from types import SimpleNamespace

from anchorgate.cli import cmd_extract, cmd_label
from anchorgate.collections import reject_training_paths

RUNS = ('20261206-172531', '20261206-215124', '20261208-075314')


def main():
    os.environ['ANCHORGATE_SESSION_KEY'] = 'process'
    # These recordings and the pool built from them use the join of commit 5b45eed.
    os.environ['ANCHORGATE_ATTRIBUTION'] = 'legacy'
    for run in RUNS:
        reject_training_paths(Path('data/collection') / run, 'data/pcap', 'data/proclog',
                              'data/anchors', 'data/runs.jsonl')
        summary = json.loads((Path('data/collection')/run/'summary.json').read_text(encoding='utf-8-sig'))
        start = dt.datetime.fromisoformat(summary['started'].replace('Z','+00:00')).timestamp() - 10
        end = dt.datetime.fromisoformat(summary['ended'].replace('Z','+00:00')).timestamp()
        paths = [p for p in Path('data/pcap').glob('*.pcap')
                 if start <= dt.datetime.strptime(p.stem.rsplit('_',1)[-1], '%Y%m%d%H%M%S').timestamp() <= end]
        if not paths:
            raise ValueError(f'no pcap files for {run}')
        reject_training_paths(*paths)
        out = Path('data/p4-inputs') / run
        out.mkdir(parents=True, exist_ok=True)
        cmd_extract(SimpleNamespace(pcap=[str(p) for p in paths], pcap_dir=None, window=None,
                                    proclog='data/proclog', out=str(out/'sessions.csv'), flows_out=str(out/'flows.csv')))
        cmd_label(SimpleNamespace(sessions=str(out/'sessions.csv'), anchors='data/anchors',
                                  proclog='data/proclog', flows=str(out/'flows.csv'),
                                  flows_out=str(out/'labeled-flows.csv'), source='laptop-pv',
                                  out=str(out/'labeled.csv'), runs_log='data/runs.jsonl'))


if __name__ == '__main__':
    main()
