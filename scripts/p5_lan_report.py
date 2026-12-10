"""Summarize device decisions and, when supplied, its local anchor labels."""
from __future__ import annotations
import argparse
import json
import socket
from collections import Counter, defaultdict
from pathlib import Path
from anchorgate.store import Store


def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--db',required=True); parser.add_argument('--device',required=True)
    parser.add_argument('--anchors',help='optional directory containing copied device anchor JSONL files')
    args=parser.parse_args(); store=Store(args.db, readonly=True)
    devices=[d for d in store.devices() if d['device_id']==args.device]
    if not devices and args.device == socket.gethostname():
        devices = [{'clock_offset': 0.0}]
    if not devices: raise SystemExit('device is not registered')
    offset=float(devices[0]['clock_offset']); anchors=[]
    if args.anchors:
        for path in Path(args.anchors).glob('*.jsonl'):
            for line in path.read_text(encoding='utf-8').splitlines():
                row=json.loads(line)
                if row.get('device_id')==args.device:
                    anchors.append(row)
    print(f'device={args.device} anchor_offset_seconds={offset:.6f} (latest estimate; approximate for older anchors)')
    summary=Counter(); rows=[]
    for row in store.sessions(limit=100000):
        if row.get('device_id')!=args.device: continue
        matched=[a for a in anchors if int(a.get('pid') or 0)==row['pid'] and
                 float(a['ts_start'])+offset <= row['window_end'] and float(a['ts_end'])+offset >= row['window_start']]
        labels={(a.get('label',''),a.get('subtype','')) for a in matched}
        label,subtype=next(iter(labels)) if len(labels)==1 else ('','')
        summary[(row['pid'],row['process_name'],label or 'unlabeled',subtype,row['decision'])]+=1
        rows.append((row['window_start'],row['pid'],row['process_name'],label or 'unlabeled',subtype,row['decision']))
    print('sessions: window_start pid program anchor_label subtype verdict')
    for row in sorted(rows): print(*row)
    print('summary: pid program anchor_label subtype verdict count')
    for key,n in sorted(summary.items()): print(*key,n)
    print(f'total_sessions={len(rows)} matching_anchors={len(anchors)}')

if __name__=='__main__':main()
