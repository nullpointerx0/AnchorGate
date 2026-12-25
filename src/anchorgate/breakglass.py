"""Build and independently verify an offline metadata-only demo package."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pandas as pd

from anchorgate.features.sessions import FEATURE_COLUMNS

CHECKSUM_FILE = 'checksums.json'
CONFIG_KEYS = ('ANCHORGATE_TLS_PORTS','ANCHORGATE_AI_DOMAINS','ANCHORGATE_AI_ENDPOINTS',
               'ANCHORGATE_WINDOW_S','ANCHORGATE_BURST_GAP_S','ANCHORGATE_BENIGN_PROCESSES','ANCHORGATE_ATTRIBUTION')


@contextmanager
def recorded_config(values: dict):
    previous={key:os.environ.get(key) for key in CONFIG_KEYS}
    # Packages made before the setting existed used the legacy join.
    values=dict(values, ANCHORGATE_ATTRIBUTION=values.get('ANCHORGATE_ATTRIBUTION') or 'legacy')
    try:
        for key in CONFIG_KEYS:
            if values.get(key) is None: os.environ.pop(key,None)
            else: os.environ[key]=values[key]
        yield
    finally:
        for key,value in previous.items():
            if value is None: os.environ.pop(key,None)
            else: os.environ[key]=value


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def file_checksums(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): sha256(p) for p in sorted(root.rglob('*'))
            if p.is_file() and p.relative_to(root).as_posix() != CHECKSUM_FILE}


def verify_checksums(root: Path) -> None:
    expected = json.loads((root / CHECKSUM_FILE).read_text(encoding='utf-8'))
    actual = file_checksums(root)
    if expected != actual:
        bad = sorted(k for k in expected.keys() | actual.keys() if expected.get(k) != actual.get(k))
        raise ValueError('checksum mismatch or unexpected/missing files: ' + ', '.join(bad))


def compare_features(expected: pd.DataFrame, actual: pd.DataFrame) -> None:
    columns = ['session_id'] + FEATURE_COLUMNS
    for frame in (expected, actual):
        missing = set(columns) - set(frame.columns)
        if missing or frame.session_id.duplicated().any():
            raise ValueError(f'missing columns or duplicate session IDs: {sorted(missing)}')
    left = expected[columns].sort_values('session_id').reset_index(drop=True)
    right = actual[columns].sort_values('session_id').reset_index(drop=True)
    try:
        pd.testing.assert_frame_equal(left, right, check_dtype=False, check_exact=False, rtol=1e-10, atol=1e-10)
    except AssertionError as exc:
        raise ValueError(f're-extracted features differ: {exc}') from exc


def extract(root: Path, output: Path) -> tuple[Path, Path]:
    from anchorgate.cli import cmd_extract
    output.mkdir(parents=True, exist_ok=True)
    old = os.environ.get('ANCHORGATE_SESSION_KEY'); os.environ['ANCHORGATE_SESSION_KEY'] = 'process'
    try:
        flows, sessions = output / 'flows.csv', output / 'sessions.csv'
        cmd_extract(SimpleNamespace(pcap=None, pcap_dir=str(root/'pcap'), window=None,
                                    proclog=str(root/'proclog'), out=str(sessions), flows_out=str(flows)))
        return sessions, flows
    finally:
        if old is None: os.environ.pop('ANCHORGATE_SESSION_KEY', None)
        else: os.environ['ANCHORGATE_SESSION_KEY'] = old


def verify_pcaps(root: Path) -> None:
    from anchorgate.cli import cmd_verify
    cmd_verify(SimpleNamespace(pcap_dir=str(root/'pcap')))


def finalize(root: Path, model_source: Path, require_demo: bool = False) -> None:
    from anchorgate.cli import cmd_label
    from anchorgate.config import Settings, join_mode
    from anchorgate.detect import Detector
    from anchorgate.models.baseline import load
    from anchorgate.store import Store
    if (root/CHECKSUM_FILE).exists(): raise ValueError('package already finalized')
    if any(p.is_file() for p in (root/'pcap'/'raw').glob('*')): raise ValueError('raw pcaps must not enter package')
    verify_pcaps(root)
    model = root/'model.joblib'; shutil.copy2(model_source, model)
    bundle=load(str(model)); settings=Settings(); settings.session_key='process'
    if float(settings.window_s) != float(bundle.get('window_s',settings.window_s)):
        raise ValueError('configured session window differs from the model')
    config={key:os.environ.get(key) for key in CONFIG_KEYS}
    config['ANCHORGATE_ATTRIBUTION']=join_mode(settings.attribution)
    session_path, flow_path = extract(root, root/'features')
    old=os.environ.get('ANCHORGATE_SESSION_KEY'); os.environ['ANCHORGATE_SESSION_KEY']='process'
    try:
        cmd_label(SimpleNamespace(sessions=str(session_path), anchors=str(root/'anchors'), proclog=str(root/'proclog'),
            flows=str(flow_path), flows_out=str(root/'features'/'labeled-flows.csv'), source='break-glass',
            out=str(root/'features'/'labels.csv'), runs_log=str(root/'runs.jsonl')))
    finally:
        if old is None: os.environ.pop('ANCHORGATE_SESSION_KEY',None)
        else: os.environ['ANCHORGATE_SESSION_KEY']=old
    frame=pd.read_csv(session_path,keep_default_na=False)
    if frame.empty: raise ValueError('recording has no sessions')
    if float(bundle.get('trained_at',float('inf'))) >= float(frame.window_start.min()):
        raise ValueError('model training time is not before the recording')
    db=Store(root/'sessions.sqlite')
    detector=Detector(model,db,settings,str(root/'proclog'))
    paths=sorted((root/'pcap').glob('*.pcap'))
    detector._process_files(paths,paths)
    db.conn.execute('UPDATE sessions SET device_id=? WHERE device_id IS NULL OR device_id=?',(socket.gethostname(),'')); db.conn.commit(); db.conn.close()
    labels=pd.read_csv(root/'features'/'labels.csv',keep_default_na=False)
    counts=labels.label.replace('','(unlabeled)').value_counts().to_dict()
    if require_demo:
        missing=[name for name in ('A','B','C','benign') if counts.get(name,0)==0]
        if not ((labels.label=='benign') & (labels.subtype=='L2')).any(): missing.append('L2')
        processes=labels.process_name.astype(str).str.casefold().str.removesuffix('.exe')
        if not ((processes=='opencode') & labels.endpoint_kind.isin(['local','mixed'])).any(): missing.append('local OpenCode session')
        flows=pd.read_csv(flow_path,keep_default_na=False)
        flows['owner']=flows.process_name.astype(str).str.casefold().str.removesuffix('.exe')
        def domains(owner): return [str(value).casefold().rstrip('.') for value in flows.loc[flows.owner==owner,'sni']]
        if not any(n=='chatgpt.com' or n.endswith('.chatgpt.com') or n=='openai.com' or n.endswith('.openai.com') for n in domains('codex')): missing.append('Codex flow with OpenAI SNI')
        if not any(n=='anthropic.com' or n.endswith('.anthropic.com') for n in domains('claude')): missing.append('Claude flow with Anthropic SNI')
        if missing: raise ValueError('recording incomplete; missing '+', '.join(missing))
    manifest={'created_at':time.time(),'start':float(frame.window_start.min()),'end':float(frame.window_end.max()),
              'label_counts':{name:int(counts.get(name,0)) for name in ('benign','A','B','C','(unlabeled)')},
              'model_sha256':sha256(model),'model_version':bundle.get('version'),'model_trained_at':bundle.get('trained_at'),
              'source':'recorded sanitized pcaps; process/anchor/run-window labels','config':config}
    (root/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
    (root/CHECKSUM_FILE).write_text(json.dumps(file_checksums(root),indent=2)+'\n',encoding='utf-8')
    print('manifest:',json.dumps(manifest,sort_keys=True))


def check_and_predict(root: Path, scratch: Path) -> None:
    from anchorgate.dashboard_data import explain
    from anchorgate.models.baseline import load, predict
    verify_checksums(root); print('PASS checksums',flush=True)
    verify_pcaps(root)
    sys.stdout.flush()
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    scratch.mkdir(parents=True,exist_ok=True)
    sessions=scratch/'sessions.csv'; flows=scratch/'flows.csv'
    with recorded_config(manifest.get('config',{})):
        env=os.environ.copy(); env['ANCHORGATE_SESSION_KEY']='process'
        subprocess.run([sys.executable,'-m','anchorgate.cli','extract','--pcap-dir',str(root/'pcap'),
                        '--proclog',str(root/'proclog'),'--out',str(sessions),'--flows-out',str(flows)],env=env,check=True)
    saved=pd.read_csv(root/'features'/'sessions.csv',keep_default_na=False)
    actual=pd.read_csv(sessions,keep_default_na=False)
    compare_features(saved,actual); print(f'PASS features: {len(actual)} sessions')
    labels=pd.read_csv(root/'features'/'labels.csv',keep_default_na=False).set_index('session_id')
    model=load(str(root/'model.joblib')); predicted=predict(model,actual)
    joined=actual.merge(predicted,on='session_id')
    print('time | device/program/pid | true label | tree prediction | decision | decision step | top reasons')
    correct=undecided=unknown=attack_benign=0
    for row in joined.to_dict('records'):
        actual_label=str(labels.loc[row['session_id'],'label']) if row['session_id'] in labels.index else ''
        decision=row['decision']; step=decision if decision in ('unknown','undecided') else 'tree'
        reasons='; '.join(x['text'] for x in explain(model,row,row['top_label'])) or 'unavailable'
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(row['window_start']))} | {socket.gethostname()}/{row.get('process_name','unknown')}/{row.get('pid',0)} | {actual_label or 'unlabeled'} | {row['top_label']} | {decision} | {step} | {reasons}")
        correct+=int(bool(actual_label) and decision==actual_label); undecided+=int(decision=='undecided'); unknown+=int(decision=='unknown')
        attack_benign+=int(actual_label in ('A','B','C') and decision=='benign')
    print(f'SUMMARY sessions={len(joined)} correct={correct} undecided={undecided} unknown={unknown} attacks_predicted_benign={attack_benign}')


def unpack(source: Path, destination: Path) -> None:
    """Extract a zip only under a newly created package directory."""
    destination.mkdir(parents=True, exist_ok=False)
    base=destination.resolve(); seen=set()
    with zipfile.ZipFile(source) as archive:
        for item in archive.infolist():
            name=item.filename.replace('\\','/')
            target=(base/name).resolve()
            if target == base or base not in target.parents or name in seen:
                raise ValueError('unsafe or duplicate archive member')
            seen.add(name)
            if item.is_dir(): target.mkdir(parents=True,exist_ok=True); continue
            target.parent.mkdir(parents=True,exist_ok=True)
            with archive.open(item) as src, target.open('xb') as dst: shutil.copyfileobj(src,dst)


def main() -> None:
    parser=argparse.ArgumentParser(); sub=parser.add_subparsers(dest='command',required=True)
    f=sub.add_parser('finalize'); f.add_argument('--root',required=True); f.add_argument('--model',required=True); f.add_argument('--zip',required=True); f.add_argument('--require-demo',action='store_true')
    c=sub.add_parser('check'); c.add_argument('--root',required=True); c.add_argument('--scratch',required=True)
    u=sub.add_parser('unpack'); u.add_argument('--zip',required=True); u.add_argument('--root',required=True)
    args=parser.parse_args(); root=Path(args.root).resolve()
    if args.command=='unpack':
        unpack(Path(args.zip),root)
        return
    if args.command=='finalize':
        zip_path=Path(args.zip)
        if zip_path.exists(): raise FileExistsError('zip already exists')
        finalize(root,Path(args.model),require_demo=args.require_demo); zip_path.parent.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(zip_path,'x',zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob('*')):
                if path.is_file(): archive.write(path,path.relative_to(root).as_posix())
        print(f'package={root} zip={zip_path} bytes={zip_path.stat().st_size}')
    else: check_and_predict(root,Path(args.scratch))

if __name__ == '__main__': main()
