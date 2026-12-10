"""Recover raw capture rotations after the capture supervisor disappears."""
from __future__ import annotations
import argparse
import json
import time
from pathlib import Path
import psutil
from anchorgate.winpcap import sanitize_directory


def same_process(pid: int, started: float):
    try:
        process=psutil.Process(pid)
        return process if process.is_running() and abs(process.create_time()-started)<2 else None
    except psutil.NoSuchProcess:
        return None
    except psutil.AccessDenied as exc:
        raise RuntimeError(f'cannot verify process {pid}; raw files left untouched') from exc


def recover(state: dict) -> int:
    """Stop only recorded children; refuse to sanitize another active capture."""
    processes=[]
    for item in state['children']:
        parent=same_process(item['pid'],item['started'])
        if parent:
            try: processes.extend(parent.children(recursive=True))
            except psutil.NoSuchProcess: continue
            processes.append(parent)
    for process in processes:
        try: process.terminate()
        except (psutil.NoSuchProcess,psutil.AccessDenied): pass
    _,alive=psutil.wait_procs(processes,timeout=10)
    if alive: raise RuntimeError('capture children did not exit; raw files left untouched')
    for process in psutil.process_iter(['name']):
        if str(process.info.get('name') or '').casefold() in ('dumpcap','dumpcap.exe'):
            raise RuntimeError('another dumpcap is active; raw files left untouched')
    return sanitize_directory(Path(state['raw']),Path(state['out']),include_newest=True)


def watch(state_path: Path) -> None:
    state=json.loads(state_path.read_text(encoding='utf-8-sig'))
    while not Path(state['done']).exists():
        if same_process(state['parent']['pid'],state['parent']['started']) is None:
            try: print(f"[raw-recovery] sanitized={recover(state)}",flush=True)
            except Exception as exc: print(f'[raw-recovery] FAIL {exc}',flush=True)
            return
        time.sleep(1)


def main() -> None:
    parser=argparse.ArgumentParser(); parser.add_argument('--state',required=True)
    args=parser.parse_args(); watch(Path(args.state))

if __name__=='__main__': main()
