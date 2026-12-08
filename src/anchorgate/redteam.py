"""Budgeted randomized harmless lab runs."""
from __future__ import annotations
import json
import math
import os
import random
import subprocess
import sys
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone


def draw_parameters(role: str, rng=random) -> dict:
    if role == 'L':
        subtype = rng.choice(['L1', 'L2', 'L3'])
        interval_s = rng.uniform(20, 60) if subtype == 'L2' else rng.uniform(120, 600)
        return dict(subtype=subtype, interval_s=interval_s, jitter=rng.uniform(0, .3), prompt_size=rng.randint(1024, 4096), turns=rng.randint(3, 6), upload_size=rng.randint(50000, 2000000))
    if role == 'A':
        return dict(poll_s=math.exp(rng.uniform(math.log(10), math.log(300))), jitter=rng.uniform(0, .7), result_probability=rng.uniform(.1, .5), result_size=rng.randint(100, 3000))
    if role == 'B':
        return dict(cycle_s=rng.uniform(30, 300), prompt_size=rng.randint(500, 3000), upload_size=rng.randint(5000, 200000), streaming=rng.choice([True, False]))
    return dict(gap=rng.uniform(.5, 5), jitter=rng.uniform(0, .5), calls=rng.randint(2, 8), chunk_size=rng.randint(100, 1000))


def plan_durations(minutes: float, rng=random) -> list[int]:
    if not 3 <= minutes <= 60:
        raise ValueError('minutes per hour must be between 3 and 60')
    remaining = int(minutes * 60)
    result = []
    minimum_runs = 3 if remaining >= 540 else 1
    while remaining >= 180:
        reserve = 180 * max(0, minimum_runs - len(result) - 1)
        duration = rng.randint(180, min(600, remaining - reserve))
        result.append(duration)
        remaining -= duration
    return result



def parse_role_weights(value: str) -> dict[str, float]:
    """Parse explicit nonnegative A/B/C relative weights."""
    weights = {}
    try:
        for part in value.split(','):
            name, number = part.split('=', 1)
            name = name.strip().upper()
            if name not in ('A', 'B', 'C', 'L') or name in weights:
                raise ValueError('invalid or duplicate role')
            weights[name] = float(number)
    except (ValueError, TypeError) as exc:
        raise ValueError('role weights must be A=<n>,B=<n>,C=<n>') from exc
    if set(weights) not in ({'A', 'B', 'C'}, {'A', 'B', 'C', 'L'}, {'L'}) or any(not math.isfinite(v) or v < 0 for v in weights.values()) or not math.isfinite(sum(weights.values())) or sum(weights.values()) <= 0:
        raise ValueError('role weights must contain nonnegative A, B, C with a positive sum')
    return weights


def select_role(weights: dict[str, float] | None, role_cycle: list[str], rng=random) -> str:
    """Use weighted sampling, or a shuffled round-robin when no weights are supplied."""
    if weights is not None:
        return rng.choices(list(weights), weights=list(weights.values()), k=1)[0]
    if not role_cycle:
        role_cycle.extend(['A', 'B', 'C'])
        rng.shuffle(role_cycle)
    return role_cycle.pop()


def finish_run(path: Path, entry: dict, exit_code: int, end: float) -> None:
    """Write the final scheduler record with the child's reported identity."""
    final = dict(entry, end=end, exit_code=exit_code)
    if path.exists():
        with path.open(encoding='utf-8') as fh:
            for line in fh:
                try:
                    identity = json.loads(line)
                except ValueError:
                    continue
                if identity.get('type') == 'redteam_identity' and identity.get('run_id') == final['run_id'] and identity.get('role') == final['role']:
                    final.update({key: identity.get(key) for key in ('effective_pid', 'executable', 'command_line')})
    with path.open('a', encoding='utf-8') as fh:
        fh.write(json.dumps(final) + '\n')

def run(minutes: float, max_parallel: int, runs_log: str, stop_file: str | None = None, role_weights: str | None = None) -> None:
    if max_parallel < 1:
        raise ValueError('max-parallel must be positive')
    weights = parse_role_weights(role_weights) if role_weights else None
    path = Path(runs_log); path.parent.mkdir(parents=True, exist_ok=True)
    active = []; roles = []
    def stopped(): return bool(stop_file and Path(stop_file).exists())
    def finish(entry, proc):
        finish_run(path, entry, proc.returncode, time.time())
    try:
        while not stopped():
            start = time.monotonic(); durations = plan_durations(minutes)
            for duration in durations:
                if stopped(): break
                while len(active) >= max_parallel and not stopped():
                    for pair in active[:]:
                        if pair[1].poll() is not None: finish(*pair); active.remove(pair)
                    if len(active) >= max_parallel: time.sleep(1)
                if stopped(): break
                role = select_role(weights, roles)
                params = draw_parameters(role); model = random.choice(['qwen3:4b', 'qwen3:8b'] if role == 'L' else ['qwen2.5:3b', 'qwen3:4b']); run_id = uuid.uuid4().hex
                cmd = [sys.executable, '-m', 'anchorgate.cli', 'lab-client', '--role', role, '--run-seconds', str(duration), '--run-id', run_id, '--model', model]
                for key, value in params.items():
                    flag = '--' + key.replace('_', '-')
                    cmd.extend([flag if value else '--no-streaming'] if isinstance(value, bool) else [flag, str(value)])
                env = os.environ.copy(); env.setdefault('ANCHORGATE_ANCHOR_DIR', 'data/anchors'); env['ANCHORGATE_RUNS_LOG'] = str(path.resolve())
                proc = subprocess.Popen(cmd, env=env)
                entry = dict(type='redteam', run_id=run_id, role=role, pid=proc.pid, start=time.time(), planned_seconds=duration, model=model, params=params, role_weights=weights)
                with path.open('a', encoding='utf-8') as fh: fh.write(json.dumps(entry) + '\n')
                active.append((entry, proc))
                time.sleep(random.uniform(1, 5))
            while time.monotonic() - start < 3600 and not stopped():
                for pair in active[:]:
                    if pair[1].poll() is not None: finish(*pair); active.remove(pair)
                time.sleep(min(1, max(0, 3600 - (time.monotonic()-start))))
    except KeyboardInterrupt:
        pass
    finally:
        for entry, proc in active:
            if proc.poll() is None: proc.terminate()
            try: proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                print(f"[redteam] timestamp={datetime.now(timezone.utc).isoformat()} role={entry['role']} run_id={entry['run_id']} pid={proc.pid} shutdown timeout; killing child", flush=True)
                proc.kill(); proc.wait()
            finish(entry, proc)
