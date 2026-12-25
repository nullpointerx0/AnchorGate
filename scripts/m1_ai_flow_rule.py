"""Stage M1: measure the AI-flow scoring rule on recorded data with the unchanged demo model.

Variants, all built from the recorded captures:
  R   recorded attribution, rule off (the behaviour of the recorded evaluation)
  R+  recorded attribution, rule on
  F   anchored uploads attributed (evaluation-only truth from anchors), rule off
  F+  the same, rule on

R must reproduce the stored features, or the script stops. Reads data/ only;
writes a packet cache under this worktree's data/ and results/m1/AI_FLOW_RULE.md.

    python scripts/m1_ai_flow_rule.py [--data-root DIR] [--jobs 3]
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import json
import socket
import sqlite3
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from dataclasses import replace
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / 'src'), str(REPO / 'scripts')]

import joblib  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

import anchorgate  # noqa: E402
import p6_capture_check as capture_check  # noqa: E402
from anchorgate.config import Settings, domain_is_ai  # noqa: E402
from anchorgate.dashboard_data import group_packets  # noqa: E402
from anchorgate.features.flows import build_flows, load_pcaps  # noqa: E402
from anchorgate.features.sessions import FEATURE_COLUMNS, _ai_mask, build_sessions  # noqa: E402
from anchorgate.models.baseline import predict  # noqa: E402
from p6_stage_l import load_hosted  # noqa: E402

DEFAULT_DATA = Path(r'C:\My_projects_1\AIML_Proj\data')
MODEL = 'models/stage-i-hosted-candidate.joblib'
COLLECTIONS = capture_check.COLLECTION_NAMES
VARIANTS = ['R', 'R+', 'F', 'F+']
VERDICTS = ['benign', 'A', 'B', 'C', 'undecided', 'unknown']
ATTACKS = ['A', 'B', 'C']
# The commit whose host.py attributed the 10 December recording.
OLD_HOST_COMMIT = '5b45eed'
STAGE_I_CLIENTS = {55712: 'Codex CLI', 33584: 'Codex app', 19264: 'Codex VS Code', 9980: 'Claude Code'}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f'[m1] stop: {message}')


def same_features(expected: pd.DataFrame, actual: pd.DataFrame, what: str) -> None:
    """Every expected session must be rebuilt with identical features."""
    merged = expected.merge(actual, on='session_id', how='left', suffixes=('', '_new'), indicator=True)
    require(bool((merged._merge == 'both').all()), f'{what}: sessions missing from the rebuild')
    for feature in FEATURE_COLUMNS:
        a, b = merged[feature].astype(float), merged[feature + '_new'].astype(float)
        bad = int((~np.isclose(a, b, rtol=1e-9, atol=1e-9)).sum())
        require(bad == 0, f'{what}: {feature} differs on {bad} sessions')


def anchored_uploads(data: Path) -> pd.DataFrame:
    rows = [json.loads(line) for path in (data / 'anchors').glob('*.jsonl')
            for line in path.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    frame = pd.DataFrame(rows)
    return frame[(frame.event == 'upload') & (frame.lport > 0)]


def attribute_uploads(flows: pd.DataFrame, uploads: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Give each anchored upload flow its true owner. Evaluation only: detection never reads anchors."""
    out = flows.copy()
    names = {int(pid): name for pid, name in zip(flows.pid, flows.process_name) if name != 'unknown'}
    stats = {'anchored_upload_flows': 0, 'were_unknown': 0, 'owner_names': {}}
    for i, flow in out.iterrows():
        match = uploads[(uploads.lport == flow.client_port) & (uploads.rport == flow.server_port)
                        & (uploads.ts_start - 2 <= flow.end_ts) & (uploads.ts_end + 2 >= flow.start_ts)]
        if match.pid.nunique() != 1:
            continue
        pid = int(match.pid.iloc[0])
        name = names.get(pid, 'python.exe')
        stats['anchored_upload_flows'] += 1
        stats['were_unknown'] += int(flow.process_name == 'unknown')
        stats['owner_names'][name] = stats['owner_names'].get(name, 0) + 1
        out.loc[i, ['pid', 'process_name']] = [pid, name]
    return out, stats


def with_owners(packets: pd.DataFrame, flows: pd.DataFrame) -> pd.DataFrame:
    merged = packets.merge(flows[['flow_key', 'pid', 'process_name']], on='flow_key', how='left',
                           validate='many_to_one')
    require(bool(merged.pid.notna().all()), 'a captured flow has no recorded owner row')
    return merged


def score(model: dict, sessions: pd.DataFrame) -> pd.DataFrame:
    return sessions.merge(predict(model, sessions), on='session_id', validate='one_to_one')


def score_variants(model: dict, packets: pd.DataFrame, full: pd.DataFrame, settings: Settings) -> dict:
    """packets carry recorded owners, full carries owners with anchored uploads attributed."""
    result = {}
    for name, frame in [('R', packets), ('F', full)]:
        ai = _ai_mask(frame, settings).to_numpy()
        result[name] = score(model, build_sessions(frame, settings))
        result[name + '+'] = score(model, build_sessions(frame[ai], settings))
    return result


def nameless_stats(packets: pd.DataFrame, settings: Settings, hosted_ids: set) -> dict:
    """What the rule leaves out of hosted sessions, split by whether the flow had a server name."""
    ai = _ai_mask(packets, settings)
    ai_server_ips = set(packets.loc[packets.sni.map(lambda s: domain_is_ai(s, settings.ai_domains)), 'server_ip'])
    groups = group_packets(packets.assign(is_ai=ai), settings.window_s)
    total = {k: 0 for k in ['sessions', 'sessions_with_other', 'sessions_with_nameless', 'bytes', 'other_bytes',
                            'nameless_bytes', 'nameless_on_ai_ip_bytes']}
    flows = {'other': set(), 'nameless': set(), 'nameless_on_ai_ip': set()}
    names: dict[str, int] = {}
    for session_id in hosted_ids:
        g = groups[session_id]
        other = g[~g.is_ai]
        nameless = other[other.sni == '']
        on_ai = nameless[nameless.server_ip.isin(ai_server_ips)]
        total['sessions'] += 1
        total['sessions_with_other'] += int(len(other) > 0)
        total['sessions_with_nameless'] += int(len(nameless) > 0)
        total['bytes'] += int(g['size'].sum())
        total['other_bytes'] += int(other['size'].sum())
        total['nameless_bytes'] += int(nameless['size'].sum())
        total['nameless_on_ai_ip_bytes'] += int(on_ai['size'].sum())
        flows['other'] |= set(other.flow_key)
        flows['nameless'] |= set(nameless.flow_key)
        flows['nameless_on_ai_ip'] |= set(on_ai.flow_key)
        for sni, size in other[other.sni != ''].groupby('sni')['size'].sum().items():
            names[sni] = names.get(sni, 0) + int(size)
    return {**total, **{f'{k}_flows': len(v) for k, v in flows.items()}, 'named_other_bytes_by_sni': names}


def run_collection(args: tuple) -> dict:
    name, data, cache = args
    model = joblib.load(data / MODEL)
    settings = capture_check.extraction_settings()
    pool = pd.read_csv(data / 'p4' / 'stage2-pool.csv', keep_default_na=False)
    rows = pool[pool.collection == name]
    if name == 'extra':
        rows = rows[rows.split == 'test']
        stored = pd.read_csv(data / 'review-resanitized-separated' / 'labeled.csv', keep_default_na=False)
        stored = stored[stored.session_id.isin(rows.session_id)]
        flow_file = data / 'review-resanitized-separated' / 'full-flows.csv'
    else:
        stored = pd.read_csv(data / 'p4-inputs' / name / 'labeled.csv', keep_default_na=False)
        flow_file = data / 'p4-inputs' / name / 'labeled-flows.csv'
    cached = cache / f'packets-{name}.pkl'
    if cached.exists():
        packets = pd.read_pickle(cached)
    else:
        packets = load_pcaps(capture_check.capture_paths(data, name, rows), settings.tls_ports)
        packets.to_pickle(cached)
    if name == 'extra':  # only the windows of its test sessions
        windows = set((rows.window_start // settings.window_s).astype(int))
        packets = packets[(packets.ts // settings.window_s).astype(int).isin(windows)]
    flows = pd.read_csv(flow_file, keep_default_na=False)
    if name == 'extra':
        flows = flows[flows.flow_key.isin(packets.flow_key)]
    full_flows, upload_stats = attribute_uploads(flows, anchored_uploads(data))
    recorded, full = with_owners(packets, flows), with_owners(packets, full_flows)
    variants = score_variants(model, recorded, full, settings)

    # R must be the stored evaluation, session for session.
    same_features(stored, variants['R'], name)
    if name != 'extra':
        require(set(stored.session_id) == set(variants['R'].session_id), f'{name}: rebuilt session set differs')
    same_features(rows, variants['R'], f'{name} pool')

    test = rows[(rows.split == 'test')]
    hosted = load_hosted(data) if name != 'extra' else pd.DataFrame(columns=['session_id', 'collection'])
    hosted = hosted[hosted.collection == name]
    cohorts = [pd.DataFrame({'session_id': test.session_id, 'cohort': 'test', 'group': test.label})]
    if len(hosted):
        cohorts.append(pd.DataFrame({'session_id': hosted.session_id, 'cohort': 'hosted', 'group': hosted.tool}))
    cohorts = pd.concat(cohorts, ignore_index=True).assign(collection=name)
    for reference in [test, hosted]:
        if len(reference):
            stored_verdict = predict(model, reference).set_index('session_id').decision
            rebuilt = variants['R'].set_index('session_id').decision.loc[stored_verdict.index]
            require(bool((stored_verdict == rebuilt).all()), f'{name}: R verdicts differ from the stored rows')

    unknown = flows[flows.process_name == 'unknown']
    ai_flows = _ai_mask(unknown.assign(sni=unknown.sni.astype(str)), settings) if len(unknown) else unknown
    info = {'name': name, 'packets': int(len(packets)), 'upload_stats': upload_stats,
            'unknown_owner_flows': {'ai': int(ai_flows.sum()) if len(unknown) else 0,
                                    'other': int((~ai_flows).sum()) if len(unknown) else 0, 'all_flows': int(len(flows))},
            'sessions_built': {k: int(len(v)) for k, v in variants.items()},
            'session_sets_equal': all(set(v.session_id) == set(variants['R'].session_id) for v in variants.values())}
    info['nameless'] = nameless_stats(recorded, settings, set(hosted.session_id)) if len(hosted) else None
    keep = ['session_id', 'decision', 'top_label', 'outlier_score'] + FEATURE_COLUMNS
    scored = {k: v[v.session_id.isin(cohorts.session_id)][keep] for k, v in variants.items()}
    print(f'[m1] {name}: R reproduces the stored features and verdicts', flush=True)
    return {'cohorts': cohorts, 'scored': scored, 'info': info}


def old_attribution(cache: Path):
    source = subprocess.run(['git', 'show', f'{OLD_HOST_COMMIT}:src/anchorgate/host.py'], cwd=REPO,
                            capture_output=True, check=True).stdout
    path = cache / f'host_{OLD_HOST_COMMIT}.py'
    path.write_bytes(source)
    spec = importlib.util.spec_from_file_location('m1_old_host', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_stage_i(data: Path, cache: Path) -> dict:
    """Rebuild the 10 December hosted recording whose earlier part trained the demo model."""
    model, base = joblib.load(data / MODEL), joblib.load(data / 'models' / 'p5-demo-lightgbm.joblib')
    settings = replace(capture_check.extraction_settings(), window_s=float(base['window_s']))
    database = data / 'demo-active' / 'demo-20261210-212403.sqlite'
    conn = sqlite3.connect(database.as_uri() + '?mode=ro&immutable=1', uri=True)
    recorded = pd.read_sql_query('select session_id,pid,window_start,window_end,outlier_score from sessions', conn)
    conn.close()
    paths = sorted(p for p in (data / 'pcap').glob('net_*_2026121021*.pcap')
                   if '202612102124' <= p.name.rsplit('_', 1)[-1][:12] <= '202612102154')
    require(len(paths) == 31, f'expected 31 captures for the 10 December recording, found {len(paths)}')
    packets = load_pcaps(paths, settings.tls_ports)
    old = old_attribution(cache)
    flows = old.attribute_flows(build_flows(packets), pd.DataFrame(), old.load_proclog(data / 'proclog'))
    owned = with_owners(packets, flows)
    owned = old.attribute_device_packets(owned, [], [], socket.gethostname())
    variants = score_variants(model, owned, owned, settings)

    eligible = recorded[recorded.pid.isin(STAGE_I_CLIENTS)].merge(
        variants['R'][['session_id'] + FEATURE_COLUMNS], on='session_id')
    exact = np.isclose(base['iforest'].score_samples(eligible[base['features']]), eligible.outlier_score,
                       rtol=0, atol=1e-10)
    eligible = eligible[exact].copy()
    start = dt.datetime.fromisoformat('2026-12-10T21:24:00+05:30').timestamp()
    stop = dt.datetime.fromisoformat('2026-12-10T21:54:00+05:30').timestamp()
    train_cut, cal_cut = start + (stop - start) * .60, start + (stop - start) * .75
    eligible['split'] = np.where(eligible.window_end <= train_cut, 'train', np.where(
        eligible.window_start >= cal_cut, 'test', np.where(
            (eligible.window_start >= train_cut) & (eligible.window_end <= cal_cut), 'calibration', 'boundary_excluded')))
    saved = json.loads((REPO / 'results' / 'stage-i' / 'metrics.json').read_text(encoding='utf-8'))
    counts = eligible.split.value_counts().to_dict()
    want = {k: sum(v.values()) for k, v in saved['split_counts'].items()}
    require(len(eligible) == saved['exact_eligible'] and counts == want,
            f'Stage I rebuild differs from results/stage-i/metrics.json: {counts}')
    tool = eligible.pid.map(STAGE_I_CLIENTS).map(lambda c: 'claude' if c.startswith('Claude') else 'codex')
    cohorts = pd.DataFrame({'session_id': eligible.session_id, 'cohort': 'stage-i ' + eligible.split,
                            'group': tool, 'collection': '10 Dec'})
    keep = ['session_id', 'decision', 'top_label', 'outlier_score'] + FEATURE_COLUMNS
    scored = {k: v[v.session_id.isin(cohorts.session_id)][keep] for k, v in variants.items()}
    info = {'name': 'stage-i recording', 'sessions_built': {k: int(len(v)) for k, v in variants.items()},
            'session_sets_equal': all(set(v.session_id) == set(variants['R'].session_id) for v in variants.values()),
            'nameless': nameless_stats(owned, settings, set(eligible.session_id))}
    print(f'[m1] stage-i recording: {len(eligible)} score-exact sessions, {counts}', flush=True)
    return {'cohorts': cohorts, 'scored': scored, 'info': info}


def table(header: list[str], rows: list[list]) -> str:
    lines = ['| ' + ' | '.join(header) + ' |', '| ' + ' | '.join('---' for _ in header) + ' |']
    return '\n'.join(lines + ['| ' + ' | '.join(str(v) for v in row) + ' |' for row in rows])


ROWS = [('test', g, f'{g} (test)') for g in ['benign', 'A', 'B', 'C', 'L1', 'L2', 'L3']] + \
       [('hosted', 'claude', 'hosted Claude (all)'), ('hosted', 'codex', 'hosted Codex (all)')] + \
       [(f'stage-i {s}', g, f'10 Dec {g}, {s}') for s in ['test', 'calibration', 'train', 'boundary_excluded']
        for g in ['claude', 'codex']]


def moves(a: pd.Series, b: pd.Series) -> str:
    changed = a != b
    if not changed.any():
        return 'none'
    counted = pd.DataFrame({'a': a[changed], 'b': b[changed]}).value_counts()
    return f'{int(changed.sum())}: ' + ', '.join(f'{x} to {y} x{n}' for (x, y), n in sorted(counted.items()))


INTRO = """# Stage M1: the AI-flow scoring rule, measured and dropped

The proposal: only flows to configured AI domains and AI IP:port endpoints enter the model's features.
The condition: keep it only if no group except B changes verdict in more than two sessions, against current demo
behaviour (R), and B is not worse (B called benign not up, B called B not down). Both R+ vs R and F+ vs R are tested.

**Outcome: the condition fails, so there is no filter in the product.** `scripts/m1_ai_flow_rule.py` applies the
rule itself, by filtering packets before the unchanged `build_sessions`. The path taken instead is the attribution
setting (`ANCHORGATE_ATTRIBUTION`, see `results/m1/RESULTS.md`).

Direction of the changes that failed the condition: of the 4 ordinary benign ones, 3 are better (unknown to
benign) and 1 is worse (undecided to B, a new false alarm); all 9 hosted Claude ones are worse (benign to undecided).

| variant | attribution | rule |
| --- | --- | --- |
| R | as recorded | off |
| R+ | as recorded | on |
| F | anchored uploads attributed (evaluation-only truth from anchors) | off |
| F+ | anchored uploads attributed | on |

Model: `stage-i-hosted-candidate.joblib`, unchanged. R reproduces the stored features of every session in the three
collections, the one `extra` test session and the stored verdicts, and the script stops if it does not.

## Reading the groups

- **What the model was trained on** (`scripts/stage_i_candidate.py`): local pool train rows, **every L1, L2 and L3
  row** (as benign) and 44 hosted sessions from the 10 December recording; calibration used local calibration rows
  and 9 hosted sessions of that recording. So the L1, L2 and L3 results are in-sample.
- **Held out:** the A, B, C and benign test rows, and the whole hosted cohort (6 to 8 December, `load_hosted`),
  none of which was used to fit or calibrate it. From the 10 December recording only the `test` split is held out.
- False alarm = a benign session (L1 to L3 and hosted included) called A, B or C.
- Under F, B gets much worse with no rule (27 to 15 called B, 2 to 11 called benign). That is what better
  attribution alone does to the demo model on these recordings, and why the live demo keeps the old attribution.

"""

OUTRO = """
## Limitations

- F only re-owns upload flows that have an anchor. For hosted and ordinary benign sessions F equals R by
  construction, so it does not show how M1's logger would change hosted traffic. The unknown-owner flows left are
  counted in the last table above.
- F is a what-if from anchors, not output of the M1 logger, which did not exist when these recordings were made.
- The model was not retrained. Feeding it different traffic than it was trained on is what both the rule and
  better attribution do; a retrain is the proper long-term fix and is not done here.
- The rule would also drop AI traffic that has no visible server name (a connection older than the capture, or
  ECH): see the server-name table. In hosted sessions every nameless flow left out went to a server IP that carried
  an AI domain name elsewhere. The AI domain list was not changed to improve the numbers; it has no `claude.ai`,
  the largest named destination the rule would leave out of hosted sessions.
- The 10 December recording is rebuilt with the `5b45eed` attribution code; only the 70 sessions whose isolation
  score matches the recorded one exactly are used.
- Verdict changes are counted per session; neighbouring windows of one run are correlated.

## Reproduce

Windows, from the worktree, with `PYTHONPATH` set to its `src` (reads `data/` of the main checkout, about five
minutes; `--report-only` re-renders from the saved results):

```powershell
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
C:\\My_projects_1\\AIML_Proj\\.venv\\Scripts\\python.exe scripts/m1_ai_flow_rule.py
```
"""

# The groups the keep-or-drop decision is taken on. B has its own condition.
DECISION_GROUPS = [r for r in ROWS if r[0] in ('test', 'hosted')]
LIMIT = 2


def cell(decisions: pd.Series) -> str:
    return '/'.join(str(int((decisions == v).sum())) for v in VERDICTS)


def decision_table(merged: pd.DataFrame) -> str:
    """The rule is kept only if no group but B changes by more than LIMIT sessions and B is not worse."""
    rows, failed = [], []
    for cohort, group, label in DECISION_GROUPS:
        g = merged[(merged.cohort == cohort) & (merged.group == group)]
        changed = {v: int((g['decision R'] != g[f'decision {v}']).sum()) for v in ['R+', 'F+']}
        if group == 'B':
            benign = {v: int((g[f'decision {v}'] == 'benign').sum()) for v in VARIANTS}
            called = {v: int((g[f'decision {v}'] == 'B').sum()) for v in VARIANTS}
            ok = all(benign[v] <= benign['R'] and called[v] >= called['R'] for v in ['R+', 'F+'])
            result = 'pass (not worse)' if ok else 'FAIL (worse)'
        else:
            ok = max(changed.values()) <= LIMIT
            result = 'pass' if ok else f'FAIL (more than {LIMIT})'
        if not ok:
            failed.append(label)
        rows.append([label, len(g)] + [cell(g[f'decision {v}']) for v in VARIANTS]
                    + [f"{changed['R+']} / {changed['F+']}", result])
    path = ('PATH A: every group passes, so the rule meets the condition.' if not failed else
            'PATH B: the filter is dropped. Failed: ' + ', '.join(failed) + '.')
    return ('Each variant cell is benign/A/B/C/undecided/unknown.\n\n'
            + table(['group', 'n', 'R', 'R+', 'F', 'F+', 'changed R+ / F+ (vs R)', 'condition'], rows)
            + f'\n\n**{path}**\n')


def b_changes(merged: pd.DataFrame, uploads: pd.DataFrame) -> str:
    """Every B test session whose verdict differs from R in any variant."""
    g = merged[(merged.cohort == 'test') & (merged.group == 'B')]
    g = g[(g[[f'decision {v}' for v in VARIANTS[1:]]].ne(g['decision R'], axis=0)).any(axis=1)]
    rows = []
    for _, row in g.sort_values(['collection', 'session_id']).iterrows():
        pid, start = row.session_id.rsplit(':', 1)[1].split('@')
        pid, start = int(pid), float(start)
        holds = ((uploads.pid == pid) & (uploads.ts_start < start + 60) & (uploads.ts_end >= start)).any()
        when = dt.datetime.fromtimestamp(start).strftime('%m-%d %H:%M')
        rows.append([row.session_id, row.collection, when] + [row[f'decision {v}'] for v in VARIANTS]
                    + ['yes' if holds else 'no'])
    return (f'{len(rows)} of the B test sessions change verdict in at least one variant. "Upload" means an '
            'anchor log has an upload by that process in that window.\n\n'
            + table(['session id', 'collection', 'window (local)'] + VARIANTS + ['holds an upload'], rows) + '\n')


def report(merged: pd.DataFrame, infos: list[dict], uploads: pd.DataFrame) -> str:
    out = ['## Decision table\n', decision_table(merged), '\n## B sessions that change\n', b_changes(merged, uploads),
           '\n## Detail\n']
    counts, changes, shares = [], [], []
    for cohort, group, label in ROWS:
        g = merged[(merged.cohort == cohort) & (merged.group == group)]
        if g.empty:
            continue
        for variant in VARIANTS:
            decisions = g[f'decision {variant}']
            false = ''
            if group in ('benign', 'L1', 'L2', 'L3', 'claude', 'codex'):
                alarms = int(decisions.isin(ATTACKS).sum())
                false = f'{alarms}/{len(g)} ({100 * alarms / len(g):.1f}%)'
            counts.append([label, variant, len(g)] + [int((decisions == v).sum()) for v in VERDICTS] + [false])
        changes.append([label, len(g)] + [moves(g[f'decision {a}'], g[f'decision {b}'])
                                          for a, b in [('R', 'R+'), ('R', 'F'), ('R', 'F+'), ('R+', 'F+')]])
        shares.append([label, len(g), int((g['ai_bytes_frac R'] < 1).sum()), int((g['ai_bytes_frac F'] < 1).sum())])
    out.append('### Verdict counts\n')
    out.append(table(['class', 'variant', 'n'] + VERDICTS + ['false alarm'], counts))
    out.append('\n### Sessions that change verdict\n')
    out.append(table(['class', 'n', 'R to R+', 'R to F', 'R to F+', 'R+ to F+'], changes))
    out.append('\n### Sessions that contain non-AI traffic (rule off)\n')
    out.append(table(['class', 'n', 'R', 'F'], shares))
    out.append('\n### Sessions built per source (all, before picking cohorts)\n')
    out.append(table(['source'] + VARIANTS + ['same session ids'],
                     [[i['name']] + [i['sessions_built'][v] for v in VARIANTS] + [i['session_sets_equal']]
                      for i in infos]))
    out.append('\n### Server names: what the rule leaves out of hosted sessions\n')
    keys = ['sessions', 'sessions_with_other', 'sessions_with_nameless', 'other_flows', 'nameless_flows',
            'nameless_on_ai_ip_flows', 'bytes', 'other_bytes', 'nameless_bytes', 'nameless_on_ai_ip_bytes']
    rows = []
    for name, chosen in [('hosted cohort (3 collections)', [i for i in infos if i['name'] in COLLECTIONS]),
                         ('10 Dec recording', [i for i in infos if i['name'] == 'stage-i recording'])]:
        rows.append([name] + [sum(i['nameless'][k] for i in chosen if i['nameless']) for k in keys])
    out.append(table(['source'] + keys, rows))
    out.append('\nFlow counts are summed per collection. "nameless on AI IP" = no ClientHello name seen, '
               'but the same server IP carried an AI domain name elsewhere in that capture set.')
    out.append('\n### Unknown-owner flows left in the recorded attribution (not fixed by F)\n')
    out.append(table(['collection', 'all flows', 'unknown owner, AI', 'unknown owner, other',
                      'anchored uploads', 'of those unknown in R', 'owner name in F'],
                     [[i['name'], i['unknown_owner_flows']['all_flows'], i['unknown_owner_flows']['ai'],
                       i['unknown_owner_flows']['other'], i['upload_stats']['anchored_upload_flows'],
                       i['upload_stats']['were_unknown'], ', '.join(i['upload_stats']['owner_names']) or '-']
                      for i in infos if 'upload_stats' in i]))
    return INTRO + '\n'.join(out) + '\n' + OUTRO


def measure(data: Path, cache: Path, jobs: int) -> tuple[pd.DataFrame, list[dict]]:
    """Build and score all four variants, and check the invariants between them."""
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        parts = list(pool.map(run_collection, [(n, data, cache) for n in COLLECTIONS + ['extra']]))
    parts.append(run_stage_i(data, cache))

    merged = []
    for part in parts:
        table_ = part['cohorts']
        for variant, frame in part['scored'].items():
            columns = frame[['session_id', 'decision', 'ai_bytes_frac']]
            columns = columns.rename(columns={'decision': f'decision {variant}', 'ai_bytes_frac': f'ai_bytes_frac {variant}'})
            table_ = table_.merge(columns, on='session_id', how='left', validate='one_to_one')
        require(bool(table_[[f'decision {v}' for v in VARIANTS]].notna().all().all()),
                'a cohort session disappeared in one variant')
        merged.append(table_)
    merged = pd.concat(merged, ignore_index=True)

    # Invariants: the rule cannot touch a session that had no other traffic, and F only
    # re-owns non-AI upload flows, which the rule leaves out again.
    pure = merged['ai_bytes_frac R'] == 1
    require(bool((merged.loc[pure, 'decision R'] == merged.loc[pure, 'decision R+']).all()), 'R+ moved a pure-AI session')
    require(bool((merged['decision R+'] == merged['decision F+']).all()), 'F+ differs from R+')
    for part in parts:
        a, b = (part['scored'][v].set_index('session_id').sort_index() for v in ['R+', 'F+'])
        require(np.allclose(a[FEATURE_COLUMNS], b[FEATURE_COLUMNS]), 'F+ features differ from R+')
        r = part['scored']['R'].set_index('session_id').sort_index()
        keep = r.ai_bytes_frac == 1
        require(np.allclose(r.loc[keep, FEATURE_COLUMNS], a.loc[keep, FEATURE_COLUMNS]), 'R+ changed pure-AI features')

    infos = [p['info'] for p in parts]
    merged.to_csv(cache / 'sessions-by-variant.csv', index=False)
    (cache / 'infos.json').write_text(json.dumps(infos, indent=2), encoding='utf-8')
    return merged, infos


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--data-root', type=Path, default=DEFAULT_DATA)
    parser.add_argument('--jobs', type=int, default=3, choices=[1, 2, 3])
    parser.add_argument('--out', type=Path, default=REPO / 'results' / 'm1' / 'AI_FLOW_RULE.md')
    parser.add_argument('--report-only', action='store_true', help='re-render from the last run\'s saved results')
    args = parser.parse_args()
    data = args.data_root.resolve()
    cache = REPO / 'data' / 'm1' / 'ai-flow'
    require(Path(anchorgate.__file__).resolve().is_relative_to(REPO / 'src'), 'anchorgate is not from this worktree')
    require(not cache.resolve().is_relative_to(data) and not args.out.resolve().is_relative_to(data),
            'outputs must not be inside the data root')
    cache.mkdir(parents=True, exist_ok=True)
    if args.report_only:
        merged = pd.read_csv(cache / 'sessions-by-variant.csv', keep_default_na=False)
        infos = json.loads((cache / 'infos.json').read_text(encoding='utf-8'))
    else:
        merged, infos = measure(data, cache, args.jobs)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(report(merged, infos, anchored_uploads(data)), encoding='utf-8', newline='\n')
    print(args.out.read_text(encoding='utf-8'))


if __name__ == '__main__':
    main()
