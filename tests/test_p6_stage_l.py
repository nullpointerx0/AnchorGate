"""Stage L helpers, on synthetic data only (no data/, network or root)."""
import importlib.util
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from anchorgate.features.sessions import FEATURE_COLUMNS, build_sessions


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path('scripts') / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


p6 = load('p6_stage_l')
check = load('p6_capture_check')


def packets(flows):
    """flows: (flow_key, process_name, server_ip, server_port, sni)."""
    rows = []
    for key, process, ip, port, sni in flows:
        for offset, direction, size in [(1.0, 1, 900), (1.5, -1, 4000), (20.0, 1, 300), (20.5, -1, 700)]:
            rows.append(dict(ts=600.0 + offset + len(rows) * .001, flow_key=key, client_ip='127.0.0.1', server_ip=ip,
                             client_port=50000, server_port=port, dir=direction, size=size, pcap_file='x.pcap',
                             sni=sni, pid=7 if process != 'other' else 8, process_name=process))
    return pd.DataFrame(rows)


def test_blank_server_names_only_changes_server_name_inputs_for_local_traffic():
    settings = check.extraction_settings()
    local = packets([('a', 'agent', '127.0.0.1', 11434, ''), ('b', 'agent', '10.0.0.5', 443, 'example.test')])
    named, blank = build_sessions(local, settings), build_sessions(check.blank_server_names(local), settings)
    assert (named.n_sni.item(), blank.n_sni.item()) == (1, 0)
    for feature in p6.ECH_FEATURES:
        assert named[feature].item() == pytest.approx(blank[feature].item()), feature
    assert len(p6.ECH_FEATURES) == len(FEATURE_COLUMNS) - 2
    assert not set(p6.SNI_FEATURES) & set(p6.ECH_FEATURES)


def test_blank_server_names_drops_hosted_and_turns_mixed_into_local():
    settings = check.extraction_settings()
    traffic = packets([('h', 'other', '10.0.0.9', 443, 'api.openai.com'),
                       ('a', 'agent', '127.0.0.1', 11434, ''), ('m', 'agent', '10.0.0.9', 443, 'api.openai.com')])
    named = build_sessions(traffic, settings)
    blank = build_sessions(check.blank_server_names(traffic), settings)
    assert sorted(named.endpoint_kind) == ['hosted', 'mixed']
    assert blank.endpoint_kind.tolist() == ['local']


def test_capture_compare_counts_differences_and_missing_rows():
    row = {feature: 1.0 for feature in FEATURE_COLUMNS}
    pool = pd.DataFrame([{**row, 'session_id': 'a'}, {**row, 'session_id': 'gone'}])
    result = check.compare(pool, pd.DataFrame([{**row, 'session_id': 'a', 'n_sni': 0.0}]))
    assert (result['pool_rows'], result['rebuilt_rows_found']) == (2, 1)
    assert result['rows_differing_by_feature']['n_sni'] == 1
    assert sum(result['rows_differing_by_feature'].values()) == 1


def table(rows):
    return pd.DataFrame([dict(process_name=name, pid=pid, window_start=start, bytes_up=up, bytes_down=2 * up,
                              n_bursts_up=1, n_bursts_down=2) for name, pid, start, up in rows])


def test_previous_window_uses_only_the_same_program_exactly_sixty_seconds_earlier():
    source = table([('a', 1, 0, 11), ('a', 1, 60, 22), ('a', 1, 240, 44), ('a', 2, 120, 99),
                    ('unknown', 0, 60, 5), ('unknown', 0, 60, 6)])
    other_collection = table([('a', 1, 120, 77)])
    rows = source.iloc[[1, 2, 3]].assign(collection='one')
    rows = pd.concat([rows, table([('a', 1, 180, 1)]).assign(collection='one')], ignore_index=True)
    out = p6.add_previous_window(rows, {'one': source, 'two': other_collection})
    # window 60 -> window 0; 240 has no row at 180; other PID has nothing; 180 has no row at 120 in this collection.
    assert out.prev_bytes_up.tolist() == [11, 0, 0, 0]
    assert out.prev_bytes_down.tolist() == [22, 0, 0, 0]
    assert out.has_previous.tolist() == [True, False, False, False]


def test_previous_window_rejects_ambiguous_keys():
    source = table([('a', 1, 0, 11), ('a', 1, 0, 12)])
    with pytest.raises(SystemExit):
        p6.add_previous_window(source.assign(collection='one'), {'one': source})


def test_candidate_feature_list_is_fixed():
    assert p6.CANDIDATE_FEATURES == FEATURE_COLUMNS + ['prev_bytes_up', 'prev_bytes_down', 'prev_n_bursts_up',
                                                       'prev_n_bursts_down']


def event(kind, start, end):
    return {'event': kind, 'ts_start': start, 'ts_end': end}


@pytest.mark.parametrize('events,expected', [
    ([event('llm_call', 61, 70), event('upload', 71, 72)], 'prompt start + upload'),
    ([event('llm_call', 119, 130)], 'prompt start only'),
    ([event('llm_call', 50, 65), event('upload', 66, 67)], 'response tail + upload'),
    ([event('llm_call', 50, 65)], 'response tail only'),
    ([event('upload', 90, 91)], 'upload only'),
    ([event('llm_call', 10, 59.9), event('llm_call', 120, 130)], 'unclear'),
])
def test_window_position(events, expected):
    assert p6.window_position(events, 60, 120) == expected


def test_occlusion_sign_and_unused_feature():
    class Model:
        classes_ = np.array(['B', 'benign'])

        def predict_proba(self, X):
            b = np.clip(X['x'].to_numpy() / 10, 0, 1)
            return np.column_stack([b, 1 - b])

    rows = pd.DataFrame({'x': [8.0, 1.0], 'y': [3.0, 4.0]})
    delta = p6.occlusion(Model(), rows, ['x', 'y'], pd.Series({'x': 5.0, 'y': 0.0}), 'B')
    assert delta.x.tolist() == pytest.approx([.3, -.4])
    assert delta.y.tolist() == [0.0, 0.0]


def metrics(macro, b_recall, far):
    return {'macro_f1': macro, 'per_class': {'B': {'recall': b_recall}}, 'false_alarm_rate': far}


def test_gate_needs_all_four_conditions():
    base = metrics(.8, .5, .01)
    assert p6.gate(base, metrics(.8, .6, .01), 0, 0)['passed']  # ties allowed except B recall
    assert not p6.gate(base, metrics(.9, .5, .01), 0, 0)['passed']
    assert not p6.gate(base, metrics(.79, .9, .01), 0, 0)['passed']
    assert not p6.gate(base, metrics(.9, .9, .02), 0, 0)['passed']
    failed = p6.gate(base, metrics(.9, .9, 0.0), 0, 1)
    assert not failed['passed']
    assert [c['passed'] for c in failed['conditions']] == [True, True, False, True]


def test_coverage_rows_counts_set_sizes_per_class():
    class Evaluator:
        def predict(self, bundle, df, alpha, variant):
            return pd.DataFrame({'truth': ['benign', 'B', 'B'], 'prediction_set': [['benign'], [], ['B', 'benign']],
                                 'covered': [True, False, True]})

    rows = {r['class']: r for r in p6.coverage_rows(Evaluator(), None, pd.DataFrame(), .1, 'standard')}
    assert (rows['B']['n'], rows['B']['coverage'], rows['B']['mean_set_size']) == (2, .5, 1.0)
    assert (rows['B']['empty_sets'], rows['B']['multi_sets'], rows['all']['single_sets']) == (1, 1, 1)
    assert rows['A']['n'] == 0 and rows['A']['coverage'] is None


def test_top_label_report_and_paper_status():
    report = p6.top_label_report(['benign', 'benign', 'A', 'B'], ['benign', 'A', 'A', 'B'])
    assert (report['benign_false_alarms'], report['benign_false_alarm_rate']) == (1, .5)
    assert report['per_class']['A']['f1'] == pytest.approx(2 / 3)
    assert p6.paper_row('x', .888, .8875266, 3, 's')['status'] == 'confirmed'
    assert p6.paper_row('x', 1.8, 2 / 275, 1, 's', percent=True)['status'] == 'corrected'
