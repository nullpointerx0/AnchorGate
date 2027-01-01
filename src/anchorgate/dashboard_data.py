"""Prepare metadata-only explanations and timelines for the dashboard.

These display helpers run after session features and the model decision; they
do not change isolation, tree or conformal results.
"""
from __future__ import annotations
import json
from pathlib import Path
import numpy as np

FEATURE_NAMES = {
 'n_packets':'the number of packets', 'n_flows':'the number of connections', 'n_sni':'the number of server names',
 'ai_bytes_frac':'the share of bytes sent to AI endpoints', 'bytes_up':'the bytes sent', 'bytes_down':'the bytes received',
 'down_up_ratio':'the received-to-sent byte ratio', 'n_bursts_up':'the number of request bursts',
 'n_bursts_down':'the number of response bursts', 'burst_up_mean':'the average request burst size',
 'burst_up_std':'the variation in request burst sizes', 'burst_up_max':'the largest request burst size',
 'burst_down_mean':'the average response burst size', 'burst_down_std':'the variation in response burst sizes',
 'burst_down_max':'the largest response burst size', 'burst_down_dur_mean':'the average response burst duration',
 'req_gap_mean':'the average gap between requests', 'req_gap_std':'the variation in request gaps',
 'req_gap_cv':'the relative variation in request gaps', 'req_gap_min':'the shortest request gap',
 'req_gap_max':'the longest request gap', 'req_size_slope':'the trend in request sizes',
 'active_frac':'the fraction of the window with active bursts',
}


def explain(bundle, session, predicted):
    """Describe the largest signed contributions to the selected tree class.

    These explain that model output, not causation or confidence in an unknown
    or undecided final verdict. Other model types can return no explanation.
    """
    clf=bundle['clf']; features=bundle['features']; classes=bundle['classes']
    if not hasattr(clf, 'booster_') or predicted not in classes:
        return []
    import pandas as pd
    X=pd.DataFrame([{key:float(session[key]) for key in features}],columns=features)
    try:
        contributions=np.asarray(clf.predict(X,pred_contrib=True)).reshape(1,len(classes),len(features)+1)[0,classes.index(predicted),:-1]
    except (TypeError,ValueError,AttributeError):
        return []
    reference_path=Path(__file__).parent/'static'/'demo-reference.json'
    reference=json.loads(reference_path.read_text(encoding='utf-8')) if reference_path.exists() and str(bundle.get('version','')).startswith('p5-lightgbm-demo-') else {}
    result=[]
    # Rank by magnitude so negative evidence can be as visible as positive.
    for index in np.argsort(-np.abs(contributions))[:3]:
        feature=features[index]; value=float(session[feature]); contribution=float(contributions[index]); desc=FEATURE_NAMES.get(feature,feature)
        comparison=('higher' if value>reference[feature] else 'lower' if value<reference[feature] else 'equal') if feature in reference else 'unavailable'
        relative=('At the training median, ' if comparison=='equal' else f'{comparison.capitalize()} than the training median, ') if comparison!='unavailable' else ''
        direction='supports' if contribution>=0 else 'weighs against'
        result.append({'feature':feature,'value':value,'contribution':contribution,'comparison':comparison,
                       'text':f'{relative}{desc} {direction} {predicted}.'})
    return result


def provider(packets, extra_gateways: frozenset[str] = frozenset()):
    found=[]
    if (packets.server_port==11434).any(): found.append('Local Ollama')
    if (packets.server_port==18080).any(): found.append('Upload sink (non-AI host)')
    from anchorgate.config import DEMO_CLAUDE_HOSTS, Settings, domain_is_ai
    claude_names = sorted({row.sni for row in packets.itertuples(index=False)
                           if row.server_ip in extra_gateways and row.server_port == 443
                           and DEMO_CLAUDE_HOSTS.get(row.server_ip) == row.sni}) if extra_gateways else []
    if claude_names:
        found.append(f"Anthropic ({', '.join(claude_names)})")
    names=[str(x).lower() for x in packets.sni if x and x not in claude_names]
    if any('openai.com' in x or x=='chatgpt.com' for x in names): found.append('OpenAI')
    if any('anthropic.com' in x for x in names): found.append('Anthropic')
    if any(domain_is_ai(name, Settings().ai_domains) and 'openai.com' not in name and name!='chatgpt.com' and 'anthropic.com' not in name for name in names): found.append('Other AI')
    return ', '.join(found) or 'Unknown'


def packets_for_session(packets, session):
    rows=packets[(packets.ts>=session['window_start']) & (packets.ts<session['window_end'])]
    if 'device_id' in packets.columns:
        rows=rows[rows.device_id==session.get('device_id','')]
    if 'process_name' in packets.columns:
        rows=rows[(rows.process_name==session.get('process_name','')) & (rows.pid==session.get('pid',0))]
        if session.get('process_name')=='unknown':
            target=session['session_id'].split('unknown:',1)[-1].rsplit('@',1)[0]
            rows=rows[rows.apply(lambda row: (row.sni or f'{row.server_ip}:{row.server_port}')==target,axis=1)]
    else:
        rows=rows[rows.client_ip==session['client_ip']]
    return rows


def group_packets(packets, window_s):
    """Index packet metadata once using the same keys as session construction."""
    if packets.empty:
        return {}
    p=packets.copy()
    windows=((p.ts // window_s)*window_s).astype(int).astype(str)
    if 'process_name' in p.columns:
        targets=p.sni.where(p.sni!='',p.server_ip.astype(str)+':'+p.server_port.astype(str))
        identity=p.process_name.astype(str)+':'+p.pid.astype(int).astype(str)
        identity=identity.where(p.process_name!='unknown','unknown:'+targets)
        if 'device_id' in p.columns:
            identity=p.device_id.astype(str)+':'+identity
    else:
        identity=p.client_ip.astype(str)
    p['_dashboard_session_id']=identity+'@'+windows
    return {key:group for key,group in p.groupby('_dashboard_session_id',sort=False)}


def timeline(packets, start):
    return [{'t':round(float(r.ts)-start,3),'size':int(r.size),'direction':'up' if r.dir==1 else 'down'} for r in packets.sort_values('ts').itertuples()]
