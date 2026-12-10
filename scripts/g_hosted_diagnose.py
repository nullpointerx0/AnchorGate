from pathlib import Path
import sqlite3,socket,json,datetime as dt
import pandas as pd
import numpy as np
from anchorgate.config import Settings
from anchorgate.features.flows import load_pcaps,build_flows
from anchorgate.features.sessions import build_sessions,FEATURE_COLUMNS
from anchorgate.host import attribute_flows,load_proclog,attribute_device_packets
from anchorgate.models.baseline import load,predict

paths=sorted(p for p in Path('data/pcap').glob('*.pcap') if '_20261210202' in p.name and p.name.rsplit('_',1)[-1][:12] in [f'2026121020{m:02}' for m in range(22,29)])
print('pcap_files',len(paths))
s=Settings(); s.session_key='process'; packets=load_pcaps(paths,s.tls_ports)
flows=attribute_flows(build_flows(packets),pd.DataFrame(),load_proclog('data/proclog'))
packets=packets.merge(flows[['flow_key','pid','process_name']],on='flow_key',validate='many_to_one')
packets=attribute_device_packets(packets,[],[],socket.gethostname())
sessions=build_sessions(packets,s)
db=sqlite3.connect('file:data/demo-active/demo-20261210-202211.sqlite?mode=ro',uri=True)
recorded=pd.read_sql_query('select session_id,decision,outlier_score as recorded_score from sessions',db)
joined=recorded.merge(sessions,on='session_id',how='left',validate='one_to_one')
print('reconstructed',len(joined),'missing',joined.n_packets.isna().sum())
model=load('data/models/p5-demo-lightgbm.joblib'); scores=model['iforest'].score_samples(joined[FEATURE_COLUMNS]); print('max score diff',np.max(np.abs(scores-joined.recorded_score)))
joined['reconstructed_score']=scores; joined['score_delta']=scores-joined.recorded_score
verified=joined[np.isclose(joined.reconstructed_score,joined.recorded_score,rtol=0,atol=1e-10)].copy()
print('score-exact sessions',len(verified),'provisional',len(joined)-len(verified))
pool=pd.read_csv('data/p4/stage2-pool.csv',keep_default_na=False)
train=pool[(pool.label.isin(['A','B','C','benign'])&(pool.split=='train'))|pool.label.isin(['L1','L2','L3'])]
print('training sessions',len(train))
hist=pd.read_csv('data/review-resanitized-separated/labeled.csv',keep_default_na=False)
hist=hist[(hist.endpoint_kind=='hosted')&(hist.label_source=='process_name')&(hist.tool.isin(['codex','claude']))&(hist.label=='benign')]
in_p3=pd.Series(False,index=hist.index)
for run in ('20261206-215124','20261208-075314'):
    summary=json.loads((Path('data/collection')/run/'summary.json').read_text(encoding='utf-8-sig'))
    begin=dt.datetime.fromisoformat(summary['started'].replace('Z','+00:00')).timestamp()
    finish=dt.datetime.fromisoformat(summary['ended'].replace('Z','+00:00')).timestamp()
    in_p3 |= hist.window_start.ge(begin)&hist.window_start.lt(finish)
hist=hist.loc[in_p3]
print('historical hosted',len(hist),hist.tool.value_counts().to_dict())
out=Path('data/g-diagnosis');out.mkdir(exist_ok=True)
joined.to_csv(out/'tonight-features.csv',index=False)
verified.to_csv(out/'tonight-verified.csv',index=False)
rows=[]
for feature in FEATURE_COLUMNS:
    tr=pd.to_numeric(train[feature]); hs=pd.to_numeric(hist[feature]); cur=pd.to_numeric(verified[feature])
    rows.append(dict(feature=feature,train_min=tr.min(),train_median=tr.median(),train_max=tr.max(),hosted_p01=hs.quantile(.01),hosted_median=hs.median(),hosted_p99=hs.quantile(.99),tonight_min=cur.min(),tonight_median=cur.median(),tonight_max=cur.max(),outside_train=int(((cur<tr.min())|(cur>tr.max())).sum()),outside_hosted_p01_p99=int(((cur<hs.quantile(.01))|(cur>hs.quantile(.99))).sum())))
comp=pd.DataFrame(rows).sort_values(['outside_train','outside_hosted_p01_p99'],ascending=False)
comp.to_csv(out/'feature-comparison.csv',index=False)
print(comp.to_string(index=False))
print('tonight decisions',joined.groupby(['process_name','decision']).size().to_dict())
print('pcap files by type',pd.Series([p.name.split('_')[0] for p in paths]).value_counts().to_dict())
