import json, sqlite3, socket
from pathlib import Path
import joblib, numpy as np, pandas as pd
from anchorgate.config import Settings
from anchorgate.features.flows import load_pcaps,build_flows
from anchorgate.features.sessions import build_sessions
from anchorgate.host import attribute_flows,attribute_device_packets,load_proclog
from anchorgate.models.baseline import predict
c=sqlite3.connect('file:data/demo-active/demo-20261210-220847.sqlite?mode=ro',uri=True)
db=pd.read_sql_query('select session_id,pid,process_name,decision,outlier_score as stored from sessions',c)
paths=[Path(x[0]) for x in c.execute('select path from processed_files')]; c.close()
s=Settings(); s.session_key='process'
p=load_pcaps(paths,s.tls_ports)
f=attribute_flows(build_flows(p),pd.DataFrame(),load_proclog('data/proclog'))
p=p.merge(f[['flow_key','pid','process_name']],on='flow_key',validate='many_to_one')
p=attribute_device_packets(p,[],[],socket.gethostname())
sessions=build_sessions(p,s)
joined=db.merge(sessions.drop(columns=['pid','process_name'],errors='ignore'),on='session_id',how='left',validate='one_to_one')
current=joblib.load('data/models/p5-demo-lightgbm.joblib'); candidate=joblib.load('data/models/stage-i-hosted-candidate.joblib')
valid=joined[current['features']].notna().all(axis=1)
joined['score']=float('nan'); joined.loc[valid,'score']=current['iforest'].score_samples(joined.loc[valid,current['features']])
joined['exact']=np.isclose(joined.score,joined.stored,rtol=0,atol=1e-10)
for name,model in [('current',current),('candidate',candidate)]:
 joined.loc[valid,name]=predict(model,joined.loc[valid]).decision.to_numpy()
groups={'A':joined.pid.eq(72500),'B':joined.pid.eq(53356),'L2':joined.pid.eq(42512),'Codex':joined.process_name.str.casefold().eq('codex.exe'),'Claude':joined.process_name.str.casefold().eq('claude.exe')}
for name,mask in groups.items():
 g=joined[mask]; print(name,'n',len(g),'exact',int(g.exact.sum()),'missing',int(g.current.isna().sum()),'stored',g.decision.value_counts().to_dict(),'current',g.current.value_counts().to_dict(),'candidate',g.candidate.value_counts().to_dict())
 print('mismatches',g.loc[~g.exact,['session_id','decision','current','candidate','stored','score']].to_dict('records'))
print('total',len(joined),'exact',int(joined.exact.sum()))
