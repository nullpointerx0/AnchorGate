"""Replay the solo and Docker recordings with edited reply sizes (see FEASIBILITY.md). Run from the repo root with src on PYTHONPATH; pass the data folder."""
import sys,collections,numpy as np,pandas as pd
from pathlib import Path
sys.path.insert(0,"scripts"); import docker_demo_compare as c
from anchorgate.models import baseline
from anchorgate.features.flows import load_pcaps
from anchorgate.config import Settings
D=Path(sys.argv[1]); demo=baseline.load(str(D/c.DEMO_MODEL))
def keepalive(pk):
    """1-byte down packet every 15 s of silence on a flow, until its last packet or the client's next flow (as seen in solo)"""
    add=[]
    for ip,g in pk.groupby("client_ip"):
        fl=sorted(((f.ts.min(),f.ts.max(),f.iloc[-1]) for _,f in g.sort_values("ts").groupby("flow_key")),key=lambda x:x[0])
        for i,(a,b,last) in enumerate(fl):
            end=fl[i+1][0] if i+1<len(fl) else b
            t=b+15
            while t<end: r=last.copy(); r["ts"]=t; r["dir"]=-1; r["size"]=1; add.append(r); t+=15.005
    return pd.concat([pk,pd.DataFrame(add)],ignore_index=True).astype(pk.dtypes.to_dict()).sort_values("ts") if add else pk
def shift(pk,n):
    q=pk.copy(); last=q[(q.dir==-1)&(q["size"]>1)]; i=last.index
    q.loc[i,"size"]=q.loc[i,"size"]+n; return q
# solo
pr=c.load_proclog(D/"proclog"); anc=c.load_anchors(D/f"solo-anchors-{c.SOLO_ID}"); anc["role"]=anc.subtype.where(anc.subtype.ne(""),anc.label)
p=D/"demo-active"/f"demo-{c.SOLO_ID}.sqlite"; st,dev,rec,_,proc=c.recording(p); gw=set(st.device_id.dropna()).pop()
sp=load_pcaps(c._capture_paths(p,proc),Settings().tls_ports)
def solo(pk,tag):
    r,_=c.rebuild(pk,pr,demo,gw,dev,rec); r=r.merge(baseline.predict(demo,r),on="session_id")
    o=[]
    for role in("A","L2"):
        pid=anc.loc[anc.role==role,"pid"].iloc[0]; o.append((role,{k:int(v) for k,v in r[(r.pid==pid)&r.process_name.str.casefold().eq("python.exe")].decision.value_counts().items()}))
    print(f"solo   {tag:34}",o)
no1=sp[sp["size"]!=1]
solo(sp,"as recorded"); solo(shift(sp,23),"replies +23"); solo(no1,"no keep-alive"); solo(shift(no1,23),"no keep-alive, replies +23")
R=D/"docker-demo/20270101-200231"; p=next(R.glob("*.sqlite")); st,dv,rc,_,proc=c.recording(p)
dp=load_pcaps(sorted((R/"pcap").glob("*.pcap")),Settings().tls_ports)
def dock(pk,tag):
    r,_=c.rebuild(pk,[],demo,"gateway",dv,rc,"legacy",True); r=r.merge(baseline.predict(demo,r),on="session_id")
    print(f"docker {tag:34}",[(d,{k:int(v) for k,v in r[r.device_id==d].decision.value_counts().items()}) for d in("emulator-a","emulator-b","emulator-c","lookalike-l2","ollama-chat","opencode")])
dock(dp,"as recorded"); dock(shift(dp,-23),"replies -23"); dock(keepalive(dp),"keep-alive added"); dock(keepalive(shift(dp,-23)),"keep-alive added, replies -23")
