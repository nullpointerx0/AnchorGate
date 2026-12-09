from __future__ import annotations
import json
import socket
from types import SimpleNamespace
import dpkt
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from anchorgate.api import create_app
from anchorgate.config import Settings
from anchorgate.device_logger import batches, clock_offset
from anchorgate.features.sessions import build_sessions
from anchorgate.host import attribute_device_packets
from anchorgate.schemas import DeviceBatch
from anchorgate.store import Store
from anchorgate.winpcap import demo_snaplen, verify_details
from conftest import _frame
from test_win_sensor import write_records


def test_demo_snaplen_and_payload_verifier(tmp_path):
    assert demo_snaplen('EN10MB',4)==54 and demo_snaplen('EN10MB',6)==74
    with pytest.raises(ValueError): demo_snaplen('NULL',4)
    frame=_frame('192.168.1.2','192.168.1.1',40000,11434,b'payload')
    path=tmp_path/'demo-ipv4_00001.pcap'
    write_records(path,1,[(frame[:54],len(frame)),(frame,len(frame))])
    result=verify_details(tmp_path)
    assert result['network_frames']==2 and result['failure_types']=={'demo_tcp_payload':1}
    tcp=dpkt.tcp.TCP(sport=40000,dport=11434,data=b'hello')
    ip=dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6,'fd00::2'),dst=socket.inet_pton(socket.AF_INET6,'fd00::1'),nxt=6,plen=len(tcp),data=tcp)
    eth=dpkt.ethernet.Ethernet(src=b'\x01'*6,dst=b'\x02'*6,type=dpkt.ethernet.ETH_TYPE_IP6,data=ip)
    data=bytes(eth); v6=tmp_path/'demo-ipv6_00001.pcap'
    write_records(v6,1,[(data[:74],len(data)),(data,len(data))])
    assert verify_details(tmp_path)['failure_types']=={'demo_tcp_payload':2}


def test_logger_clock_and_batch_privacy():
    assert clock_offset(101,98,102)==1
    addr=lambda ip,port: SimpleNamespace(ip=ip,port=port)
    def conn(pid,local,remote): return SimpleNamespace(pid=pid,laddr=local,raddr=remote)
    items=[(conn(7,addr('192.168.1.2',51000),addr('192.168.1.1',11434)),'python'),
           (conn(8,addr('192.168.1.2',51001),addr('192.168.1.3',11434)),'browser'),
           (conn(9,addr('192.168.1.2',51002),addr('192.168.1.1',443)),'browser')]
    result=batches('192.168.1.1',100,items)
    assert list(result)==['192.168.1.2'] and len(result['192.168.1.2'])==1
    assert result['192.168.1.2'][0]['pid']==7


def test_ingest_rejects_spoof_and_corrects_clock(tmp_path):
    app=create_app(str(tmp_path/'db.sqlite'),None,str(tmp_path),watch=False)
    client=TestClient(app,client=('192.168.1.2',1234))
    record={'ts':100,'pid':7,'process_name':'python','laddr':'192.168.1.2','lport':51000,'raddr':'192.168.1.1','rport':11434}
    payload={'os':'Linux','device_ip':'192.168.1.2','clock_offset':2.5,'records':[record]}
    assert client.post('/api/v1/devices/nebula/proclog',json=payload).json()=={'accepted':1}
    assert any(row['device_id']=='nebula' for row in client.get('/api/v1/devices').json())
    db=Store(tmp_path/'db.sqlite'); assert db.device_records()[0]['ts']==102.5
    payload['device_ip']='192.168.1.9'; assert client.post('/api/v1/devices/nebula/proclog',json=payload).status_code==422
    payload['device_ip']='192.168.1.2'; payload['records'][0]['rport']=443
    assert client.post('/api/v1/devices/nebula/proclog',json=payload).status_code==422
    payload['records'][0]['rport']=11434; payload['device_ip']='192.168.1.9'; payload['records'][0]['laddr']='192.168.1.9'
    assert client.post('/api/v1/devices/nebula/proclog',json=payload).status_code==403


def test_join_port_reuse_devices_and_session_isolation():
    records=[dict(device_id='one',ts=100,pid=5,process_name='python',laddr='192.168.1.2',lport=51000,raddr='192.168.1.1',rport=11434),
             dict(device_id='one',ts=200,pid=6,process_name='python',laddr='192.168.1.2',lport=51000,raddr='192.168.1.1',rport=11434),
             dict(device_id='two',ts=100,pid=5,process_name='python',laddr='192.168.1.3',lport=51000,raddr='192.168.1.1',rport=11434)]
    devices=[dict(device_id='one',ip='192.168.1.2'),dict(device_id='two',ip='192.168.1.3')]
    rows=[]
    for client,ts in [('192.168.1.2',105),('192.168.1.2',205),('192.168.1.3',105)]:
        rows.append(dict(client_ip=client,server_ip='192.168.1.1',client_port=51000,server_port=11434,ts=ts,pid=0,process_name='unknown',dir=1,size=20,flow_key=client,pcap_file='demo',sni=''))
    attributed=attribute_device_packets(pd.DataFrame(rows),records,devices,'gateway')
    assert list(zip(attributed.device_id,attributed.pid))==[('one',5),('one',6),('two',5)]
    settings=Settings(); settings.session_key='process'; settings.ai_endpoints=['192.168.1.1:11434']
    sessions=build_sessions(attributed,settings)
    assert len(sessions)==3 and sessions.session_id.nunique()==3


def test_demo_target_rejects_public_and_off_subnet(monkeypatch):
    import psutil
    from anchorgate.lab.clients import validate_demo_target
    addr=SimpleNamespace(family=socket.AF_INET,address='192.168.1.2',netmask='255.255.255.0')
    monkeypatch.setattr(psutil,'net_if_addrs',lambda:{'Wi-Fi':[addr]})
    monkeypatch.setattr(psutil,'net_if_stats',lambda:{'Wi-Fi':SimpleNamespace(isup=True)})
    assert validate_demo_target('192.168.1.1')=='192.168.1.1'
    for bad in ['8.8.8.8','192.168.2.1','example.com']:
        with pytest.raises(ValueError): validate_demo_target(bad)


def test_demo_live_detector_attributes_remote_pid_and_keeps_features(tmp_path, monkeypatch):
    from anchorgate.detect import Detector
    from anchorgate.models import baseline
    packet=_frame('192.168.1.2','192.168.1.1',51000,11434,b'x'*100)
    pcap=tmp_path/'demo-ipv4_00001.pcap'; write_records(pcap,1,[(packet[:54],len(packet))])
    logs=tmp_path/'proclog'; logs.mkdir()
    store=Store(tmp_path/'live.db')
    store.add_device_batch('nebula',DeviceBatch(os='Linux',device_ip='192.168.1.2',clock_offset=1,records=[dict(ts=0,pid=7,process_name='python',laddr='192.168.1.2',lport=51000,raddr='192.168.1.1',rport=11434)]))
    settings=Settings(); settings.session_key='process'
    detector=Detector.__new__(Detector); detector.settings=settings; detector.store=store; detector.proclog=str(logs); detector.demo_mode=True; detector.bundle={'version':'test'}
    seen=[]
    def predict(bundle,sessions):
        seen.append(sessions.copy())
        return pd.DataFrame([dict(session_id=row.session_id,decision='benign',top_label='benign',probabilities={'benign':1},prediction_set=['benign'],outlier_score=0) for row in sessions.itertuples()])
    monkeypatch.setattr(baseline,'predict',predict)
    detector.process_file(pcap)
    assert len(seen[0])==1 and seen[0].iloc[0].device_id=='nebula' and seen[0].iloc[0].pid==7
    assert seen[0].iloc[0].bytes_up==100 and seen[0].iloc[0].ai_bytes_frac==1.0
    assert store.sessions()[0]['device_id']=='nebula'


def test_macos_logger_reads_only_current_user_allowlist(monkeypatch):
    import anchorgate.device_logger as logger
    monkeypatch.setattr(logger.getpass,'getuser',lambda:'alice')
    addr=lambda ip,port: SimpleNamespace(ip=ip,port=port)
    connection=SimpleNamespace(laddr=addr('192.168.1.2',50000),raddr=addr('192.168.1.1',11434))
    class Proc:
        def __init__(self,pid,name,user): self.info={'pid':pid,'name':name,'username':user}
        def net_connections(self,kind): return [connection]
    monkeypatch.setattr(logger.psutil,'process_iter',lambda _: [Proc(7,'python3.13','alice'),Proc(8,'python3','bob'),Proc(9,'Browser','alice')])
    rows=list(logger._connections('Darwin'))
    assert len(rows)==1 and rows[0][0].pid==7 and rows[0][1]=='python3.13'
    monkeypatch.setenv('ANCHORGATE_PROCLOG_PROCESSES','node')
    assert list(logger._connections('Darwin'))==[]


def test_demo_emulator_target_is_same_for_llm_and_sink(tmp_path,monkeypatch):
    import psutil
    from anchorgate.lab.clients import Lab
    addr=SimpleNamespace(family=socket.AF_INET,address='192.168.1.2',netmask='255.255.255.0')
    monkeypatch.setattr(psutil,'net_if_addrs',lambda:{'eth0':[addr]})
    monkeypatch.setattr(psutil,'net_if_stats',lambda:{'eth0':SimpleNamespace(isup=True)})
    monkeypatch.setattr(Lab,'_detect_src_ip',lambda self:'192.168.1.2')
    monkeypatch.setenv('ANCHORGATE_ANCHOR_DIR',str(tmp_path)); monkeypatch.setenv('LLM_MODEL','qwen3:4b')
    monkeypatch.delenv('MCP_HOST',raising=False); monkeypatch.delenv('LLM_HOST',raising=False)
    lab=Lab('L',subtype='L2',target_host='192.168.1.1')
    assert lab.base_url=='http://192.168.1.1:11434/v1' and lab.hosts['upload']=='192.168.1.1'
    lab.anchor('llm_call','192.168.1.1',1,2,1,1,50000,11434)
    anchor=json.loads(lab.anchor_path.read_text())
    assert anchor['device_id']==socket.gethostname() and anchor['model']=='qwen3:4b' and anchor['pid']>0


def test_firewall_plan_scopes_allow_and_narrows_block(tmp_path):
    import shutil,subprocess
    executable=shutil.which('powershell') or shutil.which('pwsh')
    if not executable: pytest.skip('PowerShell unavailable')
    script=tmp_path/'mock.ps1'
    target=__import__('pathlib').Path(__file__).resolve().parents[1]/'scripts'/'win'/'demo-firewall-on.ps1'
    script.write_text(r'''
param($Target)
function Get-NetAdapter { [CmdletBinding()]param($Name,[switch]$IncludeHidden); return [pscustomobject]@{Name=$Name;InterfaceIndex=7} }
function Get-NetIPAddress { [CmdletBinding()]param($InterfaceIndex,$AddressFamily); return [pscustomobject]@{IPAddress='192.168.1.9'} }
function Get-NetFirewallRule { [CmdletBinding()]param($DisplayName); if($DisplayName -eq 'Block-Ollama-LAN') {return [pscustomobject]@{DisplayName=$DisplayName}} }
function New-NetFirewallRule { [CmdletBinding()]param($DisplayName,$Direction,$Action,$Protocol,$LocalPort,$RemoteAddress,$Profile); Write-Host "RULE $DisplayName $Action $($LocalPort -join ',') $($RemoteAddress -join ',') $Profile" }
function Set-NetFirewallRule { [CmdletBinding()]param($DisplayName,$InterfaceAlias); Write-Host "SET $DisplayName $($InterfaceAlias -join ',')" }
function Remove-NetFirewallRule { [CmdletBinding()]param(); process {} }
& $Target -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi'
''',encoding='utf8')
    result=subprocess.run([executable,'-NoProfile','-NonInteractive','-File',str(script),str(target)],capture_output=True,text=True,timeout=30)
    assert result.returncode==0, result.stdout+result.stderr
    assert 'RULE AnchorGate Demo Allow Allow 11434,18080,8080 192.168.1.0/24 Any' in result.stdout
    assert 'SET Block-Ollama-LAN Ethernet,Ethernet 2' in result.stdout


def test_logger_posts_corrected_clock_and_only_gateway_connections(monkeypatch):
    import anchorgate.device_logger as logger
    addr=lambda ip,port: SimpleNamespace(ip=ip,port=port)
    conn=SimpleNamespace(pid=7,laddr=addr('192.168.1.2',51000),raddr=addr('192.168.1.1',11434))
    posted=[]
    class Response:
        def raise_for_status(self): pass
        def json(self): return {'unix_time':101}
    class Client:
        def __init__(self,**kwargs): pass
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def get(self,url): return Response()
        def post(self,url,json): posted.append((url,json)); return Response()
    times=iter([98.,102.,103.])
    monkeypatch.setattr(logger.httpx,'Client',Client)
    monkeypatch.setattr(logger.time,'time',lambda:next(times))
    monkeypatch.setattr(logger.time,'monotonic',lambda:1.)
    monkeypatch.setattr(logger.time,'sleep',lambda _: (_ for _ in ()).throw(KeyboardInterrupt()))
    monkeypatch.setattr(logger.socket,'gethostname',lambda:'nebula')
    monkeypatch.setattr(logger.platform,'system',lambda:'Linux')
    monkeypatch.setattr(logger,'_connections',lambda _: [(conn,'python')])
    with pytest.raises(KeyboardInterrupt): logger.run('192.168.1.1')
    assert len(posted)==1 and posted[0][0].endswith('/devices/nebula/proclog')
    assert posted[0][1]['clock_offset']==1.0 and posted[0][1]['records'][0]['ts']==103.


def test_legacy_session_device_id_is_normalized(tmp_path):
    store=Store(tmp_path/'legacy.sqlite')
    row=dict(session_id='legacy',client_ip='127.0.0.1',window_start=0,window_end=60,decision='benign',top_label='benign',probabilities={'benign':1},prediction_set=['benign'],outlier_score=0,model_version='old')
    store.upsert_session(row)
    store.conn.execute('UPDATE sessions SET device_id=NULL'); store.conn.commit()
    assert store.sessions()[0]['device_id']==''


def test_firewall_off_restores_block_and_removes_demo_rules(tmp_path):
    import shutil,subprocess
    executable=shutil.which('powershell') or shutil.which('pwsh')
    if not executable: pytest.skip('PowerShell unavailable')
    target=__import__('pathlib').Path(__file__).resolve().parents[1]/'scripts'/'win'/'demo-firewall-off.ps1'
    script=tmp_path/'off-mock.ps1'
    script.write_text(r'''
param($Target)
function Get-NetFirewallRule { [CmdletBinding()]param($DisplayName); return [pscustomobject]@{DisplayName=$DisplayName} }
function Set-NetFirewallRule { [CmdletBinding()]param($DisplayName,$InterfaceAlias); Write-Host "SET $DisplayName $InterfaceAlias" }
function Remove-NetFirewallRule { [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$InputObject); process { Write-Host "REMOVE $($InputObject.DisplayName)" } }
& $Target
''',encoding='utf8')
    result=subprocess.run([executable,'-NoProfile','-NonInteractive','-File',str(script),str(target)],capture_output=True,text=True,timeout=30)
    assert result.returncode==0, result.stdout+result.stderr
    assert 'SET Block-Ollama-LAN Any' in result.stdout
    for name in ['AnchorGate Demo Allow','AnchorGate Demo Block Outside','AnchorGate Demo Block Other Interfaces']:
        assert f'REMOVE {name}' in result.stdout


def test_firewall_failure_has_nonzero_exit_and_no_success_message(tmp_path):
    import shutil,subprocess
    executable=shutil.which('powershell') or shutil.which('pwsh')
    if not executable: pytest.skip('PowerShell unavailable')
    target=__import__('pathlib').Path(__file__).resolve().parents[1]/'scripts'/'win'/'demo-firewall-on.ps1'
    script=tmp_path/'failure-mock.ps1'
    script.write_text(r'''
param($Target)
function Get-NetAdapter { [CmdletBinding()]param($Name); return [pscustomobject]@{Name=$Name;InterfaceIndex=7} }
function Get-NetIPAddress { [CmdletBinding()]param($InterfaceIndex,$AddressFamily); return [pscustomobject]@{IPAddress='192.168.1.9'} }
function Get-NetFirewallRule { [CmdletBinding()]param($DisplayName); if($DisplayName -eq 'Block-Ollama-LAN') {return [pscustomobject]@{DisplayName=$DisplayName}} }
function New-NetFirewallRule { [CmdletBinding()]param($DisplayName,$Direction,$Action,$Protocol,$LocalPort,$RemoteAddress,$Profile); Write-Error 'synthetic firewall failure' }
function Set-NetFirewallRule { [CmdletBinding()]param($DisplayName,$InterfaceAlias); Write-Host "SET $InterfaceAlias" }
function Remove-NetFirewallRule { [CmdletBinding()]param([Parameter(ValueFromPipeline=$true)]$InputObject); process {} }
& $Target -Subnet '192.168.1.0/24' -InterfaceAlias 'Wi-Fi'
''',encoding='utf8')
    result=subprocess.run([executable,'-NoProfile','-NonInteractive','-File',str(script),str(target)],capture_output=True,text=True,timeout=30)
    assert result.returncode!=0
    assert 'synthetic firewall failure' in result.stderr
    assert 'Demo firewall enabled' not in result.stdout
    assert 'SET Any' in result.stdout


def test_expected_remote_run_is_device_and_pid_specific(tmp_path):
    db=tmp_path/'expected.sqlite'; app=create_app(str(db),None,str(tmp_path),watch=False)
    client=TestClient(app,client=('192.168.1.2',1234))
    batch={'os':'Linux','device_ip':'192.168.1.2','clock_offset':2,'records':[], 'runs':[{'run_id':'r1','pid':7,'role':'A','start':100,'end':160}]}
    assert client.post('/api/v1/devices/nebula/proclog',json=batch).status_code==200
    store=Store(db)
    for device,pid in [('nebula',7),('other',7),('nebula',8)]:
        rec=dict(session_id=f'{device}-{pid}',device_id=device,pid=pid,process_name='python',client_ip='192.168.1.2',window_start=110,window_end=120,decision='A',top_label='A',probabilities={'A':1},prediction_set=['A'],outlier_score=0,model_version='test')
        store.upsert_session(rec); store.add_alert(rec,'high','test')
    rows=client.get('/api/v1/sessions').json(); expected={r['session_id']:r['expected'] for r in rows}
    assert expected=={'nebula-7':True,'other-7':False,'nebula-8':False}


def test_contribution_explanations_cover_all_features():
    import numpy as np
    from anchorgate.dashboard_data import FEATURE_NAMES, explain
    from anchorgate.features.sessions import FEATURE_COLUMNS
    assert set(FEATURE_NAMES)==set(FEATURE_COLUMNS)
    class Model:
        booster_=True
        def predict(self,X,pred_contrib):
            assert list(X.columns)==FEATURE_COLUMNS and pred_contrib
            vals=np.zeros((1,2*(len(FEATURE_COLUMNS)+1)))
            vals[0,0]=2; vals[0,1]=-3; vals[0,2]=1
            return vals
    bundle={'clf':Model(),'features':FEATURE_COLUMNS,'classes':['A','B'],'version':'test'}
    explanations=explain(bundle,{key:1 for key in FEATURE_COLUMNS},'A')
    assert [v['feature'] for v in explanations]==['n_flows','n_packets','n_sni']
    assert 'weighs against A' in explanations[0]['text'] and 'supports A' in explanations[1]['text']


def test_prediction_passes_named_columns_to_both_models():
    import numpy as np
    import pandas as pd
    from anchorgate.models.baseline import predict
    class Classifier:
        def predict_proba(self, x):
            assert isinstance(x, pd.DataFrame) and list(x.columns) == ['f']
            return np.array([[0.9, 0.1]])
    class Forest:
        def score_samples(self, x):
            assert isinstance(x, pd.DataFrame) and list(x.columns) == ['f']
            return np.array([0.0])
    bundle = {'features':['f'], 'classes':['benign','A'], 'clf':Classifier(),
              'iforest':Forest(), 'qhat':0.2, 'iforest_threshold':-1}
    assert predict(bundle, pd.DataFrame([{'session_id':'s', 'f':2}])).iloc[0].decision == 'benign'
