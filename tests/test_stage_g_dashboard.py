import json
from pathlib import Path
import shutil
import subprocess
import pytest
from fastapi.testclient import TestClient
from anchorgate.api import create_app

ROOT=Path(__file__).resolve().parents[1]


def test_gateway_address_live_solo_and_replay(tmp_path):
    db=tmp_path/'a.sqlite'
    app=create_app(str(db),None,str(tmp_path),watch=False,demo_mode=True,gateway_ip='10.242.191.247')
    assert TestClient(app).get('/api/v1/devices').json()[0]['ip']=='10.242.191.247'
    assert TestClient(create_app(str(db),None,str(tmp_path),watch=False)).get('/api/v1/devices').json()[0]['ip']=='local'
    assert TestClient(create_app(str(db),None,str(tmp_path),watch=False,replay=True,gateway_ip='10.242.191.247')).get('/api/v1/devices').json()[0]['ip']=='local'


def test_firewall_subnet_normalization(tmp_path):
    ps=shutil.which('powershell') or shutil.which('pwsh')
    if not ps: pytest.skip('PowerShell unavailable')
    helper=ROOT/'scripts/win/subnet.ps1'
    script=f". '{helper}'; ConvertTo-NetworkPrefix '10.242.191.0/24'; ConvertTo-NetworkPrefix '10.242.191.0/255.255.255.0'; ConvertTo-NetworkPrefix '10.242.191.77/24'"
    out=subprocess.run([ps,'-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,check=True)
    assert out.stdout.splitlines()==['10.242.191.0/24']*3


def test_dashboard_unknown_and_confidence_in_browser_logic(tmp_path):
    node=shutil.which('node')
    if not node: pytest.skip('Node unavailable')
    html=(ROOT/'src/anchorgate/static/dashboard.html').read_text(encoding='utf8')
    js=html.split('<script>',1)[1].split('</script>',1)[0]
    harness=r'''
const vm=require('vm'); const elements={};
function el(id){return elements[id] ||= {textContent:'',innerHTML:'',value:id==='range'?'1800':'',style:{},hidden:false,setAttribute(){}};}
const document={getElementById:el,addEventListener(){}};
const now=Date.now()/1000, sessions=[{session_id:'u',window_start:now-20,window_end:now,device_id:'d',process_name:'codex',pid:1,decision:'unknown',top_label:'benign',probabilities:{benign:1},prediction_set:['benign'],explanation:[{text:'weighs against benign',contribution:-1}]},{session_id:'x',window_start:now-20,window_end:now,device_id:'d',process_name:'claude',pid:2,decision:'undecided',top_label:'benign',probabilities:{benign:1},prediction_set:['benign','A']}];
const data=[[{device_id:'g',ip:'local',gateway:true},{device_id:'d',ip:'10.0.0.2',gateway:false}],sessions,[{decision:'unknown',window_start:now-20}],{model_loaded:true,replay:false}]; let i=0;
const ctx={document,URLSearchParams,location:{search:''},Date,Math,Number,String,Set,console,fetch:async()=>({ok:true,json:async()=>data[i++]}),setInterval(){}};
vm.runInNewContext(SOURCE,ctx); setTimeout(()=>{try {if(el('count-incidents').textContent!==0 || el('count-unknown').textContent!==1)throw Error('counts');let rows=el('session-rows').innerHTML;if(!rows.includes('outside range') || !rows.includes('{benign, A}') || rows.includes('100%'))throw Error('confidence');if(el('network').innerHTML.includes('node incident'))throw Error('unknown red link');if(vm.runInNewContext("details(state.sessions[0])",ctx).indexOf('Against:')<0)throw Error('reason');if(!vm.runInNewContext("details(state.sessions[0])",ctx).includes('Top reasons (tree model, predicted benign)'))throw Error('heading');}catch(e){console.error(e);process.exitCode=1}},50);
'''.replace('SOURCE',json.dumps(js))
    out=subprocess.run([node,'-e',harness],capture_output=True,text=True,timeout=10)
    assert out.returncode==0, out.stderr
