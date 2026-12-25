import json
from pathlib import Path
import shutil
import subprocess

import pytest


def test_dashboard_ranges_offline_devices_and_tree_score():
    node = shutil.which("node")
    if not node:
        pytest.skip("Node unavailable")
    html = (Path(__file__).resolve().parents[1] / "src/anchorgate/static/dashboard.html").read_text(encoding="utf8")
    assert 'title="Raw tree-model probability; boosted trees are overconfident. The verdict comes from the conformal step.">Tree score</th>' in html
    js = html.split("<script>", 1)[1].split("</script>", 1)[0]
    harness = r'''
const vm=require('vm'), elements={};
function el(id){return elements[id] ||= {textContent:'',innerHTML:'',value:id==='range'?'1800':'',style:{},hidden:false,setAttribute(){}}}
const document={getElementById:el,addEventListener(){}};
const end=new Date(2026,11,11,0,10).getTime()/1000;
const devices=[{device_id:'gateway',gateway:true,ip:'local',last_seen:end},
 {device_id:'old',os:'Linux',ip:'10.0.0.2',last_seen:end-121},
 {device_id:'fresh',os:'Windows',ip:'10.0.0.3',last_seen:end-120}];
const sessions=[{session_id:'a',window_start:end-600,window_end:end-540,device_id:'old',decision:'A',probabilities:{A:.75}},
 {session_id:'u',window_start:end-500,window_end:end-440,device_id:'old',decision:'unknown'},
 {session_id:'x',window_start:end-400,window_end:end-340,device_id:'old',decision:'undecided',prediction_set:['benign','A']},
 {session_id:'b',window_start:end-300,window_end:end-240,device_id:'old',decision:'benign',probabilities:{benign:.9}}];
sessions[0].process_name='unknown';
sessions[1].process_name='';
sessions[2].process_name=sessions[3].process_name='codex';
const data=[devices,sessions,[{session_id:'a',decision:'A',window_start:end-600}],{model_loaded:true,replay:false}]; let i=0;
const ctx={document,URLSearchParams,location:{search:'?at='+end},Date,Math,Number,String,Set,console,fetch:async()=>({ok:true,json:async()=>data[i++]}),setInterval(){}};
vm.runInNewContext(SOURCE,ctx);
vm.runInNewContext("refresh()",ctx);
setTimeout(async()=>{try{
 if(i!==4)throw Error('overlapping refresh');
 const evaljs=s=>vm.runInNewContext(s,ctx);
 const labels=evaljs(`axisLabels(${end-1800},${end})`);
 if(labels.length!==5 || !labels[0].includes('2026-12-10 23:40') || !labels[4].includes('2026-12-11 00:10'))throw Error('midnight ticks '+labels);
 const sameDay=evaljs(`axisLabels(${end-600},${end})`);
 if(sameDay[0]!=='00:00' || sameDay[4]!=='00:10')throw Error('clock ticks '+sameDay);
 let network=el('network').innerHTML;
 if(!network.includes('node incident offline') || !network.includes('offline · last seen 00:07'))throw Error('offline incident '+network);
 if((network.match(/offline · last seen/g)||[]).length!==1 || !network.includes('fresh'))throw Error('two-minute boundary');
 evaljs("selected='old'; expanded='a'; render()");
 const panel=el('device-info').innerHTML;
 if(!panel.includes('Programs</div><div>codex</div>') || !panel.includes('Unattributed</div><div>2</div>'))throw Error(panel);
 if((el('axis').innerHTML.match(/<span>/g)||[]).length!==5)throw Error('axis render');
 const bars=el('bars').innerHTML;
 for(const text of ['Window start: 2026-12-10 23:40','Benign: 1', 'Incident: 1','A: 1','B: 0','C: 0','Undecided: 1', 'Unknown: 1'])if(!bars.includes(text))throw Error('tooltip '+text);
 const rows=el('session-rows').innerHTML;
 for(const text of ['75%','90%','outside range','{benign, A}'])if(!rows.includes(text))throw Error('score '+text);
 if((rows.match(/unattributed/g)||[]).length!==3 || !rows.includes('Unknown: outside training range'))throw Error(rows);
 evaljs('state.alerts=[]; render()');
 if(el('network').innerHTML.includes('node incident'))throw Error('red link without alert');
 el('range').value='all';evaljs('render()');
 if(!el('axis').innerHTML.includes('00:00') || !el('axis').innerHTML.includes('00:10'))throw Error('all range');
 evaljs('state.sessions=[]; render()');
 if(el('network').innerHTML.includes('old'))throw Error('stale device without sessions');
 const fetch=ctx.fetch;
 ctx.fetch=async()=>({ok:false,status:503});
 await evaljs('refresh()');
 if(el('live-label').textContent!=='Connection unavailable')throw Error('missing error state');
 ctx.fetch=fetch;i=0;
 await evaljs('refresh()');
 if(el('live-label').textContent!=='Live'||i!==4)throw Error('failed to recover');
 }catch(e){console.error(e);process.exitCode=1}},50);
'''.replace("SOURCE", json.dumps(js))
    result = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
