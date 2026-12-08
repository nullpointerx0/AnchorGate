"""Update P4 results report from the committed aggregate evaluation artifacts."""
import json,struct,zlib
from pathlib import Path
import pandas as pd
out=Path('results/p4'); r=json.loads((out/'stage2-metrics.json').read_text()); a=json.loads((out/'stage3-ablations.json').read_text()); splits=pd.read_csv(out/'stage2-split-counts.csv'); mix=pd.read_csv(out/'model-mix.csv',keep_default_na=False); conf=pd.read_csv(out/'model-confidence.csv'); iso=pd.read_csv(out/'isolation-sweep.csv'); curve=pd.read_csv(out/'alpha-coverage.csv'); lc=pd.read_csv(out/'learning-curve.csv'); imp=pd.read_csv(out/'permutation-all.csv'); imp4=pd.read_csv(out/'permutation-qwen3-4b.csv')

def markdown(d):
 return '| '+' | '.join(map(str,d.columns))+' |\n| '+' | '.join(['---']*len(d.columns))+' |\n'+'\n'.join('| '+' | '.join(map(str,row))+' |' for row in d.itertuples(index=False,name=None))
def pct(x): return 'n/a' if x is None else f'{100*x:.1f}%'
def safe(x): return 'n/a' if x is None else f'{x:.3f}'
# Draw two labeled-in-caption panels without external plotting dependencies.
def curve_png():
 w,h=720,360; pix=bytearray([255]*(w*h*3)); colors=[(28,95,180),(215,80,55),(20,140,100),(150,80,165)]
 def dot(x,y,c):
  if 0<=x<w and 0<=y<h:
   i=(y*w+x)*3; pix[i:i+3]=bytes(c)
 def line(x0,y0,x1,y1,c):
  n=max(abs(x1-x0),abs(y1-y0),1)
  for i in range(n+1): dot(round(x0+(x1-x0)*i/n),round(y0+(y1-y0)*i/n),c)
 for panel,metric in enumerate(['coverage','undecided_rate']):
  left=45+panel*350; top=20
  for t in [0,.25,.5,.75,1]:
   y=top+round((1-t)*300); line(left,y,left+300,y,(220,220,220))
  line(left,top,left,top+300,(0,0,0)); line(left,top+300,left+300,top+300,(0,0,0))
  for j,label in enumerate(['benign','A','B','C']):
   g=curve[(curve.variant=='standard')&(curve.label==label)].sort_values('alpha'); pts=[(left+round((float(row.alpha)-.05)/.25*300),top+round((1-float(getattr(row,metric)))*300)) for row in g.itertuples()]
   for x,y in pts:
    for dx in range(-2,3):
     for dy in range(-2,3): dot(x+dx,y+dy,colors[j])
   for (x0,y0),(x1,y1) in zip(pts,pts[1:]):line(x0,y0,x1,y1,colors[j])
 raw=b''.join(b'\x00'+pix[y*w*3:(y+1)*w*3] for y in range(h))
 def chunk(k,d):return struct.pack('>I',len(d))+k+d+struct.pack('>I',zlib.crc32(k+d)&0xffffffff)
 (out/'alpha-coverage.png').write_bytes(b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,2,0,0,0))+chunk(b'IDAT',zlib.compress(raw))+chunk(b'IEND',b''))
curve_png()
text=(out/'RESULTS.md').read_text(encoding='utf-8'); text=text.split('## Stage 2 split amendments and endpoint note')[0]; text=text.replace('Status: review requested. Stage 2 has not been run.','Stage 1 is retained below as a historical audit. Stage 2/3 results and amended splits follow it; use the later tables for evaluation.').replace('## Split counts','## Stage 1 split counts (superseded)')
lines=['## Stage 2: amended splits and model evidence','','All L sessions are test-only, regardless of time: L1 13, L2 17, L3 30. This intentionally allows look-alike test windows earlier in time than other training windows; their emulator runs remain disjoint. The 97 formerly excluded sessions use one extra collection bounded by their earliest and latest session windows. Manual run starts use earliest anchor as proxy; five shared-run sessions keep their original run split. The extra collection contributes 96 train and one test session.','']
wide=splits.pivot_table(index=['collection','split'],columns='label',values='sessions',aggfunc='sum',fill_value=0).reset_index()
for c in ['benign','A','B','C','L1','L2','L3']:
 if c not in wide:wide[c]=0
mix['model'] = mix['model'].replace('', '(unknown)')
lines += [markdown(wide[['collection','split','benign','A','B','C','L1','L2','L3']]), '', 'Model evidence by class. Confirmed means a matching scheduler/anchor model or PID-matched task; inferred means exactly one tool/time-overlapping agent task, without PID proof; unknown means missing or ambiguous.', '', markdown(conf), '', 'Model mix per class and split:', '', markdown(mix), '', 'The qwen3:4b-only test uses confirmed and inferred rows. Historical A/B/C used qwen2.5:3b or qwen3:4b, whereas the agent and L used qwen3:4b or qwen3:8b. Future A/B/C now use the same 4b/8b pool; no collection was started.', '', '`ai_bytes_frac` marks packets as AI when SNI matches the configured hosted AI-domain list or server IP and port match a configured AI endpoint. Defaults include local Ollama 127.0.0.1:11434 and ::1:11434. The sink at 127.0.0.1:18080 is not an AI endpoint; L3 is the test-only sink-port control.', '', '## Main model and conformal results', '', f"Train {r['train_count']}, calibration {r['cal_count']}, Test 1 {r['test_count']} local ordinary sessions. HistGradientBoosting and isolation forest were fitted on train only. Isolation thresholds are calibration percentiles; selection maximizes attack-unknown subject to calibration benign-unknown at most 1%, with the lowest percentile as fallback when none qualifies. No threshold met that constraint; the fallback is the {r['chosen_threshold']['percentile']}th percentile, calibration benign unknown {pct(r['chosen_threshold']['benign_unknown'])}, attack unknown {pct(r['chosen_threshold']['attack_unknown'])}.", '', markdown(iso.round(4)), '', 'Serve computes tree probabilities eagerly, but its decision precedence is the same: isolation unknown overrides conformal singleton; all other sets are undecided. No serve code was changed. LightGBM was unavailable during the original Stage 2 run; the later installed-version comparison is reported in the follow-up below.', '']
for variant in ['standard','mondrian']:
 m=r['variants'][variant]; rows=[]
 for label,v in m['per_class'].items(): rows.append({'class':label,'n':v['support'],'precision':round(v['precision'],3),'recall':round(v['recall'],3),'F1':round(v['f1'],3)})
 lines += [f"### {variant.title()} conformal, alpha 0.1",'',markdown(pd.DataFrame(rows)),'',f"Macro-F1 {m['macro_f1']:.3f}; benign false alarm {pct(m['false_alarm_rate'])}; unknown {pct(m['unknown_rate'])}; undecided {pct(m['undecided_rate'])}; prediction-set coverage {pct(m['coverage'])}. Coverage counts the conformal set even when isolation overrides the decision to unknown.",'']
ci=r['bootstrap_95']; lines += [f"Standard 95% cluster-bootstrap intervals (1,000 resamples; whole attack runs and benign 10-minute blocks): macro-F1 [{ci['macro_f1'][0]:.3f}, {ci['macro_f1'][1]:.3f}], false-alarm rate [{pct(ci['false_alarm_rate'][0])}, {pct(ci['false_alarm_rate'][1])}], coverage [{pct(ci['coverage'][0])}, {pct(ci['coverage'][1])}]. Per-class precision, recall, F1 and coverage intervals are in [stage2-metrics.json](stage2-metrics.json).",'', '### Same-model control','']
sm=r['same_model']; lines += [f"Main model on qwen3:4b-only test: n={sm['main_on_4b']['n']}, macro-F1 {sm['main_on_4b']['macro_f1']:.3f}, false alarm {pct(sm['main_on_4b']['false_alarm_rate'])}, coverage {pct(sm['main_on_4b']['coverage'])}.",f"Train and test qwen3:4b only: n={sm['train_4b_test_4b']['n']}, macro-F1 {sm['train_4b_test_4b']['macro_f1']:.3f}, false alarm {pct(sm['train_4b_test_4b']['false_alarm_rate'])}, coverage {pct(sm['train_4b_test_4b']['coverage'])}. Calibration class counts: {sm['cal_counts']}; there are no C calibration examples, so a class-conditional C calibration cannot be estimated.",f"Confirmed-only 4b test contains {sm['confirmed_only_test_counts']}; no benign examples are confirmed. Attack-only macro-F1: main {sm['main_on_confirmed_4b']['attack_macro_f1']:.3f}, 4b-trained {sm['4b_model_on_confirmed_4b']['attack_macro_f1']:.3f}. Four-class metrics and a benign false-alarm rate cannot be estimated in that subset.",'', '### Coverage and undecided versus alpha', '', '![Coverage and undecided versus alpha](alpha-coverage.png)', '', 'Left: coverage; right: undecided rate. Horizontal axis alpha 0.05 to 0.30; vertical axis 0 to 1. Lines: blue benign, red A, green B, purple C. Unknown is reported separately in [alpha-coverage.csv](alpha-coverage.csv), which includes standard and Mondrian results.', '', f"Standard undecided sets: {r['undecided_sets']}. ‘Other’ includes empty sets; unknown decisions are not included.", '', '### Hosted real use', '']
comparison=[]; details=[]
for name,m in [('main, all test',r['variants']['standard']),('main, 4b test',sm['main_on_4b']),('4b train and test',sm['train_4b_test_4b'])]:
 comparison.append({'model/subset':name,'n':m['n'],'macro-F1':round(m['macro_f1'],3),'false alarm':pct(m['false_alarm_rate']),'unknown':pct(m['unknown_rate']),'undecided':pct(m['undecided_rate']),'coverage':pct(m['coverage'])})
 for label,v in m['per_class'].items(): details.append({'model/subset':name,'class':label,'n':v['support'],'precision':round(v['precision'],3),'recall':round(v['recall'],3),'F1':round(v['f1'],3)})
insert_at=lines.index('### Coverage and undecided versus alpha')
lines[insert_at:insert_at]=['Side-by-side Test 1 metrics:', '', markdown(pd.DataFrame(comparison)), '', markdown(pd.DataFrame(details)), '']
rows=[]
for tool,v in r['hosted'].items():
 rates=v['rates']; rows.append(dict(tool=tool,n=v['n'],benign=pct(rates['benign']),unknown=pct(rates['unknown']),undecided=pct(rates['undecided']),false_alarm=pct(v['false_alarm'])))
lines += [markdown(pd.DataFrame(rows)), '', 'Hosted sessions were never used for training or calibration; only process-name-labeled Codex and Claude sessions are included. Per-decision rates and 1,000 block-bootstrap intervals are in the JSON.', '', '### Look-alike decisions', '']
rows=[]
for sub,v in r['lookalikes'].items():rows.append({'subtype':sub,'n':v['n'],**{key:pct(v['rates'][key]) for key in ['benign','A','B','C','unknown','undecided']}})
lines += [markdown(pd.DataFrame(rows)),'','Percentages can differ from 100% by rounding. Run-bootstrap intervals are in the JSON.', '', '### Baselines', '', f"Beacon heuristic (at least 3 request bursts and gap CV < 0.25), binary attack detection: precision {r['baselines']['beacon_binary']['precision']:.3f}, recall {r['baselines']['beacon_binary']['recall']:.3f}, F1 {r['baselines']['beacon_binary']['f1']:.3f}. Simple flow-statistics tree top-label macro-F1 {r['baselines']['simple_flow_stats_top_macro_f1']:.3f}; full-feature top-label macro-F1 {r['baselines']['full_top_macro_f1']:.3f}. These top-label scores do not include unknown/undecided decisions.", '', '## Stage 3 ablations', '']
for key,title in [('run_window_ablation','Remove run-window labels'),('no_ai_bytes_frac','Remove ai_bytes_frac'),('timeout_proxy_ablation','Remove timeout-proxy sessions')]:
 v=a[key]; before=v.get('with',v.get('with_all')); lines.append(f"- {title}: macro-F1 {before['macro_f1']:.3f} with versus {v['without']['macro_f1']:.3f} without."+(' The test populations differ.' if v.get('test_composition_differs') else ''))
lines += ['', 'Learning curve, with three run-level draws at each fraction:', '', markdown(lc.groupby('fraction').macro_f1.agg(['min','mean','max']).reset_index().round(3)), '', 'Permutation importance uses the decrease in top-label macro-F1 after five test-set permutations. It is global rather than class-specific:', '', 'All-test top five:', '', markdown(imp.head(5).round(4)), '', 'qwen3:4b-only top five:', '', markdown(imp4.head(5).round(4)), '', 'Upstream byte and burst-size features lead; downstream burst maximum is also important. On the full test, `ai_bytes_frac` ranks 14th, `req_size_slope` 16th and request-gap CV 18th. These global rankings do not establish class-specific A polling, B upload, or C request-growth signatures.', '']
u=a['unseen_settings'].get('evaluation',{}); lines += [f"Extreme-settings evaluation uses A poll interval, B upload size and C call gap, with 20th/80th cutoffs derived from training runs. Test counts: {u.get('test_counts',{})}. C has no extreme-setting test sessions, so C and a four-class macro-F1 cannot be estimated. Details and per-class metrics are in [stage3-ablations.json](stage3-ablations.json).", '', 'Serve-compatible standard and Mondrian bundles, with the chosen isolation threshold, are saved under ignored `data/models/p4-standard.joblib` and `data/models/p4-mondrian.joblib`; point `anchorgate serve --model` to the desired file. Model artifacts are not committed.','', 'Reproduction: `.venv\\Scripts\\python.exe scripts/p4_extract.py`, then `scripts/p4_evaluate.py`, `scripts/p4_ablations.py` and `scripts/p4_report.py` with the same interpreter. Inputs, trained models and per-session assignments stay under ignored `data/`.','']
(out/'RESULTS.md').write_text(text+'\n'.join(lines),encoding='utf-8')
