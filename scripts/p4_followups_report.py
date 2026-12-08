"""Append P4 follow-up results to the aggregate report."""
from pathlib import Path
import json
import pandas as pd
out=Path('results/p4'); report=out/'RESULTS.md'; text=report.read_text(encoding='utf-8').split('## P4 follow-up: look-alike training')[0]
def md(df):
 return '| '+' | '.join(map(str,df.columns))+' |\n| '+' | '.join(['---']*len(df.columns))+' |\n'+'\n'.join('| '+' | '.join(map(str,row))+' |' for row in df.itertuples(index=False,name=None))
draws=pd.read_csv(out/'lookalike-training-test1.csv'); look=pd.read_csv(out/'lookalike-training-outcomes.csv'); matrix=pd.read_csv(out/'test1-confusion.csv'); baseline=json.loads((out/'stage2-metrics.json').read_text())['variants']['standard']; rows=[]
for label in ['benign','A','B','C']:
 col=label+'_f1'; vals=draws[col]; rows.append({'class':label,'baseline F1':round(baseline['per_class'][label]['f1'],3),'new mean F1':round(vals.mean(),3),'new range':f'{vals.min():.3f}-{vals.max():.3f}'})
vals=draws.macro_f1; rows.append({'class':'macro','baseline F1':round(baseline['macro_f1'],3),'new mean F1':round(vals.mean(),3),'new range':f'{vals.min():.3f}-{vals.max():.3f}'})
outcomes=[]
for subtype,g in look.groupby('subtype'):
 for decision in ['benign','A','B','C','unknown','undecided']:
  x=g['rate_'+decision]; before=g['baseline_rate_'+decision]
  outcomes.append({'subtype':subtype,'decision':decision,'baseline mean':round(before.mean(),3),'new mean':round(x.mean(),3),'new range':f'{x.min():.3f}-{x.max():.3f}'})
lines=['## P4 follow-up: look-alike training','','Three random splits, seeds 42–44, divide runs within each subtype. Odd run counts use floor(n/2) for training; L1 has three runs, L2 two, and L3 five. The original non-look-alike train, calibration and test sets stay fixed. For each draw, the model and isolation forest are refitted on ordinary train plus the selected L runs labeled benign; the original calibration set selects isolation and conformal thresholds. The L test runs are disjoint from L training runs. Baseline L decisions are evaluated on the same held-out runs for each draw. Test windows may overlap training times, as approved for the earlier all-L test design.','','Test 1:', '', md(pd.DataFrame(rows)), '', f"A recall baseline {baseline['per_class']['A']['recall']:.3f}; three-draw mean {draws.A_recall.mean():.3f}, range {draws.A_recall.min():.3f}-{draws.A_recall.max():.3f}. No draw lost A recall.", '', 'Look-alike per-decision fractions, averaged across draws:', '', md(pd.DataFrame(outcomes)), '', 'L2 has only two runs; draws are not independent and these ranges are not confidence intervals. Counts and individual draw results are in [lookalike-training-outcomes.csv](lookalike-training-outcomes.csv) and [lookalike-training-test1.csv](lookalike-training-test1.csv).', '', '## Standard conformal Test 1 confusion matrix', '', md(matrix), '', 'Rows are true classes; columns are final decisions after isolation and conformal abstention. Twenty of 47 B sessions were undecided and none were marked unknown.', '', '## LightGBM comparison', '']
light=out/'lightgbm-comparison.json'
if light.exists():
 r=json.loads(light.read_text()); lines += [f"LightGBM {r['version']} standard-conformal macro-F1 **{r['metrics']['macro_f1']:.3f}**, compared with HistGradientBoosting **{baseline['macro_f1']:.3f}**. `pred_contrib` was checked on {r['pred_contrib']['sessions_checked']} sessions; max raw-score reconstruction error was {r['pred_contrib']['max_raw_score_reconstruction_error']:.3g}."]
else: lines += ['Pending installation of LightGBM under the repository session protocol. The comparison and per-session contribution verification are prepared in `scripts/p4_lightgbm.py`.']
demo=out/'demo-model.json'
if demo.exists():
 r=json.loads(demo.read_text(encoding='utf-8'))
 lines += ['', '## Demo model including all look-alikes', '', f"The standard-conformal serve default is `data/models/p4-demo.joblib`. It is trained on {r['training_sessions']-r['lookalike_sessions']} ordinary training sessions plus all {r['lookalike_sessions']} L1–L3 sessions labeled benign ({r['training_sessions']} total), using the unchanged {r['calibration_sessions']} ordinary calibration sessions. It uses alpha {r['alpha']} and a calibration-selected {r['calibration_selection']['percentile']}th-percentile isolation threshold. The previous `p4-standard.joblib` and `p4-mondrian.joblib` evaluation bundles remain unchanged. The demo bundle includes the look-alike evaluation holdouts, so reported holdout metrics do not evaluate it; the three-draw run-split experiment remains the relevant evaluation. Metadata is in [demo-model.json](demo-model.json)."]
lines += ['', 'Reproduce with `.venv\\Scripts\\python.exe scripts/p4_followups.py`, then `scripts/p4_lightgbm.py` after installing LightGBM, and `scripts/p4_followups_report.py`.', '']
report.write_text(text+'\n'.join(lines),encoding='utf-8')
