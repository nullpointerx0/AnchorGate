# Prompt 06: Evaluation harness (all tests, baselines, sanity checks)

Status: **DRAFT** | Phase: P4 Evaluation 

## PROMPT

```
Read AGENTS.md, CLAUDE.md, docs/WEEK_PLAN.md (Data design), docs/EVALUATION.md, docs/ML_SPEC.md first.

Tasks:
1. scripts/eval/run.py --train data/train_pool.csv --tests <name=path ...> --seeds 0 1 2
   --out results/. Models:
   - beacon heuristic (existing),
   - flow-stats baseline: same GBM but only bytes_up, bytes_down, n_packets, n_flows, duration-like
     features (document the list),
   - main: GBM on all FEATURE_COLUMNS + isolation forest + conformal (existing bundle),
   - optional: LightGBM if installed.
   Split of the training pool: chronological per class AND per run_id (no run in both train and
   calibration). Never use test files for fitting or calibration.
2. Tests to report (each a separate results JSON):
   T1 main (LOQ later days, 4 classes), T2 hosted real use (false-alarm rate, abstain, unknown),
   T3 other machines (per machine), T4 external held-out (false-alarm rate), plus
   leave-one-source-out and leave-one-tool-out (train without tool X, test on X).
   Metrics: per-class P/R/F1, macro-F1, binary F1, false-alarm rate, conformal coverage, abstain rate,
   accuracy when decided, unknown rate, confusion matrix. Mean +/- std over seeds.
3. Sanity checks, written to results/sanity.json and FAIL loudly:
   shuffled-label control near chance; single-feature check (any single feature with macro-F1 > 0.95
   is flagged); source check (classifier predicting `source` from features; report its accuracy and
   whether attacks are concentrated in one source).
4. scripts/eval/report.py: makes results/tables.md (paper-ready markdown tables) and PNG plots
   (confusion matrix for T1, per-test bar chart of false-alarm rate) with matplotlib.
5. Update docs/EVALUATION.md with the exact commands.

Done when: running both scripts on the frozen data produces results/*.json, tables.md and plots,
with no metric printed that was not computed. Reply with: files changed, tables.md content, sanity.json.
```
